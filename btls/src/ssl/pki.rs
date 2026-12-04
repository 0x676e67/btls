use std::collections::{HashSet, VecDeque};
use std::error::Error;
use std::ffi::c_void;
use std::fmt;
use std::net::IpAddr;
use std::ptr::{self, NonNull};
use std::slice;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use foreign_types::ForeignTypeRef;

use crate::error::ErrorStack;
use crate::ex_data::Index;
use crate::ffi;
use crate::ssl::{Ssl, SslAlert, SslContext, SslRef, SslVerifyError};
use crate::x509::X509Ref;

const SHARDS: usize = 16;
const SHARD_CAPACITY: usize = 128;
const STACK_CERT_BUFFERS: usize = 16;
const MAX_CHAIN_CERTS: usize = 64;

pub(super) static PKI_VERIFY_ENABLED_INDEX: LazyLock<Index<SslContext, bool>> =
    LazyLock::new(|| SslContext::new_ex_index().unwrap());
pub(super) static PKI_VERIFY_PEER_INDEX: LazyLock<Index<Ssl, PkiVerifyPeer>> =
    LazyLock::new(|| Ssl::new_ex_index().unwrap());

pub(super) enum PkiVerifyPeer {
    SkipHostname,
    Host(Box<str>),
    Custom,
}

/// Errors reported by BoringSSL's `libpki` server certificate verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiVerifyError {
    InvalidArgs,
    CertificateInvalid,
    InvalidSignature,
    UnsupportedKey,
    UnsupportedSignatureAlgorithm,
    Revoked,
    Expired,
    NotYetValid,
    NoMatchingEku,
    PathNotFound,
    HostnameMismatch,
    Failure,
}

impl PkiVerifyError {
    fn from_status(status: ffi::bssl_pki_verify_status_t) -> Result<(), Self> {
        match status {
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_ok => Ok(()),
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_invalid_args => Err(Self::InvalidArgs),
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_certificate_invalid => {
                Err(Self::CertificateInvalid)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_invalid_signature => {
                Err(Self::InvalidSignature)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_unsupported_key => {
                Err(Self::UnsupportedKey)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_unsupported_signature_algorithm => {
                Err(Self::UnsupportedSignatureAlgorithm)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_revoked => Err(Self::Revoked),
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_expired => Err(Self::Expired),
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_not_yet_valid => Err(Self::NotYetValid),
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_no_matching_eku => {
                Err(Self::NoMatchingEku)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_path_not_found => {
                Err(Self::PathNotFound)
            }
            ffi::bssl_pki_verify_status_t::bssl_pki_verify_hostname_mismatch => {
                Err(Self::HostnameMismatch)
            }
            _ => Err(Self::Failure),
        }
    }

    #[must_use]
    fn into_ssl_alert(self) -> SslAlert {
        match self {
            Self::Expired | Self::NotYetValid => SslAlert::CERTIFICATE_EXPIRED,
            Self::Revoked => SslAlert::CERTIFICATE_REVOKED,
            Self::PathNotFound => SslAlert::UNKNOWN_CA,
            Self::UnsupportedKey | Self::UnsupportedSignatureAlgorithm => {
                SslAlert::UNSUPPORTED_CERTIFICATE
            }
            Self::InvalidArgs
            | Self::CertificateInvalid
            | Self::InvalidSignature
            | Self::NoMatchingEku
            | Self::HostnameMismatch
            | Self::Failure => SslAlert::BAD_CERTIFICATE,
        }
    }
}

impl fmt::Display for PkiVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidArgs => "invalid verification arguments",
            Self::CertificateInvalid => "certificate is invalid",
            Self::InvalidSignature => "certificate signature is invalid",
            Self::UnsupportedKey => "certificate public key is unsupported",
            Self::UnsupportedSignatureAlgorithm => "certificate signature algorithm is unsupported",
            Self::Revoked => "certificate is revoked",
            Self::Expired => "certificate has expired",
            Self::NotYetValid => "certificate is not yet valid",
            Self::NoMatchingEku => "certificate does not permit server authentication",
            Self::PathNotFound => "unable to build trusted certificate path",
            Self::HostnameMismatch => "certificate does not match peer identity",
            Self::Failure => "certificate verification failed",
        };
        f.write_str(msg)
    }
}

impl Error for PkiVerifyError {}

/// A bounded, sharded cache implementing BoringSSL's `bssl::SignatureVerifyCache`.
///
/// Entries cache only the mathematical validity of a `(algorithm, SPKI, signature, tbs)` tuple.
/// Trust anchors, expiry, EKU, path constraints, and hostname matching are still checked on every
/// verification. Cloning shares the cache across [`PkiTrustStore`] instances.
#[derive(Clone)]
pub struct PkiSignatureCache {
    inner: Arc<PkiSignatureCacheInner>,
}

struct PkiSignatureCacheInner {
    shards: [RwLock<SigShard>; SHARDS],
    #[cfg(test)]
    hits: AtomicUsize,
    #[cfg(test)]
    stores: AtomicUsize,
}

#[derive(Default)]
struct SigShard {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl Default for PkiSignatureCache {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PkiSignatureCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkiSignatureCache").finish_non_exhaustive()
    }
}

impl PkiSignatureCache {
    /// Creates an empty signature verification cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(PkiSignatureCacheInner {
                shards: std::array::from_fn(|_| RwLock::new(SigShard::default())),
                #[cfg(test)]
                hits: AtomicUsize::new(0),
                #[cfg(test)]
                stores: AtomicUsize::new(0),
            }),
        }
    }

    fn callbacks(&self) -> ffi::BSSL_PKI_SIG_CACHE_CALLBACKS {
        ffi::BSSL_PKI_SIG_CACHE_CALLBACKS {
            check: Some(sig_cache_check_cb),
            store: Some(sig_cache_store_cb),
            ctx: Arc::as_ptr(&self.inner).cast_mut().cast(),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .shards
            .iter()
            .map(|shard| shard.read().unwrap_or_else(|e| e.into_inner()).set.len())
            .sum()
    }

    #[cfg(test)]
    fn hits(&self) -> usize {
        self.inner.hits.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn stores(&self) -> usize {
        self.inner.stores.load(Ordering::Relaxed)
    }
}

impl PkiSignatureCacheInner {
    #[inline]
    fn shard(&self, key: &[u8; 32]) -> &RwLock<SigShard> {
        const { assert!(SHARDS.is_power_of_two()) };
        &self.shards[(key[0] as usize) & (SHARDS - 1)]
    }

    fn check(&self, key: &[u8; 32]) -> bool {
        let shard = self.shard(key).read().unwrap_or_else(|e| e.into_inner());
        let hit = shard.set.contains(key);
        #[cfg(test)]
        if hit {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    fn store_valid(&self, key: [u8; 32]) {
        let mut shard = self.shard(&key).write().unwrap_or_else(|e| e.into_inner());
        if shard.set.insert(key) {
            shard.order.push_back(key);
            while shard.order.len() > SHARD_CAPACITY {
                if let Some(evicted) = shard.order.pop_front() {
                    shard.set.remove(&evicted);
                }
            }
            #[cfg(test)]
            self.stores.fetch_add(1, Ordering::Relaxed);
        }
    }
}

unsafe extern "C" fn sig_cache_check_cb(
    ctx: *mut c_void,
    key: *const u8,
    key_len: usize,
) -> ffi::bssl_pki_sig_cache_value_t {
    if ctx.is_null() || key.is_null() || key_len != 32 {
        return ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_unknown;
    }
    // SAFETY: `ctx` is a live `&PkiSignatureCacheInner` for the duration of the synchronous FFI call.
    let cache = unsafe { &*ctx.cast::<PkiSignatureCacheInner>() };
    // SAFETY: `key` points to `key_len == 32` readable bytes provided by BoringSSL.
    let key_bytes = unsafe { slice::from_raw_parts(key, 32) };
    let Ok(key_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
        return ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_unknown;
    };
    if cache.check(&key_arr) {
        ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_valid
    } else {
        ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_unknown
    }
}

unsafe extern "C" fn sig_cache_store_cb(
    ctx: *mut c_void,
    key: *const u8,
    key_len: usize,
    value: ffi::bssl_pki_sig_cache_value_t,
) {
    if value != ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_valid
        || ctx.is_null()
        || key.is_null()
        || key_len != 32
    {
        return;
    }
    // SAFETY: `ctx` is a live `&PkiSignatureCacheInner` for the duration of the synchronous FFI call.
    let cache = unsafe { &*ctx.cast::<PkiSignatureCacheInner>() };
    // SAFETY: `key` points to `key_len == 32` readable bytes provided by BoringSSL.
    let key_bytes = unsafe { slice::from_raw_parts(key, 32) };
    if let Ok(key_arr) = <[u8; 32]>::try_from(key_bytes) {
        cache.store_valid(key_arr);
    }
}

/// A builder for an immutable [`PkiTrustStore`].
pub struct PkiTrustStoreBuilder {
    store: NonNull<ffi::BSSL_PKI_TRUST_STORE>,
    sig_cache: Option<PkiSignatureCache>,
    use_default_cache: bool,
}

// SAFETY: The builder has exclusive ownership of `BSSL_PKI_TRUST_STORE`.
unsafe impl Send for PkiTrustStoreBuilder {}

impl Drop for PkiTrustStoreBuilder {
    fn drop(&mut self) {
        // SAFETY: `self.store` is uniquely owned by this builder.
        unsafe { ffi::BSSL_PKI_TRUST_STORE_free(self.store.as_ptr()) };
    }
}

impl PkiTrustStoreBuilder {
    /// Creates an empty `libpki` trust store builder.
    pub fn new() -> Result<Self, ErrorStack> {
        crate::init();
        // SAFETY: Allocates a fresh opaque trust store handle.
        let ptr = unsafe { ffi::BSSL_PKI_TRUST_STORE_new() };
        let store = NonNull::new(ptr).ok_or_else(ErrorStack::get)?;
        Ok(Self {
            store,
            sig_cache: None,
            use_default_cache: true,
        })
    }

    /// Parses a DER-encoded X.509 certificate and adds it as a trust anchor.
    pub fn add_trust_anchor_der(&mut self, der: &[u8]) -> Result<&mut Self, ErrorStack> {
        // SAFETY: `self.store` is uniquely owned and `der` is a valid byte slice.
        let ok = unsafe {
            ffi::BSSL_PKI_TRUST_STORE_add_trust_anchor_der(
                self.store.as_ptr(),
                der.as_ptr(),
                der.len(),
            )
        };
        if ok == 1 {
            Ok(self)
        } else {
            Err(ErrorStack::get())
        }
    }

    /// Adds an [`X509Ref`] certificate as a trust anchor.
    pub fn add_trust_anchor(&mut self, cert: &X509Ref) -> Result<&mut Self, ErrorStack> {
        let der = cert.to_der()?;
        self.add_trust_anchor_der(&der)
    }

    /// Configures a shared [`PkiSignatureCache`] for verifications using this store.
    pub fn set_signature_cache(&mut self, cache: PkiSignatureCache) -> &mut Self {
        self.sig_cache = Some(cache);
        self.use_default_cache = false;
        self
    }

    /// Disables signature verification caching on the built store.
    pub fn disable_signature_cache(&mut self) -> &mut Self {
        self.sig_cache = None;
        self.use_default_cache = false;
        self
    }

    /// Finalizes the immutable [`PkiTrustStore`].
    #[must_use]
    pub fn build(self) -> PkiTrustStore {
        let mut this = std::mem::ManuallyDrop::new(self);
        let store = this.store;
        let sig_cache = this
            .sig_cache
            .take()
            .or_else(|| this.use_default_cache.then(PkiSignatureCache::new));
        PkiTrustStore {
            inner: Arc::new(PkiTrustStoreInner { store, sig_cache }),
        }
    }
}

/// An immutable BoringSSL `libpki` trust store paired with an optional [`PkiSignatureCache`].
///
/// Cloning shares both the underlying trust anchors and the signature cache across contexts and
/// connectors. Install it via [`crate::ssl::SslContextBuilder::set_pki_trust_store`].
#[derive(Clone)]
pub struct PkiTrustStore {
    inner: Arc<PkiTrustStoreInner>,
}

struct PkiTrustStoreInner {
    store: NonNull<ffi::BSSL_PKI_TRUST_STORE>,
    sig_cache: Option<PkiSignatureCache>,
}

// SAFETY: `BSSL_PKI_TRUST_STORE` wraps an immutable `bssl::TrustStoreInMemory`, whose lookup
// methods (`SyncGetIssuersOf`, `GetTrust`, `GetTrustedMTCIssuerOf`) are read-only and safe to
// invoke concurrently after construction.
unsafe impl Send for PkiTrustStoreInner {}
unsafe impl Sync for PkiTrustStoreInner {}

impl Drop for PkiTrustStoreInner {
    fn drop(&mut self) {
        // SAFETY: Freed once when the final `Arc<PkiTrustStoreInner>` drops.
        unsafe { ffi::BSSL_PKI_TRUST_STORE_free(self.store.as_ptr()) };
    }
}

impl fmt::Debug for PkiTrustStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkiTrustStore")
            .field("signature_cache", &self.inner.sig_cache.is_some())
            .finish_non_exhaustive()
    }
}

impl PkiTrustStore {
    /// Returns the attached [`PkiSignatureCache`], if enabled.
    #[must_use]
    pub fn signature_cache(&self) -> Option<&PkiSignatureCache> {
        self.inner.sig_cache.as_ref()
    }

    /// Verifies a DER-encoded TLS server certificate chain (`certs[0]` leaf, rest intermediates).
    ///
    /// When `host` is `Some`, checks the leaf's SubjectAltName `iPAddress` (if `host` parses as an
    /// IP address) or `dNSName` (RFC 6125 / RFC 9525). When `time_posix` is `None`, validates
    /// against the current wall-clock time.
    pub fn verify_server_cert_der(
        &self,
        certs: &[&[u8]],
        host: Option<&str>,
        time_posix: Option<i64>,
    ) -> Result<(), PkiVerifyError> {
        if certs.is_empty() || certs.len() > MAX_CHAIN_CERTS {
            return Err(PkiVerifyError::InvalidArgs);
        }

        let mut ptrs = Vec::with_capacity(certs.len());
        let mut lens = Vec::with_capacity(certs.len());
        for cert in certs {
            ptrs.push(cert.as_ptr());
            lens.push(cert.len());
        }

        let ip_bytes = host.and_then(|h| h.parse::<IpAddr>().ok());
        let ipv4;
        let ipv6;
        let sig_cache_cbs = self
            .inner
            .sig_cache
            .as_ref()
            .map(PkiSignatureCache::callbacks);

        let mut opts = ffi::BSSL_PKI_VERIFY_OPTIONS {
            trust_store: self.inner.store.as_ptr(),
            sig_cache: sig_cache_cbs.as_ref().map_or(ptr::null(), ptr::from_ref),
            verify_dns: ptr::null(),
            verify_dns_len: 0,
            verify_ip: ptr::null(),
            verify_ip_len: 0,
            time_posix: time_posix.unwrap_or(0),
            has_time: i32::from(time_posix.is_some()),
            max_iteration_count: 0,
            max_path_building_depth: 0,
            min_rsa_modulus_bits: 0,
        };

        if let Some(ip) = ip_bytes {
            match ip {
                IpAddr::V4(v4) => {
                    ipv4 = v4.octets();
                    opts.verify_ip = ipv4.as_ptr();
                    opts.verify_ip_len = ipv4.len();
                }
                IpAddr::V6(v6) => {
                    ipv6 = v6.octets();
                    opts.verify_ip = ipv6.as_ptr();
                    opts.verify_ip_len = ipv6.len();
                }
            }
        } else if let Some(dns) = host {
            opts.verify_dns = dns.as_ptr().cast();
            opts.verify_dns_len = dns.len();
        }

        // SAFETY: All slices, options, and callbacks outlive this synchronous FFI call.
        let status = unsafe {
            ffi::BSSL_PKI_verify_server_cert_der(ptrs.as_ptr(), lens.as_ptr(), certs.len(), &opts)
        };
        PkiVerifyError::from_status(status)
    }

    pub(super) fn verify_ssl(&self, ssl: &SslRef) -> Result<(), SslVerifyError> {
        if ssl.is_server() {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }

        let peer = ssl
            .ex_data(*PKI_VERIFY_PEER_INDEX)
            .ok_or(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
        if matches!(peer, PkiVerifyPeer::Custom) {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }

        let ech_override = ssl.get_ech_name_override().filter(|name| !name.is_empty());

        // SAFETY: `ssl` is borrowed for the custom verify callback and owns the peer cert stack.
        let certs_stack =
            unsafe { ffi::SSL_get0_peer_certificates(ssl.as_ptr()) }.cast::<ffi::OPENSSL_STACK>();
        if certs_stack.is_null() {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }

        // SAFETY: `certs_stack` is a valid `STACK_OF(CRYPTO_BUFFER)`.
        let count = unsafe { ffi::OPENSSL_sk_num(certs_stack) };
        if count == 0 || count > MAX_CHAIN_CERTS {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }

        let mut stack_bufs = [ptr::null::<ffi::CRYPTO_BUFFER>(); STACK_CERT_BUFFERS];
        let mut heap_bufs = Vec::new();
        let buf_ptrs: &mut [*const ffi::CRYPTO_BUFFER] = if count <= STACK_CERT_BUFFERS {
            &mut stack_bufs[..count]
        } else {
            heap_bufs.resize(count, ptr::null());
            &mut heap_bufs
        };

        for (i, slot) in buf_ptrs.iter_mut().enumerate() {
            // SAFETY: `i < count` for `STACK_OF(CRYPTO_BUFFER)`.
            let buf = unsafe { ffi::OPENSSL_sk_value(certs_stack, i) }.cast::<ffi::CRYPTO_BUFFER>();
            if buf.is_null() {
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            }
            *slot = buf;
        }

        let ipv4;
        let ipv6;
        let sig_cache_cbs = self
            .inner
            .sig_cache
            .as_ref()
            .map(PkiSignatureCache::callbacks);

        let mut opts = ffi::BSSL_PKI_VERIFY_OPTIONS {
            trust_store: self.inner.store.as_ptr(),
            sig_cache: sig_cache_cbs.as_ref().map_or(ptr::null(), ptr::from_ref),
            verify_dns: ptr::null(),
            verify_dns_len: 0,
            verify_ip: ptr::null(),
            verify_ip_len: 0,
            time_posix: 0,
            has_time: 0,
            max_iteration_count: 0,
            max_path_building_depth: 0,
            min_rsa_modulus_bits: 0,
        };

        // Per RFC 9849, an ECH rejection verifies the outer server against the ECH public name.
        if let Some(override_name) = ech_override {
            opts.verify_dns = override_name.as_ptr().cast();
            opts.verify_dns_len = override_name.len();
        } else if let PkiVerifyPeer::Host(host) = peer {
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        ipv4 = v4.octets();
                        opts.verify_ip = ipv4.as_ptr();
                        opts.verify_ip_len = ipv4.len();
                    }
                    IpAddr::V6(v6) => {
                        ipv6 = v6.octets();
                        opts.verify_ip = ipv6.as_ptr();
                        opts.verify_ip_len = ipv6.len();
                    }
                }
            } else {
                opts.verify_dns = host.as_ptr().cast();
                opts.verify_dns_len = host.len();
            }
        }

        // SAFETY: `buf_ptrs`, `opts`, and `sig_cache_cbs` remain valid for the duration of the call.
        let status = unsafe {
            ffi::BSSL_PKI_verify_server_cert_buffers(buf_ptrs.as_ptr(), buf_ptrs.len(), &opts)
        };
        PkiVerifyError::from_status(status)
            .map_err(|err| SslVerifyError::Invalid(err.into_ssl_alert()))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::rc::Rc;

    use super::*;
    use crate::asn1::Asn1Time;
    use crate::bn::BigNum;
    use crate::ec::{EcGroup, EcKey};
    use crate::hash::MessageDigest;
    use crate::nid::Nid;
    use crate::pkey::{PKey, Private};
    use crate::ssl::{
        HandshakeError, MidHandshakeSslStream, SslAcceptor, SslConnector, SslMethod, SslStream,
    };
    use crate::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use crate::x509::{X509NameBuilder, X509};

    #[derive(Debug)]
    struct PipeEnd {
        rx: Rc<RefCell<VecDeque<u8>>>,
        tx: Rc<RefCell<VecDeque<u8>>>,
    }

    impl PipeEnd {
        fn pair() -> (Self, Self) {
            let a_to_b = Rc::new(RefCell::new(VecDeque::new()));
            let b_to_a = Rc::new(RefCell::new(VecDeque::new()));
            (
                Self {
                    rx: b_to_a.clone(),
                    tx: a_to_b.clone(),
                },
                Self {
                    rx: a_to_b,
                    tx: b_to_a,
                },
            )
        }
    }

    impl Read for PipeEnd {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut rx = self.rx.borrow_mut();
            if rx.is_empty() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let n = buf.len().min(rx.len());
            for slot in &mut buf[..n] {
                *slot = rx.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for PipeEnd {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.borrow_mut().extend(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn generate_ec_key(nid: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(nid).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn make_name(cn: &str) -> crate::x509::X509Name {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        name.build()
    }

    fn make_ca(
        cn: &str,
        key: &PKey<Private>,
        issuer_cert: Option<&X509Ref>,
        issuer_key: &PKey<Private>,
        serial: u32,
        digest: MessageDigest,
    ) -> X509 {
        let subject = make_name(cn);
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&subject).unwrap();
        builder
            .set_issuer_name(issuer_cert.map_or(&subject, X509Ref::subject_name))
            .unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(10).unwrap())
            .unwrap();
        let bc = BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(&bc).unwrap();
        let ku = KeyUsage::new().critical().key_cert_sign().build().unwrap();
        builder.append_extension(&ku).unwrap();
        builder.sign(issuer_key, digest).unwrap();
        builder.build()
    }

    fn make_leaf(
        cn: &str,
        dns: &str,
        ip: &str,
        key: &PKey<Private>,
        issuer_cert: &X509Ref,
        issuer_key: &PKey<Private>,
    ) -> X509 {
        let subject = make_name(cn);
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(3).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&subject).unwrap();
        builder.set_issuer_name(issuer_cert.subject_name()).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(10).unwrap())
            .unwrap();
        let bc = BasicConstraints::new().critical().build().unwrap();
        builder.append_extension(&bc).unwrap();
        let eku = ExtendedKeyUsage::new().server_auth().build().unwrap();
        builder.append_extension(&eku).unwrap();
        let san = SubjectAlternativeName::new()
            .dns(dns)
            .ip(ip)
            .build(&builder.x509v3_context(Some(issuer_cert), None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(issuer_key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    fn make_chain() -> (X509, X509, X509, PKey<Private>) {
        let root_key = generate_ec_key(Nid::SECP384R1);
        let inter_key = generate_ec_key(Nid::X9_62_PRIME256V1);
        let leaf_key = generate_ec_key(Nid::X9_62_PRIME256V1);

        let root = make_ca(
            "pki-test-root",
            &root_key,
            None,
            &root_key,
            1,
            MessageDigest::sha384(),
        );
        let inter = make_ca(
            "pki-test-inter",
            &inter_key,
            Some(&root),
            &root_key,
            2,
            MessageDigest::sha384(),
        );
        let leaf = make_leaf(
            "pki-test-leaf",
            "*.pki.test",
            "127.0.0.1",
            &leaf_key,
            &inter,
            &inter_key,
        );
        (root, inter, leaf, leaf_key)
    }

    fn acceptor(leaf: &X509, inter: &X509, key: &PKey<Private>) -> SslAcceptor {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(leaf).unwrap();
        acceptor.add_extra_chain_cert(inter.clone()).unwrap();
        acceptor.set_private_key(key).unwrap();
        acceptor.build()
    }

    fn connector(method: SslMethod, store: &PkiTrustStore) -> SslConnector {
        let mut builder = SslConnector::bare_builder(method).unwrap();
        builder.set_pki_trust_store(store);
        builder.build()
    }

    fn handshake<F>(
        client: &SslConnector,
        server: &SslAcceptor,
        host: &str,
        configure: F,
    ) -> Result<SslStream<PipeEnd>, String>
    where
        F: FnOnce(&mut crate::ssl::ConnectConfiguration),
    {
        let (client_io, server_io) = PipeEnd::pair();
        let mut cfg = client.configure().unwrap();
        configure(&mut cfg);

        let mut client_hs: Result<SslStream<PipeEnd>, MidHandshakeSslStream<PipeEnd>> =
            Err(cfg.setup_connect(host, client_io).unwrap());
        let mut server_hs: Result<SslStream<PipeEnd>, MidHandshakeSslStream<PipeEnd>> =
            Err(server.setup_accept(server_io).unwrap());

        for _ in 0..32 {
            if let Err(mid) = client_hs {
                client_hs = match mid.handshake() {
                    Ok(stream) => Ok(stream),
                    Err(HandshakeError::WouldBlock(mid)) => Err(mid),
                    Err(err) => return Err(format!("{err:?}")),
                };
            }
            if let Err(mid) = server_hs {
                server_hs = match mid.handshake() {
                    Ok(stream) => Ok(stream),
                    Err(HandshakeError::WouldBlock(mid)) => Err(mid),
                    Err(err) => return Err(format!("server: {err:?}")),
                };
            }
            if client_hs.is_ok() && server_hs.is_ok() {
                return Ok(client_hs.ok().unwrap());
            }
        }
        Err("handshake did not finish".to_owned())
    }

    #[test]
    fn pki_trust_store_verifies_chain_caches_signatures_and_fails_closed() {
        let (root, inter, leaf, leaf_key) = make_chain();
        let server = acceptor(&leaf, &inter, &leaf_key);

        let shared_sig_cache = PkiSignatureCache::new();
        let mut builder = PkiTrustStoreBuilder::new().unwrap();
        builder
            .add_trust_anchor(&root)
            .unwrap()
            .set_signature_cache(shared_sig_cache.clone());
        let store = builder.build();

        // Standard TLS method and zero-X509-object TLS_with_buffers_method both work.
        let conn_x509 = connector(SslMethod::tls(), &store);
        // SAFETY: `PkiTrustStore` uses `CRYPTO_BUFFER`s and never calls legacy X.509 APIs.
        let conn_buffers = connector(unsafe { SslMethod::tls_with_buffer() }, &store);

        handshake(&conn_x509, &server, "api.pki.test", |_| {}).unwrap();
        assert_eq!(shared_sig_cache.stores(), 2);
        assert_eq!(shared_sig_cache.hits(), 0);

        // Second handshake via zero-X509 buffers connector hits both cached signatures.
        handshake(&conn_buffers, &server, "web.pki.test", |_| {}).unwrap();
        assert_eq!(shared_sig_cache.stores(), 2);
        assert_eq!(shared_sig_cache.hits(), 2);

        // A separate PkiTrustStore sharing the signature cache also gets signature hits.
        let mut builder2 = PkiTrustStoreBuilder::new().unwrap();
        builder2
            .add_trust_anchor(&root)
            .unwrap()
            .set_signature_cache(shared_sig_cache.clone());
        let store2 = builder2.build();
        handshake(
            &connector(SslMethod::tls(), &store2),
            &server,
            "127.0.0.1",
            |_| {},
        )
        .unwrap();
        assert_eq!(shared_sig_cache.stores(), 2);
        assert_eq!(shared_sig_cache.hits(), 4);

        // Wrong hostname / IP / multi-label wildcard must fail even with a warm sig cache.
        for bad_host in ["other.test", "pki.test", "a.b.pki.test", "127.0.0.2"] {
            let err = handshake(&conn_buffers, &server, bad_host, |_| {}).unwrap_err();
            assert!(
                err.contains("CERTIFICATE_VERIFY_FAILED"),
                "{bad_host}: {err}"
            );
        }

        // Disabling hostname verification allows a non-matching host when the chain is trusted.
        handshake(&conn_buffers, &server, "other.test", |cfg| {
            cfg.set_verify_hostname(false);
        })
        .unwrap();

        // Untrusted store must still reject even when sharing the warm signature cache.
        let mut untrusted_builder = PkiTrustStoreBuilder::new().unwrap();
        untrusted_builder.set_signature_cache(shared_sig_cache.clone());
        let untrusted_store = untrusted_builder.build();
        let err = handshake(
            &connector(SslMethod::tls(), &untrusted_store),
            &server,
            "api.pki.test",
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        // Touching verify_param_mut() fails closed so X509_VERIFY_PARAM edits are never ignored.
        let err = handshake(&conn_x509, &server, "api.pki.test", |cfg| {
            let _ = cfg.verify_param_mut();
        })
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");
    }

    #[test]
    fn pki_direct_verify_time_bounds_and_sig_cache_eviction() {
        let (root, inter, leaf, _) = make_chain();
        let root_der = root.to_der().unwrap();
        let inter_der = inter.to_der().unwrap();
        let leaf_der = leaf.to_der().unwrap();

        let mut builder = PkiTrustStoreBuilder::new().unwrap();
        builder.add_trust_anchor_der(&root_der).unwrap();
        let store = builder.build();
        let sig_cache = store.signature_cache().unwrap();

        let chain = [leaf_der.as_slice(), inter_der.as_slice()];
        store
            .verify_server_cert_der(&chain, Some("sub.pki.test"), None)
            .unwrap();
        assert_eq!(sig_cache.stores(), 2);
        assert_eq!(sig_cache.hits(), 0);

        // Expired and not-yet-valid timestamps fail even after signature cache is warm.
        assert_eq!(
            store.verify_server_cert_der(&chain, Some("sub.pki.test"), Some(1_000_000_000)),
            Err(PkiVerifyError::NotYetValid)
        );
        assert_eq!(
            store.verify_server_cert_der(&chain, Some("sub.pki.test"), Some(4_000_000_000)),
            Err(PkiVerifyError::Expired)
        );

        // Verify FIFO shard eviction and that invalid results are never stored.
        let cache = PkiSignatureCache::new();
        let cbs = cache.callbacks();
        let bad_key = [0xAAu8; 32];
        unsafe {
            (cbs.store.unwrap())(
                cbs.ctx,
                bad_key.as_ptr(),
                bad_key.len(),
                ffi::bssl_pki_sig_cache_value_t::bssl_pki_sig_cache_invalid,
            );
        }
        assert_eq!(cache.len(), 0);

        for i in 0..(SHARD_CAPACITY + 5) {
            let mut key = [0u8; 32];
            // Pin all keys to shard 0.
            key[1..9].copy_from_slice(&(i as u64).to_le_bytes());
            cache.inner.store_valid(key);
        }
        assert_eq!(cache.len(), SHARD_CAPACITY);
        let evicted = [0u8; 32];
        assert!(!cache.inner.check(&evicted));
    }
}
