use std::collections::HashMap;
use std::slice;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foreign_types::ForeignTypeRef;

use crate::ex_data::Index;
use crate::ffi;
use crate::sha::Sha256;
use crate::ssl::{
    Ssl, SslContext, SslRef, SslVerifyError, CERT_VERIFY_INDEX, SSL_VERIFY_STORE_INDEX,
    VERIFY_STORE_INDEX,
};
use crate::stack::StackRef;
use crate::x509::store::{X509Store, X509StoreRef};
use crate::x509::X509;

const SHARDS: usize = 16;
const SHARD_CAPACITY: usize = 64;
const CACHE_TTL_SECS: i64 = 300;
const CACHE_TTL: Duration = Duration::from_secs(CACHE_TTL_SECS as u64);

pub(super) static VERIFY_CACHE_ENABLED_INDEX: LazyLock<Index<SslContext, ()>> =
    LazyLock::new(|| SslContext::new_ex_index().unwrap());
pub(super) static VERIFY_PEER_INDEX: LazyLock<Index<Ssl, VerifyPeer>> =
    LazyLock::new(|| Ssl::new_ex_index().unwrap());

pub(super) enum VerifyPeer {
    SkipHostname,
    Host(Box<str>),
    Custom,
}

/// An immutable [`X509Store`] paired with a sharded, bounded verification cache.
///
/// Cloning shares both the underlying store and its verification cache across
/// contexts and connectors. Install it via [`crate::ssl::SslContextBuilder::set_cached_cert_store`].
#[derive(Clone)]
pub struct CachedCertStore {
    store: X509Store,
    cache: Arc<VerifyCache>,
}

pub(super) struct VerifyCache {
    store_ptr: usize,
    shards: [RwLock<HashMap<[u8; 32], CacheEntry>>; SHARDS],
    #[cfg(test)]
    hits: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy)]
struct CacheEntry {
    valid_from: i64,
    expires_at: i64,
    inserted_at: Instant,
}

impl CachedCertStore {
    /// Wraps an immutable [`X509Store`] with a fresh verification cache.
    #[must_use]
    pub fn new(store: X509Store) -> Self {
        let store_ptr = store.as_ptr() as usize;
        Self {
            store,
            cache: Arc::new(VerifyCache::new(store_ptr)),
        }
    }

    /// Returns a reference to the underlying [`X509StoreRef`].
    #[must_use]
    pub fn store(&self) -> &X509StoreRef {
        &self.store
    }

    pub(super) fn cache(&self) -> &Arc<VerifyCache> {
        &self.cache
    }
}

impl VerifyCache {
    fn new(store_ptr: usize) -> Self {
        Self {
            store_ptr,
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn verify(&self, ssl: &SslRef) -> Result<(), SslVerifyError> {
        let Some((key, now_wall, now_mono)) = self.prepare(ssl) else {
            return ssl.verify_peer_cert_chain().map_err(Into::into);
        };

        if self.lookup(&key, now_wall, now_mono) {
            #[cfg(test)]
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }

        ssl.verify_peer_cert_chain()?;

        if let Some(entry) = CacheEntry::from_ssl(ssl, now_wall, now_mono) {
            self.insert(key, entry, now_wall, now_mono);
        }

        Ok(())
    }

    fn prepare(&self, ssl: &SslRef) -> Option<([u8; 32], i64, Instant)> {
        let context = ssl.ssl_context();
        if ssl.is_server() || !context.has_x509_support() {
            return None;
        }

        // Fail closed if the store was replaced or any custom verify hook/store was installed.
        if context.cert_store().as_ptr() as usize != self.store_ptr
            || ssl
                .ex_data(*SSL_VERIFY_STORE_INDEX)
                .is_some_and(Option::is_some)
            || context.ex_data(*VERIFY_STORE_INDEX).is_some()
            || context.ex_data(*CERT_VERIFY_INDEX).is_some()
        {
            return None;
        }
        // SAFETY: `ssl` is a valid connection.
        if unsafe { ffi::SSL_get_verify_callback(ssl.as_ptr()) }.is_some() {
            return None;
        }

        let peer = ssl.ex_data(*VERIFY_PEER_INDEX)?;
        if matches!(peer, VerifyPeer::Custom) {
            return None;
        }

        // SAFETY: `ssl` uses the X.509 method and owns its verify param.
        let (flags, depth) = unsafe {
            let param = ffi::SSL_get0_param(ssl.as_ptr());
            if param.is_null() {
                return None;
            }
            (
                ffi::X509_VERIFY_PARAM_get_flags(param),
                ffi::X509_VERIFY_PARAM_get_depth(param),
            )
        };
        if (flags & ffi::X509_V_FLAG_USE_CHECK_TIME as libc::c_ulong) != 0 {
            return None;
        }

        let key = cache_key(ssl, peer, flags, depth)?;
        let now_wall = unix_secs()?;
        let now_mono = Instant::now();
        Some((key, now_wall, now_mono))
    }

    #[inline]
    fn shard(&self, key: &[u8; 32]) -> &RwLock<HashMap<[u8; 32], CacheEntry>> {
        const { assert!(SHARDS.is_power_of_two()) };
        &self.shards[(key[0] as usize) & (SHARDS - 1)]
    }

    fn lookup(&self, key: &[u8; 32], now_wall: i64, now_mono: Instant) -> bool {
        let shard = self.shard(key).read().unwrap_or_else(|e| e.into_inner());
        shard
            .get(key)
            .is_some_and(|entry| entry.is_valid(now_wall, now_mono))
    }

    fn insert(&self, key: [u8; 32], entry: CacheEntry, now_wall: i64, now_mono: Instant) {
        let mut shard = self.shard(&key).write().unwrap_or_else(|e| e.into_inner());
        if shard.len() >= SHARD_CAPACITY && !shard.contains_key(&key) {
            shard.retain(|_, existing| existing.is_valid(now_wall, now_mono));
            if shard.len() >= SHARD_CAPACITY {
                if let Some(&oldest) = shard
                    .iter()
                    .min_by_key(|(_, existing)| existing.inserted_at)
                    .map(|(k, _)| k)
                {
                    shard.remove(&oldest);
                }
            }
        }
        shard.insert(key, entry);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    #[cfg(test)]
    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl CacheEntry {
    fn from_ssl(ssl: &SslRef, verified_at: i64, inserted_at: Instant) -> Option<Self> {
        let (not_before, not_after) = chain_validity(ssl)?;
        let valid_from = verified_at.max(not_before);
        let expires_at = not_after.min(verified_at.saturating_add(CACHE_TTL_SECS));
        (valid_from < expires_at).then_some(Self {
            valid_from,
            expires_at,
            inserted_at,
        })
    }

    fn is_valid(&self, now_wall: i64, now_mono: Instant) -> bool {
        now_wall >= self.valid_from
            && now_wall < self.expires_at
            && now_mono.saturating_duration_since(self.inserted_at) < CACHE_TTL
    }
}

fn cache_key(
    ssl: &SslRef,
    peer: &VerifyPeer,
    flags: libc::c_ulong,
    depth: libc::c_int,
) -> Option<[u8; 32]> {
    // SAFETY: `ssl` is borrowed for the callback and owns the session's peer cert buffers.
    let certs =
        unsafe { ffi::SSL_get0_peer_certificates(ssl.as_ptr()) }.cast::<ffi::OPENSSL_STACK>();
    if certs.is_null() {
        return None;
    }
    // SAFETY: `certs` is a valid `STACK_OF(CRYPTO_BUFFER)`.
    let count = unsafe { ffi::OPENSSL_sk_num(certs) };
    if count == 0 {
        return None;
    }

    let mut hasher = Sha256::new();
    match peer {
        VerifyPeer::SkipHostname => hasher.update(&[0]),
        VerifyPeer::Host(host) => {
            hasher.update(&[1]);
            hasher.update(&(host.len() as u64).to_le_bytes());
            hasher.update(host.as_bytes());
        }
        VerifyPeer::Custom => return None,
    }

    #[allow(clippy::useless_conversion)]
    hasher.update(&u64::from(flags).to_le_bytes());
    hasher.update(&depth.to_le_bytes());

    match ssl.get_ech_name_override().filter(|name| !name.is_empty()) {
        None => hasher.update(&[0]),
        Some(name) => {
            hasher.update(&[1]);
            hasher.update(&(name.len() as u64).to_le_bytes());
            hasher.update(name);
        }
    }

    hasher.update(&(count as u64).to_le_bytes());
    for i in 0..count {
        // SAFETY: `i < count` and each element is a `CRYPTO_BUFFER *` owned by the session.
        let bytes = unsafe {
            let buf = ffi::OPENSSL_sk_value(certs, i).cast::<ffi::CRYPTO_BUFFER>();
            if buf.is_null() {
                return None;
            }
            let len = ffi::CRYPTO_BUFFER_len(buf);
            let data = ffi::CRYPTO_BUFFER_data(buf);
            if len == 0 || data.is_null() {
                return None;
            }
            slice::from_raw_parts(data, len)
        };
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }

    Some(hasher.finish())
}

fn chain_validity(ssl: &SslRef) -> Option<(i64, i64)> {
    // SAFETY: `ssl` uses the X.509 method and the session owns the chain during verification.
    let chain = unsafe { ffi::SSL_get_peer_full_cert_chain(ssl.as_ptr()) };
    if chain.is_null() {
        return None;
    }
    // SAFETY: `chain` is a non-null `STACK_OF(X509)`.
    let chain = unsafe { StackRef::<X509>::from_ptr(chain) };
    if chain.is_empty() {
        return None;
    }

    let mut latest_not_before = i64::MIN;
    let mut earliest_not_after = i64::MAX;
    for cert in chain {
        let mut not_before = 0;
        let mut not_after = 0;
        // SAFETY: `cert` is valid and both outputs are valid pointers.
        let ok = unsafe {
            ffi::ASN1_TIME_to_posix(cert.not_before().as_ptr(), &mut not_before) == 1
                && ffi::ASN1_TIME_to_posix(cert.not_after().as_ptr(), &mut not_after) == 1
        };
        if !ok {
            return None;
        }
        latest_not_before = latest_not_before.max(not_before);
        earliest_not_after = earliest_not_after.min(not_after);
    }
    (latest_not_before < earliest_not_after).then_some((latest_not_before, earliest_not_after))
}

fn unix_secs() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_secs()).ok()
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
    use crate::x509::extension::SubjectAlternativeName;
    use crate::x509::store::X509StoreBuilder;
    use crate::x509::X509NameBuilder;

    #[derive(Clone, Debug)]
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

    fn self_signed(dns_name: &str) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "btls cache test")
            .unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(dns_name)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();

        (builder.build(), key)
    }

    fn acceptor(cert: &X509, key: &PKey<Private>) -> SslAcceptor {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(cert).unwrap();
        acceptor.set_private_key(key).unwrap();
        acceptor.build()
    }

    fn connector(store: &CachedCertStore) -> SslConnector {
        let mut builder = SslConnector::bare_builder(SslMethod::tls()).unwrap();
        builder.set_cached_cert_store(store);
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
    fn cached_cert_store_hits_isolates_and_fails_closed() {
        let (cert, key) = self_signed("btls-cache.test");
        let server = acceptor(&cert, &key);

        let mut store_builder = X509StoreBuilder::new().unwrap();
        store_builder.add_cert(&cert).unwrap();
        let cached_store = CachedCertStore::new(store_builder.build());

        // Separate connectors sharing one CachedCertStore share cache entries without caller ex_data.
        let conn_a = connector(&cached_store);
        let conn_b = connector(&cached_store);
        assert_eq!(cached_store.cache.len(), 0);
        assert_eq!(cached_store.cache.hits(), 0);

        handshake(&conn_a, &server, "btls-cache.test", |_| {}).unwrap();
        assert_eq!(cached_store.cache.len(), 1);
        assert_eq!(cached_store.cache.hits(), 0);

        let hit = handshake(&conn_b, &server, "btls-cache.test", |_| {}).unwrap();
        assert!(hit.ssl().verify_result().is_ok());
        assert_eq!(cached_store.cache.len(), 1);
        assert_eq!(cached_store.cache.hits(), 1);

        // Wrong hostname fails and is neither served from cache nor cached.
        let err = handshake(&conn_b, &server, "other.test", |_| {}).unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");
        assert_eq!(cached_store.cache.len(), 1);
        assert_eq!(cached_store.cache.hits(), 1);

        // verify_hostname(false) uses an isolated SkipHostname key.
        handshake(&conn_a, &server, "other.test", |cfg| {
            cfg.set_verify_hostname(false);
        })
        .unwrap();
        assert_eq!(cached_store.cache.len(), 2);
        assert_eq!(cached_store.cache.hits(), 1);

        handshake(&conn_b, &server, "other.test", |cfg| {
            cfg.set_verify_hostname(false);
        })
        .unwrap();
        assert_eq!(cached_store.cache.len(), 2);
        assert_eq!(cached_store.cache.hits(), 2);

        // Touching verify_param_mut() fails closed and bypasses the cache.
        let err = handshake(&conn_a, &server, "btls-cache.test", |cfg| {
            cfg.set_verify_hostname(false);
            cfg.verify_param_mut().set_host("wrong.test").unwrap();
        })
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");
        assert_eq!(cached_store.cache.len(), 2);
        assert_eq!(cached_store.cache.hits(), 2);

        handshake(&conn_a, &server, "btls-cache.test", |cfg| {
            let _ = cfg.verify_param_mut();
        })
        .unwrap();
        assert_eq!(cached_store.cache.len(), 2);
        assert_eq!(cached_store.cache.hits(), 2);

        // Separate CachedCertStore has an isolated cache.
        let mut store_builder2 = X509StoreBuilder::new().unwrap();
        store_builder2.add_cert(&cert).unwrap();
        let separate = CachedCertStore::new(store_builder2.build());
        handshake(&connector(&separate), &server, "btls-cache.test", |_| {}).unwrap();
        assert_eq!(separate.cache.len(), 1);
        assert_eq!(separate.cache.hits(), 0);
    }

    #[test]
    fn verify_cache_expiry_clock_jump_and_eviction() {
        let cache = VerifyCache::new(1);
        let base_mono = Instant::now();
        let base_wall = 1_700_000_000;
        let make_key = |id: u8| {
            let mut key = [0u8; 32];
            key[1] = id;
            key
        };

        let key0 = make_key(0);
        cache.insert(
            key0,
            CacheEntry {
                valid_from: base_wall,
                expires_at: base_wall + CACHE_TTL_SECS,
                inserted_at: base_mono,
            },
            base_wall,
            base_mono,
        );
        assert!(cache.lookup(&key0, base_wall, base_mono));
        assert!(!cache.lookup(&key0, base_wall - 1, base_mono));
        assert!(!cache.lookup(&key0, base_wall + CACHE_TTL_SECS, base_mono));
        assert!(!cache.lookup(&key0, base_wall, base_mono + CACHE_TTL));

        for i in 1..SHARD_CAPACITY as u8 {
            let t = base_mono + Duration::from_secs(u64::from(i));
            cache.insert(
                make_key(i),
                CacheEntry {
                    valid_from: base_wall,
                    expires_at: base_wall + CACHE_TTL_SECS,
                    inserted_at: t,
                },
                base_wall,
                t,
            );
        }
        assert_eq!(cache.len(), SHARD_CAPACITY);

        let extra_mono = base_mono + Duration::from_secs(100);
        cache.insert(
            make_key(200),
            CacheEntry {
                valid_from: base_wall,
                expires_at: base_wall + CACHE_TTL_SECS,
                inserted_at: extra_mono,
            },
            base_wall,
            extra_mono,
        );
        assert_eq!(cache.len(), SHARD_CAPACITY);
        assert!(!cache.lookup(&key0, base_wall, extra_mono));
        assert!(cache.lookup(&make_key(200), base_wall, extra_mono));
    }
}
