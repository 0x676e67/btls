#![allow(
    clippy::missing_safety_doc,
    clippy::redundant_static_lifetimes,
    clippy::too_many_arguments,
    clippy::unreadable_literal,
    clippy::upper_case_acronyms,
    improper_ctypes,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unused_imports
)]

use std::convert::TryInto;
use std::ffi::c_void;
use std::os::raw::{c_char, c_int, c_uint, c_ulong};

#[allow(
    clippy::derive_partial_eq_without_eq,
    clippy::manual_div_ceil,
    clippy::ptr_offset_with_cast,
    clippy::useless_transmute,
    dead_code,
    unknown_lints,
    unnecessary_transmutes
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

// explicitly require presence of some symbols to check if the bindings worked
pub use generated::{ssl_compliance_policy_t, ERR_add_error_data, SSL_set1_groups}; // if these are missing, your include path is incorrect or has a wrong version of boringssl
pub use generated::{BIO_new, OPENSSL_free, SSL_ERROR_NONE}; // if these are missing, your include path is incorrect
#[cfg(feature = "fips")]
pub use generated::{FIPS_mode, SSL_CTX_set_compliance_policy}; // your include path is incorrect or has a version of boringssl without FIPS support
#[cfg(feature = "mlkem")]
pub use generated::{MLKEM768_encap, MLKEM768_private_key_from_seed}; // your include path is incorrect or has a version of boringssl without mlkem support
#[cfg(feature = "rpk")]
pub use generated::{SSL_CREDENTIAL_new_raw_public_key_empty, SSL_CREDENTIAL_set1_spki}; // your include path is incorrect or has a version of boringssl without rpk support

#[cfg(not(feature = "fips"))]
pub use generated::{SSL_seal_app_data, SSL_seal_app_data_limits}; // your include path is incorrect or has a version of boringssl without patch 0011 (seal-app-data)

#[cfg(not(feature = "fips"))]
pub use generated::{SSL_CTX_set_ech_grease_callback, SSL_set_ech_grease_callback}; // your include path is incorrect or has a version of boringssl without patch 0013 (ech-grease-payload-policy)

#[cfg(not(feature = "fips"))]
pub use generated::SSL_open_app_data; // your include path is incorrect or has a version of boringssl without patch 0014 (open-app-data)

#[cfg(not(feature = "fips"))]
pub use generated::{BSSL_PKI_TRUST_STORE_new, BSSL_PKI_verify_server_cert_buffers}; // your include path is incorrect or has a version of boringssl without patch 0015 (pki-c-api)

pub use generated::*;
#[cfg(target_pointer_width = "64")]
pub type BN_ULONG = u64;
#[cfg(target_pointer_width = "32")]
pub type BN_ULONG = u32;

#[must_use]
pub const fn ERR_PACK(l: c_int, f: c_int, r: c_int) -> c_ulong {
    ((l as c_ulong & 0x0FF) << 24) | ((f as c_ulong & 0xFFF) << 12) | (r as c_ulong & 0xFFF)
}

#[must_use]
pub const fn ERR_GET_LIB(l: c_uint) -> c_int {
    ((l >> 24) & 0x0FF) as c_int
}

#[must_use]
pub const fn ERR_GET_FUNC(l: c_uint) -> c_int {
    ((l >> 12) & 0xFFF) as c_int
}

#[must_use]
pub const fn ERR_GET_REASON(l: c_uint) -> c_int {
    (l & 0xFFF) as c_int
}

pub fn init() {
    unsafe {
        CRYPTO_library_init();
    }
}

// CBS_init is inline in BoringSSL, so bindgen can't generate bindings for it.
#[inline]
#[must_use]
pub fn cbs_init(data: &[u8]) -> CBS {
    CBS {
        data: data.as_ptr(),
        len: data.len(),
    }
}

pub mod internal {
    // BoringSSL now exposes this in the public `openssl/tls_prf.h`, so bindgen
    // generates it; kept as a re-export so the old path still works.
    pub use super::CRYPTO_tls1_prf;
}
