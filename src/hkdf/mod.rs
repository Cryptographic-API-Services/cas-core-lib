//! HKDF (RFC 5869) with HMAC-SHA-256 and HMAC-SHA-512, through cas-lib's
//! `CASHKDF`: `extract` (salt + input keying material -> pseudorandom key),
//! `expand` (pseudorandom key + info -> `output_length` bytes) and `derive`
//! (both).
//!
//! HKDF is for secrets that are already random, such as a Diffie-Hellman or
//! KEM shared secret. It is not a password hash. An empty salt means no salt
//! (RFC 5869's `HashLen` zero bytes). SHA-256 gives a 32-byte PRK and up to
//! 8160 bytes of output; SHA-512 a 64-byte PRK and up to 16320 bytes.

use cas_lib::error::CasResult;
use cas_lib::kdf::cas_hkdf::{CASHkdfSha256, CASHkdfSha512, CASHKDF};
use libc::c_uchar;

use self::types::HkdfResult;
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};

mod types;

fn into_result(result: CasResult<Vec<u8>>) -> HkdfResult {
    match result {
        Ok(key) => HkdfResult { key_ptr: export_bytes(&key), length: key.len(), error_code: 0 },
        Err(e) => HkdfResult { key_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

fn extract<H: CASHKDF>(salt: *const c_uchar, salt_length: usize, ikm: *const c_uchar, ikm_length: usize) -> HkdfResult {
    into_result((|| Ok(H::extract(bytes_from_ffi(salt, salt_length)?, bytes_from_ffi(ikm, ikm_length)?)))())
}

fn expand<H: CASHKDF>(
    prk: *const c_uchar,
    prk_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    into_result((|| H::expand(bytes_from_ffi(prk, prk_length)?, bytes_from_ffi(info, info_length)?, output_length))())
}

fn derive<H: CASHKDF>(
    salt: *const c_uchar,
    salt_length: usize,
    ikm: *const c_uchar,
    ikm_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    into_result((|| {
        H::derive(
            bytes_from_ffi(salt, salt_length)?,
            bytes_from_ffi(ikm, ikm_length)?,
            bytes_from_ffi(info, info_length)?,
            output_length,
        )
    })())
}

/// HKDF-SHA-256 Extract: the 32-byte pseudorandom key for `ikm` and `salt`
/// (empty for none).
#[no_mangle]
pub extern "C" fn hkdf_sha256_extract(salt: *const c_uchar, salt_length: usize, ikm: *const c_uchar, ikm_length: usize) -> HkdfResult {
    extract::<CASHkdfSha256>(salt, salt_length, ikm, ikm_length)
}

/// HKDF-SHA-256 Expand: `output_length` bytes (1 to 8160) from a PRK of at
/// least 32 bytes, bound to `info`.
#[no_mangle]
pub extern "C" fn hkdf_sha256_expand(
    prk: *const c_uchar,
    prk_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    expand::<CASHkdfSha256>(prk, prk_length, info, info_length, output_length)
}

/// HKDF-SHA-256 Extract then Expand: `output_length` bytes (1 to 8160) from
/// `ikm`, `salt` (empty for none) and `info`.
#[no_mangle]
pub extern "C" fn hkdf_sha256_derive(
    salt: *const c_uchar,
    salt_length: usize,
    ikm: *const c_uchar,
    ikm_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    derive::<CASHkdfSha256>(salt, salt_length, ikm, ikm_length, info, info_length, output_length)
}

/// HKDF-SHA-512 Extract: the 64-byte pseudorandom key for `ikm` and `salt`
/// (empty for none).
#[no_mangle]
pub extern "C" fn hkdf_sha512_extract(salt: *const c_uchar, salt_length: usize, ikm: *const c_uchar, ikm_length: usize) -> HkdfResult {
    extract::<CASHkdfSha512>(salt, salt_length, ikm, ikm_length)
}

/// HKDF-SHA-512 Expand: `output_length` bytes (1 to 16320) from a PRK of at
/// least 64 bytes, bound to `info`.
#[no_mangle]
pub extern "C" fn hkdf_sha512_expand(
    prk: *const c_uchar,
    prk_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    expand::<CASHkdfSha512>(prk, prk_length, info, info_length, output_length)
}

/// HKDF-SHA-512 Extract then Expand: `output_length` bytes (1 to 16320) from
/// `ikm`, `salt` (empty for none) and `info`.
#[no_mangle]
pub extern "C" fn hkdf_sha512_derive(
    salt: *const c_uchar,
    salt_length: usize,
    ikm: *const c_uchar,
    ikm_length: usize,
    info: *const c_uchar,
    info_length: usize,
    output_length: usize,
) -> HkdfResult {
    derive::<CASHkdfSha512>(salt, salt_length, ikm, ikm_length, info, info_length, output_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;

    type Extract = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize) -> HkdfResult;
    type Expand = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, usize) -> HkdfResult;
    type Derive = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, *const c_uchar, usize, usize) -> HkdfResult;
    const VARIANTS: [(usize, Extract, Expand, Derive); 2] = [
        (32, hkdf_sha256_extract, hkdf_sha256_expand, hkdf_sha256_derive),
        (64, hkdf_sha512_extract, hkdf_sha512_expand, hkdf_sha512_derive),
    ];

    fn take(result: HkdfResult) -> Vec<u8> {
        assert_eq!(0, result.error_code);
        let bytes = take_bytes(result.key_ptr, result.length);
        free_bytes(result.key_ptr);
        bytes
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 5869 test case 1 (SHA-256).
    #[test]
    fn hkdf_sha256_rfc5869_test() {
        let ikm = [0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = take(hkdf_sha256_extract(salt.as_ptr(), salt.len(), ikm.as_ptr(), ikm.len()));
        assert_eq!(hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), prk);
        let okm = take(hkdf_sha256_expand(prk.as_ptr(), prk.len(), info.as_ptr(), info.len(), 42));
        let expected = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        assert_eq!(expected, okm);
        let derived = take(hkdf_sha256_derive(salt.as_ptr(), salt.len(), ikm.as_ptr(), ikm.len(), info.as_ptr(), info.len(), 42));
        assert_eq!(expected, derived);
    }

    #[test]
    fn hkdf_extract_then_expand_equals_derive_test() {
        let ikm = b"shared secret from a key exchange";
        let info = b"cas-core-lib hkdf test";
        for (hash_len, extract, expand, derive) in VARIANTS {
            // No salt (a null pointer with length 0), then a real one.
            for salt in [&[][..], b"some salt"] {
                let salt_ptr = if salt.is_empty() { std::ptr::null() } else { salt.as_ptr() };
                let prk = take(extract(salt_ptr, salt.len(), ikm.as_ptr(), ikm.len()));
                assert_eq!(hash_len, prk.len());
                for length in [1, hash_len, 255 * hash_len] {
                    let okm = take(expand(prk.as_ptr(), prk.len(), info.as_ptr(), info.len(), length));
                    let derived = take(derive(salt_ptr, salt.len(), ikm.as_ptr(), ikm.len(), info.as_ptr(), info.len(), length));
                    assert_eq!(length, okm.len());
                    assert_eq!(okm, derived);
                }
            }
        }
    }

    #[test]
    fn hkdf_errors_test() {
        let code = |e: CasError| cas_error_code(&e);
        let ikm = b"input keying material";
        for (hash_len, extract, expand, derive) in VARIANTS {
            let prk = take(extract(std::ptr::null(), 0, ikm.as_ptr(), ikm.len()));
            for length in [0, 255 * hash_len + 1] {
                let result = expand(prk.as_ptr(), prk.len(), std::ptr::null(), 0, length);
                assert_eq!((code(CasError::InvalidParameters), true), (result.error_code, result.key_ptr.is_null()));
                let result = derive(std::ptr::null(), 0, ikm.as_ptr(), ikm.len(), std::ptr::null(), 0, length);
                assert_eq!((code(CasError::InvalidParameters), true), (result.error_code, result.key_ptr.is_null()));
            }
            let result = expand(prk.as_ptr(), hash_len - 1, std::ptr::null(), 0, 32);
            assert_eq!((code(CasError::InvalidKey), true), (result.error_code, result.key_ptr.is_null()));
            let result = extract(std::ptr::null(), 4, ikm.as_ptr(), ikm.len());
            assert_eq!((code(CasError::InvalidInput), true), (result.error_code, result.key_ptr.is_null()));
            let result = derive(std::ptr::null(), 0, ikm.as_ptr(), ikm.len(), std::ptr::null(), 4, 32);
            assert_eq!(code(CasError::InvalidInput), result.error_code);
        }
    }
}
