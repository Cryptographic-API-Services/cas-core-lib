//! AES key wrapping through cas-lib's `CASAES128KeyWrap` / `CASAES256KeyWrap`:
//! AES-KW (RFC 3394, NIST SP 800-38F KW) and AES-KWP with padding (RFC 5649,
//! SP 800-38F KWP), under a 16-byte (AES-128) or 32-byte (AES-256) key-encryption
//! key (KEK). Generate a KEK with `aes_128_key` / `aes_256_key`.
//!
//! - KW wraps key data that is a multiple of 8 bytes and at least 16 bytes long;
//!   the wrapped key is 8 bytes longer.
//! - KWP wraps key data of any length from 1 byte; it is padded to a multiple of
//!   8 bytes, plus 8.
//!
//! Unwrapping checks the integrity value: a wrong KEK or a tampered wrapped key
//! returns `DecryptionFailed` and no key.

use cas_lib::error::CasResult;
use cas_lib::symmetric::aes_kw::{CASAES128KW, CASAES256KW};
use cas_lib::symmetric::cas_symmetric_encryption::{CASAES128KeyWrap, CASAES256KeyWrap};
use libc::c_uchar;

use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};

/// Wrapped or unwrapped key from the `aes_*_kw*` functions.
///
/// The caller owns `key_ptr` and frees it once with `free_bytes`, which wipes
/// it (an unwrapped key is secret). It is null when `error_code` is non-zero.
#[repr(C)]
pub struct AesKeyWrapResult {
    pub key_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidKey` (1) for a KEK of the wrong length,
    /// `InvalidInput` (4) for key data of a length the mode can't wrap or
    /// unwrap (or a null pointer with a non-zero length), and
    /// `DecryptionFailed` (8) when unwrapping fails its integrity check.
    pub error_code: i32,
}

/// Runs a cas-lib wrap or unwrap on two pointer + length inputs.
fn key_wrap(
    operation: fn(Vec<u8>, Vec<u8>) -> CasResult<Vec<u8>>,
    kek: *const c_uchar,
    kek_length: usize,
    key: *const c_uchar,
    key_length: usize,
) -> AesKeyWrapResult {
    match (|| operation(bytes_from_ffi(kek, kek_length)?, bytes_from_ffi(key, key_length)?))() {
        Ok(key) => AesKeyWrapResult { key_ptr: export_bytes(&key), length: key.len(), error_code: 0 },
        Err(e) => AesKeyWrapResult { key_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

/// Wraps `key_to_wrap` with AES-128-KW under a 16-byte KEK.
#[no_mangle]
pub extern "C" fn aes_128_kw_wrap(
    kek: *const c_uchar,
    kek_length: usize,
    key_to_wrap: *const c_uchar,
    key_to_wrap_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES128KW::wrap_key, kek, kek_length, key_to_wrap, key_to_wrap_length)
}

/// Unwraps an AES-128-KW wrapped key.
#[no_mangle]
pub extern "C" fn aes_128_kw_unwrap(
    kek: *const c_uchar,
    kek_length: usize,
    wrapped_key: *const c_uchar,
    wrapped_key_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES128KW::unwrap_key, kek, kek_length, wrapped_key, wrapped_key_length)
}

/// Wraps `key_to_wrap` (any length from 1 byte) with AES-128-KWP under a
/// 16-byte KEK.
#[no_mangle]
pub extern "C" fn aes_128_kwp_wrap(
    kek: *const c_uchar,
    kek_length: usize,
    key_to_wrap: *const c_uchar,
    key_to_wrap_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES128KW::wrap_key_with_padding, kek, kek_length, key_to_wrap, key_to_wrap_length)
}

/// Unwraps an AES-128-KWP wrapped key.
#[no_mangle]
pub extern "C" fn aes_128_kwp_unwrap(
    kek: *const c_uchar,
    kek_length: usize,
    wrapped_key: *const c_uchar,
    wrapped_key_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES128KW::unwrap_key_with_padding, kek, kek_length, wrapped_key, wrapped_key_length)
}

/// Wraps `key_to_wrap` with AES-256-KW under a 32-byte KEK.
#[no_mangle]
pub extern "C" fn aes_256_kw_wrap(
    kek: *const c_uchar,
    kek_length: usize,
    key_to_wrap: *const c_uchar,
    key_to_wrap_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES256KW::wrap_key, kek, kek_length, key_to_wrap, key_to_wrap_length)
}

/// Unwraps an AES-256-KW wrapped key.
#[no_mangle]
pub extern "C" fn aes_256_kw_unwrap(
    kek: *const c_uchar,
    kek_length: usize,
    wrapped_key: *const c_uchar,
    wrapped_key_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES256KW::unwrap_key, kek, kek_length, wrapped_key, wrapped_key_length)
}

/// Wraps `key_to_wrap` (any length from 1 byte) with AES-256-KWP under a
/// 32-byte KEK.
#[no_mangle]
pub extern "C" fn aes_256_kwp_wrap(
    kek: *const c_uchar,
    kek_length: usize,
    key_to_wrap: *const c_uchar,
    key_to_wrap_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES256KW::wrap_key_with_padding, kek, kek_length, key_to_wrap, key_to_wrap_length)
}

/// Unwraps an AES-256-KWP wrapped key.
#[no_mangle]
pub extern "C" fn aes_256_kwp_unwrap(
    kek: *const c_uchar,
    kek_length: usize,
    wrapped_key: *const c_uchar,
    wrapped_key_length: usize,
) -> AesKeyWrapResult {
    key_wrap(CASAES256KW::unwrap_key_with_padding, kek, kek_length, wrapped_key, wrapped_key_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;

    type Operation = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize) -> AesKeyWrapResult;

    /// (KEK length, KW wrap, KW unwrap, KWP wrap, KWP unwrap)
    const VARIANTS: [(usize, Operation, Operation, Operation, Operation); 2] = [
        (16, aes_128_kw_wrap, aes_128_kw_unwrap, aes_128_kwp_wrap, aes_128_kwp_unwrap),
        (32, aes_256_kw_wrap, aes_256_kw_unwrap, aes_256_kwp_wrap, aes_256_kwp_unwrap),
    ];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn run(operation: Operation, kek: &[u8], input: &[u8]) -> Result<Vec<u8>, i32> {
        let result = operation(kek.as_ptr(), kek.len(), input.as_ptr(), input.len());
        if result.error_code != 0 {
            assert!(result.key_ptr.is_null());
            return Err(result.error_code);
        }
        let bytes = take_bytes(result.key_ptr, result.length);
        free_bytes(result.key_ptr);
        Ok(bytes)
    }

    /// RFC 3394 sections 4.1 (128-bit KEK, 128-bit key data) and 4.6 (256-bit
    /// KEK, 256-bit key data).
    #[test]
    fn aes_kw_rfc3394_test() {
        let cases = [
            (aes_128_kw_wrap as Operation, aes_128_kw_unwrap as Operation, 16u8, "00112233445566778899aabbccddeeff", "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
            (
                aes_256_kw_wrap,
                aes_256_kw_unwrap,
                32,
                "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
                "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
            ),
        ];
        for (wrap, unwrap, kek_length, key_data, wrapped) in cases {
            let kek: Vec<u8> = (0..kek_length).collect();
            assert_eq!(Ok(hex(wrapped)), run(wrap, &kek, &hex(key_data)));
            assert_eq!(Ok(hex(key_data)), run(unwrap, &kek, &hex(wrapped)));
        }
    }

    #[test]
    fn aes_kw_and_kwp_round_trip_test() {
        for (kek_length, kw_wrap, kw_unwrap, kwp_wrap, kwp_unwrap) in VARIANTS {
            let kek: Vec<u8> = (100..100 + kek_length as u8).collect();
            for length in [16, 24, 32, 64] {
                let key_data: Vec<u8> = (0..length as u8).collect();
                let wrapped = run(kw_wrap, &kek, &key_data).unwrap();
                assert_eq!(length + 8, wrapped.len());
                assert_eq!(Ok(key_data), run(kw_unwrap, &kek, &wrapped));
            }
            for length in [1usize, 7, 8, 9, 20, 32, 33] {
                let key_data: Vec<u8> = (0..length as u8).collect();
                let wrapped = run(kwp_wrap, &kek, &key_data).unwrap();
                assert_eq!(length.div_ceil(8) * 8 + 8, wrapped.len());
                assert_eq!(Ok(key_data), run(kwp_unwrap, &kek, &wrapped));
            }
        }
    }

    #[test]
    fn aes_kw_rejects_bad_input_test() {
        let code = |e: CasError| Err(cas_error_code(&e));
        for (kek_length, kw_wrap, kw_unwrap, kwp_wrap, kwp_unwrap) in VARIANTS {
            let kek: Vec<u8> = (0..kek_length as u8).collect();
            let key_data = [5u8; 32];
            for (wrap, unwrap) in [(kw_wrap, kw_unwrap), (kwp_wrap, kwp_unwrap)] {
                let wrapped = run(wrap, &kek, &key_data).unwrap();
                // Tampered, or under another KEK: the integrity check fails.
                let mut tampered = wrapped.clone();
                tampered[3] ^= 1;
                assert_eq!(code(CasError::DecryptionFailed), run(unwrap, &kek, &tampered));
                let mut other_kek = kek.clone();
                other_kek[0] ^= 1;
                assert_eq!(code(CasError::DecryptionFailed), run(unwrap, &other_kek, &wrapped));
                // A KEK of the wrong length.
                assert_eq!(code(CasError::InvalidKey), run(wrap, &kek[..kek_length - 1], &key_data));
                assert_eq!(code(CasError::InvalidKey), run(unwrap, &[kek.clone(), vec![0]].concat(), &wrapped));
                // A null pointer with a non-zero length.
                let result = wrap(kek.as_ptr(), kek.len(), std::ptr::null(), 16);
                assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
            }
            // KW needs at least 16 bytes in whole semiblocks; KWP at least 1.
            for length in [0, 8, 17] {
                assert!(run(kw_wrap, &kek, &vec![1u8; length]).is_err(), "KW wrap of {length} bytes");
            }
            assert!(run(kwp_wrap, &kek, &[]).is_err());
            assert!(run(kw_unwrap, &kek, &[0u8; 23]).is_err());
        }
    }
}
