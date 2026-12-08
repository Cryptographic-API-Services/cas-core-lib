//! Random bytes from the operating system's random number generator
//! (`getrandom`), through cas-lib's `random::os_random`: the source cas-lib
//! draws its own keys, nonces and salts from. Use it for keys the caller
//! supplies, such as HMAC, CMAC, HKDF and AES-KW keys.

use cas_lib::random::os_random::random_bytes;

use crate::helpers::{cas_error_code, export_bytes};

/// Bytes from `os_random_bytes`.
///
/// The caller owns `bytes_ptr` and frees it once with `free_bytes`, which wipes
/// it (the bytes are often a key). It is null when `error_code` is non-zero,
/// and when `length` is 0 it points to an empty buffer that still needs
/// `free_bytes`.
#[repr(C)]
pub struct RandomBytesResult {
    pub bytes_ptr: *mut u8,
    pub length: usize,
    /// `0` on success. `InvalidParameters` (6) for a length over 1 MiB
    /// (1,048,576 bytes), `RngFailed` (14) if the operating system's random
    /// number generator fails.
    pub error_code: i32,
}

/// Returns `length` bytes (0 to 1,048,576) from the operating system's random
/// number generator. It never panics: an oversized length or an RNG failure is
/// an error code.
#[no_mangle]
pub extern "C" fn os_random_bytes(length: usize) -> RandomBytesResult {
    match random_bytes(length) {
        Ok(bytes) => RandomBytesResult { bytes_ptr: export_bytes(&bytes), length: bytes.len(), error_code: 0 },
        Err(e) => RandomBytesResult { bytes_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;
    use cas_lib::random::os_random::MAX_RANDOM_BYTES;

    #[test]
    fn os_random_bytes_returns_the_requested_length_test() {
        for length in [0, 1, 16, 32, 4095, 4096, 4097, MAX_RANDOM_BYTES] {
            let result = os_random_bytes(length);
            assert_eq!((0, length), (result.error_code, result.length));
            assert!(!result.bytes_ptr.is_null());
            free_bytes(result.bytes_ptr);
        }
    }

    #[test]
    fn os_random_bytes_differ_between_calls_test() {
        let take = || {
            let result = os_random_bytes(32);
            let bytes = take_bytes(result.bytes_ptr, result.length);
            free_bytes(result.bytes_ptr);
            bytes
        };
        assert_ne!(take(), take());
    }

    #[test]
    fn os_random_bytes_rejects_oversized_lengths_test() {
        for length in [MAX_RANDOM_BYTES + 1, usize::MAX] {
            let result = os_random_bytes(length);
            assert_eq!((cas_error_code(&CasError::InvalidParameters), 0), (result.error_code, result.length));
            assert!(result.bytes_ptr.is_null());
        }
    }
}
