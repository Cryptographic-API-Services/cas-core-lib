//! yescrypt (`$y$` modular-crypt strings, as in `/etc/shadow` on current
//! Linux distributions) through cas-lib's `CASYescrypt`. Hashes are C strings
//! (`CasStringResult`, freed with `free_cstring`); passwords are UTF-8 bytes
//! with a length and may contain NUL bytes.

use std::ffi::{c_char, c_uchar};

use cas_lib::password_hashers::yescrypt::CASYescrypt;

use crate::helpers::{string_from_c_str, string_result, utf8_from_ffi, verify_result, CasStringResult, CasVerifyResult};

/// Hashes a password with yescrypt's default parameters (N = 4096, r = 32,
/// p = 1: 16 MiB) and a random salt. Returns the `$y$` string to store.
#[no_mangle]
pub extern "C" fn yescrypt_hash_bytes(password_bytes: *const c_uchar, password_length: usize) -> CasStringResult {
    string_result(utf8_from_ffi(password_bytes, password_length).and_then(CASYescrypt::hash_password))
}

/// Hashes a password with yescrypt. `cpu_memory_cost` is log₂N (10–20),
/// `block_size` (`r`) 1–32 and `parallelism` (`p`) 1–16; memory use is about
/// 128·r·N bytes. Out-of-range values return `InvalidParameters` (6).
#[no_mangle]
pub extern "C" fn yescrypt_hash_with_parameters_bytes(
    password_bytes: *const c_uchar,
    password_length: usize,
    cpu_memory_cost: u8,
    block_size: u32,
    parallelism: u32,
) -> CasStringResult {
    string_result(
        utf8_from_ffi(password_bytes, password_length)
            .and_then(|password| CASYescrypt::hash_password_customized(password, cpu_memory_cost, block_size, parallelism)),
    )
}

/// Verifies a password against a `$y$` hash (a NUL-terminated string). A
/// malformed hash returns `PasswordHashingFailed` (11), and one whose cost
/// exceeds the hashing limits returns `InvalidParameters` (6) before any work.
#[no_mangle]
pub extern "C" fn yescrypt_verify_bytes(hashed_password: *const c_char, password_bytes: *const c_uchar, password_length: usize) -> CasVerifyResult {
    verify_result(
        string_from_c_str(hashed_password)
            .and_then(|hash| Ok((hash, utf8_from_ffi(password_bytes, password_length)?)))
            .and_then(|(hash, password)| CASYescrypt::verify_password(hash, password)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_cstring, test_vector, test_vector_text};
    use cas_lib::error::CasError;
    use cas_lib::random::os_random::random_bytes;
    use std::ffi::{CStr, CString};

    fn hash_string(result: CasStringResult) -> Result<CString, i32> {
        if result.error_code != 0 {
            assert!(result.value.is_null());
            return Err(result.error_code);
        }
        let hash = unsafe { CStr::from_ptr(result.value) }.to_owned();
        free_cstring(result.value);
        Ok(hash)
    }

    fn verify(hash: &CStr, secret: &[u8]) -> Result<bool, i32> {
        let result = yescrypt_verify_bytes(hash.as_ptr(), secret.as_ptr(), secret.len());
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    /// A random printable password: CodeQL reports literal ones.
    fn random_password() -> Vec<u8> {
        random_bytes(16).unwrap().iter().map(|b| b'a' + b % 26).collect()
    }

    /// The openwall reference implementation's hashes (tests/data/yescrypt.txt).
    #[test]
    fn yescrypt_verifies_reference_hashes_test() {
        let secret = test_vector("yescrypt.txt", "password");
        for i in 0..3 {
            let hash = CString::new(test_vector_text("yescrypt.txt", &format!("hash{i}"))).unwrap();
            assert_eq!(Ok(true), verify(&hash, &secret), "hash{i}");
            assert_eq!(Ok(false), verify(&hash, &random_password()), "hash{i}");
        }
    }

    #[test]
    fn yescrypt_hash_and_verify_test() {
        let secret = random_password();
        let hash = hash_string(yescrypt_hash_bytes(secret.as_ptr(), secret.len())).unwrap();
        assert!(hash.to_str().unwrap().starts_with("$y$"));
        assert_eq!(Ok(true), verify(&hash, &secret));
        assert_eq!(Ok(false), verify(&hash, &random_password()));
        // A random salt each time.
        assert_ne!(Ok(hash), hash_string(yescrypt_hash_bytes(secret.as_ptr(), secret.len())));

        let hash = hash_string(yescrypt_hash_with_parameters_bytes(secret.as_ptr(), secret.len(), 10, 8, 1)).unwrap();
        assert_eq!(Ok(true), verify(&hash, &secret));
    }

    #[test]
    fn yescrypt_rejects_bad_parameters_and_hashes_test() {
        let invalid_parameters = Err(cas_error_code_of(CasError::InvalidParameters));
        let secret = random_password();
        for (log_n, block_size, parallelism) in [(9, 8, 1), (21, 8, 1), (10, 0, 1), (10, 33, 1), (10, 8, 0), (10, 8, 17)] {
            let result = yescrypt_hash_with_parameters_bytes(secret.as_ptr(), secret.len(), log_n, block_size, parallelism);
            assert_eq!(invalid_parameters, hash_string(result), "{log_n} {block_size} {parallelism}");
        }
        let not_yescrypt = CString::new("$2b$10$notayescrypthash").unwrap();
        assert_eq!(Err(cas_error_code_of(CasError::PasswordHashingFailed)), verify(&not_yescrypt, &secret));
        let result = yescrypt_verify_bytes(std::ptr::null(), secret.as_ptr(), secret.len());
        assert_eq!((false, cas_error_code_of(CasError::InvalidInput)), (result.is_valid, result.error_code));
        let invalid_utf8 = [0xff, 0xfe];
        let result = yescrypt_hash_bytes(invalid_utf8.as_ptr(), invalid_utf8.len());
        assert_eq!(Err(cas_error_code_of(CasError::InvalidInput)), hash_string(result));
    }

    fn cas_error_code_of(error: CasError) -> i32 {
        crate::helpers::cas_error_code(&error)
    }
}
