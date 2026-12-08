//! PBKDF2-HMAC-SHA3-256 key derivation through cas-lib's
//! `password_hashers::pbkdf2`: a 32-byte key from a password, a salt and an
//! iteration count of at least 600,000 (`MIN_ITERATIONS`).
//!
//! - `pbkdf2_derivation` generates a salt and returns it with the key. The salt
//!   is the 22-character PHC "B64" string of 16 random bytes, as ASCII bytes:
//!   store it as-is, with the iteration count, to derive the same key again.
//! - `pbkdf2_derivation_with_salt` derives the key for a stored salt (at least
//!   16 bytes, `MIN_SALT_LENGTH`).
//!
//! The password is any bytes (UTF-8 is not required).

use cas_lib::password_hashers::pbkdf2::{derivation, derivation_with_salt};
use libc::c_uchar;

use super::types::{Pbkdf2DerivationResult, Pbkdf2DerivedKey};
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, free_bytes_field};

/// Derives a 32-byte key from `password` with a newly generated salt. Free
/// the result with `free_pbkdf2_derivation_result`.
#[no_mangle]
pub extern "C" fn pbkdf2_derivation(password: *const c_uchar, password_length: usize, iterations: u32) -> Pbkdf2DerivationResult {
    match bytes_from_ffi(password, password_length).and_then(|password| derivation(password, iterations)) {
        Ok(result) => Pbkdf2DerivationResult {
            key: export_bytes(&result.password),
            key_length: result.password.len(),
            salt: export_bytes(&result.salt),
            salt_length: result.salt.len(),
            error_code: 0,
        },
        Err(e) => Pbkdf2DerivationResult {
            key: std::ptr::null_mut(),
            key_length: 0,
            salt: std::ptr::null_mut(),
            salt_length: 0,
            error_code: cas_error_code(&e),
        },
    }
}

/// Derives the 32-byte key for `password` and a stored `salt`.
#[no_mangle]
pub extern "C" fn pbkdf2_derivation_with_salt(
    password: *const c_uchar,
    password_length: usize,
    iterations: u32,
    salt: *const c_uchar,
    salt_length: usize,
) -> Pbkdf2DerivedKey {
    let result = (|| derivation_with_salt(bytes_from_ffi(password, password_length)?, iterations, bytes_from_ffi(salt, salt_length)?))();
    match result {
        Ok(key) => Pbkdf2DerivedKey { key: export_bytes(&key), length: key.len(), error_code: 0 },
        Err(e) => Pbkdf2DerivedKey { key: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

/// Frees both buffers of a [`Pbkdf2DerivationResult`], then sets the pointers
/// to null and the lengths to 0, so a second call is harmless. Null is ignored.
#[no_mangle]
pub extern "C" fn free_pbkdf2_derivation_result(result: *mut Pbkdf2DerivationResult) {
    let Some(result) = (unsafe { result.as_mut() }) else { return };
    free_bytes_field(&mut result.key, &mut result.key_length);
    free_bytes_field(&mut result.salt, &mut result.salt_length);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;

    const PASSWORD: &[u8] = b"correct horse battery staple";
    const ITERATIONS: u32 = 600_000;

    fn derive_with_salt(password: &[u8], iterations: u32, salt: &[u8]) -> Result<Vec<u8>, i32> {
        let result = pbkdf2_derivation_with_salt(password.as_ptr(), password.len(), iterations, salt.as_ptr(), salt.len());
        if result.error_code != 0 {
            assert!(result.key.is_null());
            return Err(result.error_code);
        }
        let key = take_bytes(result.key, result.length);
        free_bytes(result.key);
        Ok(key)
    }

    /// Checked against Python's `hashlib.pbkdf2_hmac("sha3_256", ...)`.
    #[test]
    fn pbkdf2_known_answer_test() {
        let key = derive_with_salt(PASSWORD, ITERATIONS, b"0123456789abcdef").unwrap();
        let expected = "271a84176730b68e6d4ab26c0417c046e5adf193f177787032f2633246a3838c";
        let expected: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&expected[i..i + 2], 16).unwrap()).collect();
        assert_eq!(expected, key);
    }

    #[test]
    fn pbkdf2_derivation_then_with_salt_gives_the_same_key_test() {
        let mut result = pbkdf2_derivation(PASSWORD.as_ptr(), PASSWORD.len(), ITERATIONS);
        assert_eq!(0, result.error_code);
        assert_eq!((32, 22), (result.key_length, result.salt_length));
        let key = take_bytes(result.key, result.key_length);
        let salt = take_bytes(result.salt, result.salt_length);
        assert!(salt.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/'));
        assert_eq!(Ok(key.clone()), derive_with_salt(PASSWORD, ITERATIONS, &salt));
        assert_ne!(Ok(key), derive_with_salt(b"another password", ITERATIONS, &salt));

        free_pbkdf2_derivation_result(&mut result);
        assert!(result.key.is_null() && result.salt.is_null());
        assert_eq!(0, result.key_length + result.salt_length);
        free_pbkdf2_derivation_result(&mut result);
        free_pbkdf2_derivation_result(std::ptr::null_mut());
    }

    #[test]
    fn pbkdf2_rejects_weak_parameters_test() {
        let invalid = Err(cas_error_code(&CasError::InvalidParameters));
        assert_eq!(invalid, derive_with_salt(PASSWORD, ITERATIONS - 1, b"0123456789abcdef"));
        assert_eq!(invalid, derive_with_salt(PASSWORD, ITERATIONS, b"0123456789abcde"));
        let result = pbkdf2_derivation(PASSWORD.as_ptr(), PASSWORD.len(), ITERATIONS - 1);
        assert_eq!(cas_error_code(&CasError::InvalidParameters), result.error_code);
        assert!(result.key.is_null() && result.salt.is_null());

        let result = pbkdf2_derivation(std::ptr::null(), 8, ITERATIONS);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        let result = pbkdf2_derivation_with_salt(PASSWORD.as_ptr(), PASSWORD.len(), ITERATIONS, std::ptr::null(), 16);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
    }
}
