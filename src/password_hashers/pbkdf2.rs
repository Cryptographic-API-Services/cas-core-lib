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
//! PBKDF2 with an HMAC-SHA-2 PRF, as .NET `Rfc2898DeriveBytes`, WebCrypto and
//! OpenSSL produce it, through cas-lib's `CASPbkdf2`: `pbkdf2_sha256_derive`,
//! `pbkdf2_sha384_derive` and `pbkdf2_sha512_derive` take a key length (1 to
//! 1024 bytes) and return the key with a fresh random 16-byte salt (raw bytes,
//! not B64); the `_derive_with_salt` variants re-derive it from a stored salt.
//!
//! The password is any bytes (UTF-8 is not required).

use cas_lib::error::CasResult;
use cas_lib::password_hashers::cas_password_hasher::{CASPbkdf2, CASPbkdf2Sha256, CASPbkdf2Sha384, CASPbkdf2Sha512, Pbkdf2Result};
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

fn into_derivation(result: CasResult<Pbkdf2Result>) -> Pbkdf2DerivationResult {
    match result {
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

fn into_key(result: CasResult<Vec<u8>>) -> Pbkdf2DerivedKey {
    match result {
        Ok(key) => Pbkdf2DerivedKey { key: export_bytes(&key), length: key.len(), error_code: 0 },
        Err(e) => Pbkdf2DerivedKey { key: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

fn sha2_derive<P: CASPbkdf2>(password: *const c_uchar, password_length: usize, iterations: u32, key_length: usize) -> Pbkdf2DerivationResult {
    into_derivation(bytes_from_ffi(password, password_length).and_then(|password| P::derive(password, iterations, key_length)))
}

fn sha2_derive_with_salt<P: CASPbkdf2>(
    password: *const c_uchar,
    password_length: usize,
    salt: *const c_uchar,
    salt_length: usize,
    iterations: u32,
    key_length: usize,
) -> Pbkdf2DerivedKey {
    into_key((|| P::derive_with_salt(bytes_from_ffi(password, password_length)?, bytes_from_ffi(salt, salt_length)?, iterations, key_length))())
}

/// PBKDF2-HMAC-SHA256: a `key_length`-byte key (1 to 1024) from `password`
/// with a fresh random 16-byte salt, at least 600,000 iterations. Free the
/// result with `free_pbkdf2_derivation_result`.
#[no_mangle]
pub extern "C" fn pbkdf2_sha256_derive(password: *const c_uchar, password_length: usize, iterations: u32, key_length: usize) -> Pbkdf2DerivationResult {
    sha2_derive::<CASPbkdf2Sha256>(password, password_length, iterations, key_length)
}

/// PBKDF2-HMAC-SHA256 with a stored `salt` (at least 16 bytes).
#[no_mangle]
pub extern "C" fn pbkdf2_sha256_derive_with_salt(
    password: *const c_uchar,
    password_length: usize,
    salt: *const c_uchar,
    salt_length: usize,
    iterations: u32,
    key_length: usize,
) -> Pbkdf2DerivedKey {
    sha2_derive_with_salt::<CASPbkdf2Sha256>(password, password_length, salt, salt_length, iterations, key_length)
}

/// PBKDF2-HMAC-SHA384: a `key_length`-byte key (1 to 1024) from `password`
/// with a fresh random 16-byte salt, at least 600,000 iterations. Free the
/// result with `free_pbkdf2_derivation_result`.
#[no_mangle]
pub extern "C" fn pbkdf2_sha384_derive(password: *const c_uchar, password_length: usize, iterations: u32, key_length: usize) -> Pbkdf2DerivationResult {
    sha2_derive::<CASPbkdf2Sha384>(password, password_length, iterations, key_length)
}

/// PBKDF2-HMAC-SHA384 with a stored `salt` (at least 16 bytes).
#[no_mangle]
pub extern "C" fn pbkdf2_sha384_derive_with_salt(
    password: *const c_uchar,
    password_length: usize,
    salt: *const c_uchar,
    salt_length: usize,
    iterations: u32,
    key_length: usize,
) -> Pbkdf2DerivedKey {
    sha2_derive_with_salt::<CASPbkdf2Sha384>(password, password_length, salt, salt_length, iterations, key_length)
}

/// PBKDF2-HMAC-SHA512: a `key_length`-byte key (1 to 1024) from `password`
/// with a fresh random 16-byte salt, at least 600,000 iterations. Free the
/// result with `free_pbkdf2_derivation_result`.
#[no_mangle]
pub extern "C" fn pbkdf2_sha512_derive(password: *const c_uchar, password_length: usize, iterations: u32, key_length: usize) -> Pbkdf2DerivationResult {
    sha2_derive::<CASPbkdf2Sha512>(password, password_length, iterations, key_length)
}

/// PBKDF2-HMAC-SHA512 with a stored `salt` (at least 16 bytes).
#[no_mangle]
pub extern "C" fn pbkdf2_sha512_derive_with_salt(
    password: *const c_uchar,
    password_length: usize,
    salt: *const c_uchar,
    salt_length: usize,
    iterations: u32,
    key_length: usize,
) -> Pbkdf2DerivedKey {
    sha2_derive_with_salt::<CASPbkdf2Sha512>(password, password_length, salt, salt_length, iterations, key_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, random_test_bytes, take_bytes, test_vector, test_vector_text};
    use cas_lib::error::CasError;

    const ITERATIONS: u32 = 600_000;

    fn derive_with_salt(secret: &[u8], iterations: u32, salt_bytes: &[u8]) -> Result<Vec<u8>, i32> {
        let result = pbkdf2_derivation_with_salt(secret.as_ptr(), secret.len(), iterations, salt_bytes.as_ptr(), salt_bytes.len());
        if result.error_code != 0 {
            assert!(result.key.is_null());
            return Err(result.error_code);
        }
        let key = take_bytes(result.key, result.length);
        free_bytes(result.key);
        Ok(key)
    }

    /// tests/data/pbkdf2_sha3_256.txt, checked against Python's
    /// `hashlib.pbkdf2_hmac("sha3_256", ...)`.
    #[test]
    fn pbkdf2_known_answer_test() {
        let vector = |name| test_vector("pbkdf2_sha3_256.txt", name);
        let iterations: u32 = test_vector_text("pbkdf2_sha3_256.txt", "iterations").parse().unwrap();
        assert_eq!(Ok(vector("key")), derive_with_salt(&vector("password"), iterations, &vector("salt")));
    }

    #[test]
    fn pbkdf2_derivation_then_with_salt_gives_the_same_key_test() {
        let secret = random_test_bytes(24);
        let mut result = pbkdf2_derivation(secret.as_ptr(), secret.len(), ITERATIONS);
        assert_eq!(0, result.error_code);
        assert_eq!((32, 22), (result.key_length, result.salt_length));
        let key = take_bytes(result.key, result.key_length);
        let salt = take_bytes(result.salt, result.salt_length);
        assert!(salt.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/'));
        assert_eq!(Ok(key.clone()), derive_with_salt(&secret, ITERATIONS, &salt));
        assert_ne!(Ok(key), derive_with_salt(&random_test_bytes(24), ITERATIONS, &salt));

        free_pbkdf2_derivation_result(&mut result);
        assert!(result.key.is_null() && result.salt.is_null());
        assert_eq!(0, result.key_length + result.salt_length);
        free_pbkdf2_derivation_result(&mut result);
        free_pbkdf2_derivation_result(std::ptr::null_mut());
    }

    #[test]
    fn pbkdf2_rejects_weak_parameters_test() {
        let secret = random_test_bytes(24);
        let salt = random_test_bytes(16);
        let invalid = Err(cas_error_code(&CasError::InvalidParameters));
        assert_eq!(invalid, derive_with_salt(&secret, ITERATIONS - 1, &salt));
        assert_eq!(invalid, derive_with_salt(&secret, ITERATIONS, &salt[..15]));
        let result = pbkdf2_derivation(secret.as_ptr(), secret.len(), ITERATIONS - 1);
        assert_eq!(cas_error_code(&CasError::InvalidParameters), result.error_code);
        assert!(result.key.is_null() && result.salt.is_null());

        let result = pbkdf2_derivation(std::ptr::null(), 8, ITERATIONS);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        let result = pbkdf2_derivation_with_salt(secret.as_ptr(), secret.len(), ITERATIONS, std::ptr::null(), 16);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
    }

    type Sha2Derive = extern "C" fn(*const c_uchar, usize, u32, usize) -> Pbkdf2DerivationResult;
    type Sha2DeriveWithSalt = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, u32, usize) -> Pbkdf2DerivedKey;
    const SHA2: [(&str, Sha2Derive, Sha2DeriveWithSalt); 3] = [
        ("sha256", pbkdf2_sha256_derive, pbkdf2_sha256_derive_with_salt),
        ("sha384", pbkdf2_sha384_derive, pbkdf2_sha384_derive_with_salt),
        ("sha512", pbkdf2_sha512_derive, pbkdf2_sha512_derive_with_salt),
    ];

    fn sha2_with_salt(derive: Sha2DeriveWithSalt, secret: &[u8], salt_bytes: &[u8], iterations: u32, key_length: usize) -> Result<Vec<u8>, i32> {
        let result = derive(secret.as_ptr(), secret.len(), salt_bytes.as_ptr(), salt_bytes.len(), iterations, key_length);
        if result.error_code != 0 {
            assert!(result.key.is_null());
            return Err(result.error_code);
        }
        let key = take_bytes(result.key, result.length);
        free_bytes(result.key);
        Ok(key)
    }

    /// tests/data/pbkdf2_sha2.txt, from Python's `hashlib.pbkdf2_hmac`.
    #[test]
    fn pbkdf2_sha2_known_answers_test() {
        for i in 0..3 {
            let line = test_vector_text("pbkdf2_sha2.txt", &format!("case{i}"));
            let fields: Vec<&str> = line.split('|').collect();
            let hex = |s: &str| -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() };
            let (_, _, derive_with_salt) = SHA2.iter().find(|(prf, ..)| *prf == fields[0]).unwrap();
            let key = sha2_with_salt(*derive_with_salt, &hex(fields[1]), &hex(fields[2]), fields[3].parse().unwrap(), fields[4].parse().unwrap());
            assert_eq!(Ok(hex(fields[5])), key, "case{i} ({})", fields[0]);
        }
    }

    #[test]
    fn pbkdf2_sha2_derive_then_with_salt_test() {
        let secret = random_test_bytes(20);
        for (prf, derive, derive_with_salt) in SHA2 {
            let mut result = derive(secret.as_ptr(), secret.len(), ITERATIONS, 40);
            assert_eq!((0, 40, 16), (result.error_code, result.key_length, result.salt_length), "{prf}");
            let key = take_bytes(result.key, result.key_length);
            let salt = take_bytes(result.salt, result.salt_length);
            free_pbkdf2_derivation_result(&mut result);
            assert_eq!(Ok(key), sha2_with_salt(derive_with_salt, &secret, &salt, ITERATIONS, 40), "{prf}");

            let invalid = Err(cas_error_code(&CasError::InvalidParameters));
            assert_eq!(invalid, sha2_with_salt(derive_with_salt, &secret, &salt, ITERATIONS - 1, 32), "{prf}");
            assert_eq!(invalid, sha2_with_salt(derive_with_salt, &secret, &salt[..15], ITERATIONS, 32), "{prf}");
            for key_length in [0, 1025] {
                assert_eq!(invalid, sha2_with_salt(derive_with_salt, &secret, &salt, ITERATIONS, key_length), "{prf}");
                assert_eq!(cas_error_code(&CasError::InvalidParameters), derive(secret.as_ptr(), secret.len(), ITERATIONS, key_length).error_code);
            }
        }
    }
}
