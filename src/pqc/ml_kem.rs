//! ML-KEM (FIPS 203) key encapsulation through cas-lib's `CASMlKem`:
//! ML-KEM-512, ML-KEM-768 and ML-KEM-1024, each with `ml_kem_<set>_generate_key_pair`,
//! `_encapsulate_shared_secret` and `_decapsulate_shared_secret`. The shared
//! secret is 32 bytes for every set.
//!
//! | Set | Secret key (expanded) | Public key | Ciphertext |
//! |---|---|---|---|
//! | ML-KEM-512 | 1632 B | 800 B | 768 B |
//! | ML-KEM-768 | 2400 B | 1184 B | 1088 B |
//! | ML-KEM-1024 | 3168 B | 1568 B | 1568 B |
//!
//! Decapsulating a well-formed ciphertext that was tampered with, or made for
//! another key, returns a different shared secret rather than an error (FIPS
//! 203 implicit rejection). Keys and ciphertexts of the wrong length are errors.

use cas_lib::pqc::cas_ml_kem::{CASMlKem, CASMlKem1024, CASMlKem512, CASMlKem768};

use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};
use crate::pqc::types::{MlKemDecapsulateResult, MlKemEncapsulateResult, MlKemKeyPairResult};

fn generate<K: CASMlKem>() -> MlKemKeyPairResult {
    let key_pair = K::generate_key_pair();
    MlKemKeyPairResult {
        secret_key_ptr: export_bytes(&key_pair.secret_key),
        secret_key_length: key_pair.secret_key.len(),
        public_key_ptr: export_bytes(&key_pair.public_key),
        public_key_length: key_pair.public_key.len(),
        error_code: 0,
    }
}

fn encapsulate<K: CASMlKem>(public_key: *const u8, public_key_length: usize) -> MlKemEncapsulateResult {
    match bytes_from_ffi(public_key, public_key_length).and_then(K::encapsulate) {
        Ok(encap) => MlKemEncapsulateResult {
            ciphertext_ptr: export_bytes(&encap.ciphertext),
            ciphertext_length: encap.ciphertext.len(),
            shared_secret_ptr: export_bytes(&encap.shared_secret),
            shared_secret_length: encap.shared_secret.len(),
            error_code: 0,
        },
        Err(e) => MlKemEncapsulateResult {
            ciphertext_ptr: std::ptr::null_mut(),
            ciphertext_length: 0,
            shared_secret_ptr: std::ptr::null_mut(),
            shared_secret_length: 0,
            error_code: cas_error_code(&e),
        },
    }
}

fn decapsulate<K: CASMlKem>(secret_key: *const u8, secret_key_length: usize, ciphertext: *const u8, ciphertext_length: usize) -> MlKemDecapsulateResult {
    match (|| K::decapsulate(bytes_from_ffi(secret_key, secret_key_length)?, bytes_from_ffi(ciphertext, ciphertext_length)?))() {
        Ok(shared_secret) => MlKemDecapsulateResult {
            shared_secret_ptr: export_bytes(&shared_secret),
            shared_secret_length: shared_secret.len(),
            error_code: 0,
        },
        Err(e) => MlKemDecapsulateResult { shared_secret_ptr: std::ptr::null_mut(), shared_secret_length: 0, error_code: cas_error_code(&e) },
    }
}

/// ML-KEM-512 key pair: a 1632-byte secret key and an 800-byte public key.
#[no_mangle]
pub extern "C" fn ml_kem_512_generate_key_pair() -> MlKemKeyPairResult {
    generate::<CASMlKem512>()
}

/// Encapsulates a fresh 32-byte shared secret to an ML-KEM-512 public key.
#[no_mangle]
pub extern "C" fn ml_kem_512_encapsulate_shared_secret(public_key: *const u8, public_key_length: usize) -> MlKemEncapsulateResult {
    encapsulate::<CASMlKem512>(public_key, public_key_length)
}

/// Decapsulates an ML-KEM-512 ciphertext with the secret key.
#[no_mangle]
pub extern "C" fn ml_kem_512_decapsulate_shared_secret(
    secret_key: *const u8,
    secret_key_length: usize,
    ciphertext: *const u8,
    ciphertext_length: usize,
) -> MlKemDecapsulateResult {
    decapsulate::<CASMlKem512>(secret_key, secret_key_length, ciphertext, ciphertext_length)
}

/// ML-KEM-768 key pair: a 2400-byte secret key and a 1184-byte public key.
#[no_mangle]
pub extern "C" fn ml_kem_768_generate_key_pair() -> MlKemKeyPairResult {
    generate::<CASMlKem768>()
}

/// Encapsulates a fresh 32-byte shared secret to an ML-KEM-768 public key.
#[no_mangle]
pub extern "C" fn ml_kem_768_encapsulate_shared_secret(public_key: *const u8, public_key_length: usize) -> MlKemEncapsulateResult {
    encapsulate::<CASMlKem768>(public_key, public_key_length)
}

/// Decapsulates an ML-KEM-768 ciphertext with the secret key.
#[no_mangle]
pub extern "C" fn ml_kem_768_decapsulate_shared_secret(
    secret_key: *const u8,
    secret_key_length: usize,
    ciphertext: *const u8,
    ciphertext_length: usize,
) -> MlKemDecapsulateResult {
    decapsulate::<CASMlKem768>(secret_key, secret_key_length, ciphertext, ciphertext_length)
}

/// ML-KEM-1024 key pair: a 3168-byte secret key and a 1568-byte public key.
#[no_mangle]
pub extern "C" fn ml_kem_1024_generate_key_pair() -> MlKemKeyPairResult {
    generate::<CASMlKem1024>()
}

/// Encapsulates a fresh 32-byte shared secret to an ML-KEM-1024 public key.
#[no_mangle]
pub extern "C" fn ml_kem_1024_encapsulate_shared_secret(public_key: *const u8, public_key_length: usize) -> MlKemEncapsulateResult {
    encapsulate::<CASMlKem1024>(public_key, public_key_length)
}

/// Decapsulates an ML-KEM-1024 ciphertext with the secret key.
#[no_mangle]
pub extern "C" fn ml_kem_1024_decapsulate_shared_secret(
    secret_key: *const u8,
    secret_key_length: usize,
    ciphertext: *const u8,
    ciphertext_length: usize,
) -> MlKemDecapsulateResult {
    decapsulate::<CASMlKem1024>(secret_key, secret_key_length, ciphertext, ciphertext_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use crate::pqc::types::{free_ml_kem_encapsulate_result, free_ml_kem_key_pair_result};
    use cas_lib::error::CasError;

    type Generate = extern "C" fn() -> MlKemKeyPairResult;
    type Encapsulate = extern "C" fn(*const u8, usize) -> MlKemEncapsulateResult;
    type Decapsulate = extern "C" fn(*const u8, usize, *const u8, usize) -> MlKemDecapsulateResult;

    /// (name, (secret key, public key, ciphertext) lengths, functions)
    const SETS: [(&str, (usize, usize, usize), Generate, Encapsulate, Decapsulate); 3] = [
        ("ML-KEM-512", (1632, 800, 768), ml_kem_512_generate_key_pair, ml_kem_512_encapsulate_shared_secret, ml_kem_512_decapsulate_shared_secret),
        ("ML-KEM-768", (2400, 1184, 1088), ml_kem_768_generate_key_pair, ml_kem_768_encapsulate_shared_secret, ml_kem_768_decapsulate_shared_secret),
        ("ML-KEM-1024", (3168, 1568, 1568), ml_kem_1024_generate_key_pair, ml_kem_1024_encapsulate_shared_secret, ml_kem_1024_decapsulate_shared_secret),
    ];

    fn key_pair(generate: Generate) -> (Vec<u8>, Vec<u8>) {
        let mut keys = generate();
        assert_eq!(0, keys.error_code);
        let pair = (take_bytes(keys.secret_key_ptr, keys.secret_key_length), take_bytes(keys.public_key_ptr, keys.public_key_length));
        free_ml_kem_key_pair_result(&mut keys);
        pair
    }

    fn encap(encapsulate: Encapsulate, public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i32> {
        let mut result = encapsulate(public_key.as_ptr(), public_key.len());
        if result.error_code != 0 {
            assert!(result.ciphertext_ptr.is_null() && result.shared_secret_ptr.is_null());
            return Err(result.error_code);
        }
        let out = (take_bytes(result.ciphertext_ptr, result.ciphertext_length), take_bytes(result.shared_secret_ptr, result.shared_secret_length));
        free_ml_kem_encapsulate_result(&mut result);
        Ok(out)
    }

    fn decap(decapsulate: Decapsulate, secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, i32> {
        let result = decapsulate(secret_key.as_ptr(), secret_key.len(), ciphertext.as_ptr(), ciphertext.len());
        if result.error_code != 0 {
            assert!(result.shared_secret_ptr.is_null());
            return Err(result.error_code);
        }
        let shared_secret = take_bytes(result.shared_secret_ptr, result.shared_secret_length);
        free_bytes(result.shared_secret_ptr);
        Ok(shared_secret)
    }

    #[test]
    fn ml_kem_encapsulate_decapsulate_every_set_test() {
        for (name, lengths, generate, encapsulate, decapsulate) in SETS {
            let (secret_key, public_key) = key_pair(generate);
            let (ciphertext, shared_secret) = encap(encapsulate, &public_key).unwrap();
            assert_eq!(lengths, (secret_key.len(), public_key.len(), ciphertext.len()), "{name}");
            assert_eq!(32, shared_secret.len(), "{name}");
            assert_eq!(Ok(shared_secret.clone()), decap(decapsulate, &secret_key, &ciphertext), "{name}");

            // Implicit rejection: a tampered ciphertext, or another key pair's
            // secret key, gives a different secret, not an error.
            let mut tampered = ciphertext.clone();
            tampered[0] ^= 1;
            assert_ne!(Ok(shared_secret.clone()), decap(decapsulate, &secret_key, &tampered), "{name}");
            let (other_secret_key, _) = key_pair(generate);
            assert_ne!(Ok(shared_secret), decap(decapsulate, &other_secret_key, &ciphertext), "{name}");
        }
    }

    #[test]
    fn ml_kem_rejects_keys_and_ciphertexts_of_another_set_test() {
        let invalid_key = cas_error_code(&CasError::InvalidKey);
        let keys: Vec<_> = SETS.iter().map(|set| key_pair(set.2)).collect();
        let ciphertexts: Vec<_> = SETS.iter().zip(&keys).map(|(set, (_, public_key))| encap(set.3, public_key).unwrap().0).collect();
        for (i, (name, _, _, encapsulate, decapsulate)) in SETS.iter().enumerate() {
            for j in (0..SETS.len()).filter(|j| *j != i) {
                assert_eq!(Err(invalid_key), encap(*encapsulate, &keys[j].1), "{name} with {}'s public key", SETS[j].0);
                assert_eq!(Err(invalid_key), decap(*decapsulate, &keys[j].0, &ciphertexts[i]), "{name} with {}'s secret key", SETS[j].0);
                // Each set's ciphertexts have their own length, so another
                // set's is an error rather than a rejected secret.
                assert!(decap(*decapsulate, &keys[i].0, &ciphertexts[j]).is_err(), "{name} with {}'s ciphertext", SETS[j].0);
            }
            let result = encapsulate(std::ptr::null(), 32);
            assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        }
    }
}
