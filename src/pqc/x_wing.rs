//! X-Wing (draft-connolly-cfrg-xwing-kem-06), the hybrid KEM that combines
//! X25519 and ML-KEM-768 so the shared secret stays secure if either holds,
//! through cas-lib's `CASXWingKem`.
//!
//! The functions and result structs are the same as ML-KEM's
//! (`MlKemKeyPairResult`, `MlKemEncapsulateResult`, `MlKemDecapsulateResult`),
//! so X-Wing is a drop-in alternative to ML-KEM-768:
//!
//! | | Length |
//! |---|---|
//! | Secret key (a seed both halves are derived from) | 32 B |
//! | Public key (ML-KEM-768 key, X25519 key) | 1216 B |
//! | Ciphertext | 1120 B |
//! | Shared secret | 32 B |
//!
//! A tampered ciphertext, or one for another key, decapsulates to a different
//! secret rather than an error (implicit rejection).

use cas_lib::pqc::cas_x_wing::{CASXWing, CASXWingKem};

use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};
use crate::pqc::types::{MlKemDecapsulateResult, MlKemEncapsulateResult, MlKemKeyPairResult};

/// X-Wing key pair: a 32-byte secret key and a 1216-byte public key. Free it
/// with `free_ml_kem_key_pair_result`.
#[no_mangle]
pub extern "C" fn x_wing_generate_key_pair() -> MlKemKeyPairResult {
    let key_pair = CASXWing::generate_key_pair();
    MlKemKeyPairResult {
        secret_key_ptr: export_bytes(&key_pair.secret_key),
        secret_key_length: key_pair.secret_key.len(),
        public_key_ptr: export_bytes(&key_pair.public_key),
        public_key_length: key_pair.public_key.len(),
        error_code: 0,
    }
}

/// Encapsulates a fresh 32-byte shared secret to an X-Wing public key. Free
/// the result with `free_ml_kem_encapsulate_result`.
#[no_mangle]
pub extern "C" fn x_wing_encapsulate_shared_secret(public_key: *const u8, public_key_length: usize) -> MlKemEncapsulateResult {
    match bytes_from_ffi(public_key, public_key_length).and_then(CASXWing::encapsulate) {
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

/// Decapsulates an X-Wing ciphertext with the secret key.
#[no_mangle]
pub extern "C" fn x_wing_decapsulate_shared_secret(
    secret_key: *const u8,
    secret_key_length: usize,
    ciphertext: *const u8,
    ciphertext_length: usize,
) -> MlKemDecapsulateResult {
    match (|| CASXWing::decapsulate(bytes_from_ffi(secret_key, secret_key_length)?, bytes_from_ffi(ciphertext, ciphertext_length)?))() {
        Ok(shared_secret) => MlKemDecapsulateResult {
            shared_secret_ptr: export_bytes(&shared_secret),
            shared_secret_length: shared_secret.len(),
            error_code: 0,
        },
        Err(e) => MlKemDecapsulateResult { shared_secret_ptr: std::ptr::null_mut(), shared_secret_length: 0, error_code: cas_error_code(&e) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes, test_vector};
    use crate::pqc::types::{free_ml_kem_encapsulate_result, free_ml_kem_key_pair_result};
    use cas_lib::error::CasError;

    fn encap(public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i32> {
        let mut result = x_wing_encapsulate_shared_secret(public_key.as_ptr(), public_key.len());
        if result.error_code != 0 {
            assert!(result.ciphertext_ptr.is_null() && result.shared_secret_ptr.is_null());
            return Err(result.error_code);
        }
        let out = (take_bytes(result.ciphertext_ptr, result.ciphertext_length), take_bytes(result.shared_secret_ptr, result.shared_secret_length));
        free_ml_kem_encapsulate_result(&mut result);
        Ok(out)
    }

    fn decap(secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, i32> {
        let result = x_wing_decapsulate_shared_secret(secret_key.as_ptr(), secret_key.len(), ciphertext.as_ptr(), ciphertext.len());
        if result.error_code != 0 {
            assert!(result.shared_secret_ptr.is_null());
            return Err(result.error_code);
        }
        let shared_secret = take_bytes(result.shared_secret_ptr, result.shared_secret_length);
        free_bytes(result.shared_secret_ptr);
        Ok(shared_secret)
    }

    /// The draft's Appendix C vectors: each ciphertext decapsulates to its
    /// shared secret, and a fresh encapsulation to its public key round-trips.
    #[test]
    fn x_wing_draft_06_vectors_test() {
        for i in 0..3 {
            let vector = |name: &str| test_vector("x_wing_draft06.txt", &format!("{name}{i}"));
            let (secret_key, public_key) = (vector("sk"), vector("pk"));
            assert_eq!(Ok(vector("ss")), decap(&secret_key, &vector("ct")), "vector {i}");
            let (ciphertext, shared_secret) = encap(&public_key).unwrap();
            assert_eq!(Ok(shared_secret), decap(&secret_key, &ciphertext), "vector {i}");
        }
    }

    #[test]
    fn x_wing_round_trip_and_implicit_rejection_test() {
        let mut keys = x_wing_generate_key_pair();
        assert_eq!((0, 32, 1216), (keys.error_code, keys.secret_key_length, keys.public_key_length));
        let secret_key = take_bytes(keys.secret_key_ptr, keys.secret_key_length);
        let public_key = take_bytes(keys.public_key_ptr, keys.public_key_length);
        free_ml_kem_key_pair_result(&mut keys);

        let (ciphertext, shared_secret) = encap(&public_key).unwrap();
        assert_eq!((1120, 32), (ciphertext.len(), shared_secret.len()));
        assert_eq!(Ok(shared_secret.clone()), decap(&secret_key, &ciphertext));
        // Tampering with either half of the ciphertext changes the secret.
        for index in [0, 1119] {
            let mut tampered = ciphertext.clone();
            tampered[index] ^= 1;
            let other = decap(&secret_key, &tampered).unwrap();
            assert_ne!(shared_secret, other, "byte {index}");
        }
    }

    #[test]
    fn x_wing_rejects_bad_lengths_test() {
        let invalid_key = cas_error_code(&CasError::InvalidKey);
        let mut keys = x_wing_generate_key_pair();
        let secret_key = take_bytes(keys.secret_key_ptr, keys.secret_key_length);
        let public_key = take_bytes(keys.public_key_ptr, keys.public_key_length);
        free_ml_kem_key_pair_result(&mut keys);
        let (ciphertext, _) = encap(&public_key).unwrap();

        assert_eq!(Err(invalid_key), encap(&public_key[..1215]));
        assert_eq!(Err(invalid_key), decap(&secret_key[..31], &ciphertext));
        assert_eq!(Err(cas_error_code(&CasError::InvalidInput)), decap(&secret_key, &ciphertext[..1119]));
        // An ML-KEM-768 public key alone is not an X-Wing key.
        let mut ml_kem = crate::pqc::ml_kem::ml_kem_768_generate_key_pair();
        let ml_kem_public_key = take_bytes(ml_kem.public_key_ptr, ml_kem.public_key_length);
        free_ml_kem_key_pair_result(&mut ml_kem);
        assert_eq!(Err(invalid_key), encap(&ml_kem_public_key));
        let result = x_wing_encapsulate_shared_secret(std::ptr::null(), 1216);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
    }
}
