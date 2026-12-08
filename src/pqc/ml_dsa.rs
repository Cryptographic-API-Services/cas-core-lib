//! ML-DSA (FIPS 204) signatures through cas-lib's `CASMlDsa`: ML-DSA-44,
//! ML-DSA-65 and ML-DSA-87.
//!
//! | Set | Signing key (seed) | Verification key | Signature |
//! |---|---|---|---|
//! | ML-DSA-44 | 32 B | 1312 B | 2420 B |
//! | ML-DSA-65 | 32 B | 1952 B | 3309 B |
//! | ML-DSA-87 | 32 B | 2592 B | 4627 B |
//!
//! Each set has `ml_dsa_<set>_generate_signing_and_verification_key`,
//! `_sign_message`, `_verify_signature`, and `_sign_message_with_context` /
//! `_verify_signature_with_context`, which bind the signature to a context
//! string of up to 255 bytes (FIPS 204's `ctx`; the plain functions use an
//! empty one). The unnumbered `ml_dsa_*` functions are ML-DSA-65, kept for
//! existing callers.

use cas_lib::error::CasResult;
use cas_lib::pqc::cas_ml_dsa::{CASMlDsa, CASMlDsa44, CASMlDsa65, CASMlDsa87};

use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, verify_result, CasVerifyResult};
use crate::pqc::types::{MlDsaKeyPairResult, MlDsaSignature};

fn generate<M: CASMlDsa>() -> MlDsaKeyPairResult {
    let key_pair = M::generate_signing_and_verification_key();
    MlDsaKeyPairResult {
        signing_key_ptr: export_bytes(&key_pair.signing_key),
        signing_key_length: key_pair.signing_key.len(),
        verification_key_ptr: export_bytes(&key_pair.verification_key),
        verification_key_length: key_pair.verification_key.len(),
        error_code: 0,
    }
}

fn into_signature(result: CasResult<Vec<u8>>) -> MlDsaSignature {
    match result {
        Ok(signature) => MlDsaSignature { signature_ptr: export_bytes(&signature), signature_length: signature.len(), error_code: 0 },
        Err(e) => MlDsaSignature { signature_ptr: std::ptr::null_mut(), signature_length: 0, error_code: cas_error_code(&e) },
    }
}

fn sign<M: CASMlDsa>(signing_key: *const u8, signing_key_length: usize, message: *const u8, message_length: usize) -> MlDsaSignature {
    into_signature((|| M::sign_message(bytes_from_ffi(message, message_length)?, bytes_from_ffi(signing_key, signing_key_length)?))())
}

fn sign_with_context<M: CASMlDsa>(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> MlDsaSignature {
    into_signature((|| {
        M::sign_message_with_context(
            bytes_from_ffi(message, message_length)?,
            bytes_from_ffi(context, context_length)?,
            bytes_from_ffi(signing_key, signing_key_length)?,
        )
    })())
}

fn verify<M: CASMlDsa>(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        M::verify_signature(
            bytes_from_ffi(message, message_length)?,
            bytes_from_ffi(signature, signature_length)?,
            bytes_from_ffi(verification_key, verification_key_length)?,
        )
    })())
}

fn verify_with_context<M: CASMlDsa>(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        M::verify_signature_with_context(
            bytes_from_ffi(message, message_length)?,
            bytes_from_ffi(signature, signature_length)?,
            bytes_from_ffi(context, context_length)?,
            bytes_from_ffi(verification_key, verification_key_length)?,
        )
    })())
}

/// ML-DSA-65 key pair. Same as `ml_dsa_65_generate_signing_and_verification_key`.
#[no_mangle]
pub extern "C" fn ml_dsa_generate_signing_and_verification_key() -> MlDsaKeyPairResult {
    generate::<CASMlDsa65>()
}

/// ML-DSA-65 signature. Same as `ml_dsa_65_sign_message`.
#[no_mangle]
pub extern "C" fn ml_dsa_sign_message(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
) -> MlDsaSignature {
    sign::<CASMlDsa65>(signing_key, signing_key_length, message, message_length)
}

/// Verifies an ML-DSA-65 signature. Same as `ml_dsa_65_verify_signature`.
#[no_mangle]
pub extern "C" fn ml_dsa_verify_signature(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify::<CASMlDsa65>(verification_key, verification_key_length, signature, signature_length, message, message_length)
}

/// ML-DSA-44 key pair: a 32-byte signing key (seed) and a 1312-byte
/// verification key.
#[no_mangle]
pub extern "C" fn ml_dsa_44_generate_signing_and_verification_key() -> MlDsaKeyPairResult {
    generate::<CASMlDsa44>()
}

/// ML-DSA-44 signature (2420 bytes) of `message`.
#[no_mangle]
pub extern "C" fn ml_dsa_44_sign_message(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
) -> MlDsaSignature {
    sign::<CASMlDsa44>(signing_key, signing_key_length, message, message_length)
}

/// Verifies an ML-DSA-44 signature.
#[no_mangle]
pub extern "C" fn ml_dsa_44_verify_signature(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify::<CASMlDsa44>(verification_key, verification_key_length, signature, signature_length, message, message_length)
}

/// ML-DSA-44 signature of `message` bound to `context` (at most 255 bytes).
#[no_mangle]
pub extern "C" fn ml_dsa_44_sign_message_with_context(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> MlDsaSignature {
    sign_with_context::<CASMlDsa44>(signing_key, signing_key_length, message, message_length, context, context_length)
}

/// Verifies an ML-DSA-44 signature made with `context`.
#[no_mangle]
pub extern "C" fn ml_dsa_44_verify_signature_with_context(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> CasVerifyResult {
    verify_with_context::<CASMlDsa44>(
        verification_key,
        verification_key_length,
        signature,
        signature_length,
        message,
        message_length,
        context,
        context_length,
    )
}

/// ML-DSA-65 key pair: a 32-byte signing key (seed) and a 1952-byte
/// verification key.
#[no_mangle]
pub extern "C" fn ml_dsa_65_generate_signing_and_verification_key() -> MlDsaKeyPairResult {
    generate::<CASMlDsa65>()
}

/// ML-DSA-65 signature (3309 bytes) of `message`.
#[no_mangle]
pub extern "C" fn ml_dsa_65_sign_message(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
) -> MlDsaSignature {
    sign::<CASMlDsa65>(signing_key, signing_key_length, message, message_length)
}

/// Verifies an ML-DSA-65 signature.
#[no_mangle]
pub extern "C" fn ml_dsa_65_verify_signature(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify::<CASMlDsa65>(verification_key, verification_key_length, signature, signature_length, message, message_length)
}

/// ML-DSA-65 signature of `message` bound to `context` (at most 255 bytes).
#[no_mangle]
pub extern "C" fn ml_dsa_65_sign_message_with_context(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> MlDsaSignature {
    sign_with_context::<CASMlDsa65>(signing_key, signing_key_length, message, message_length, context, context_length)
}

/// Verifies an ML-DSA-65 signature made with `context`.
#[no_mangle]
pub extern "C" fn ml_dsa_65_verify_signature_with_context(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> CasVerifyResult {
    verify_with_context::<CASMlDsa65>(
        verification_key,
        verification_key_length,
        signature,
        signature_length,
        message,
        message_length,
        context,
        context_length,
    )
}

/// ML-DSA-87 key pair: a 32-byte signing key (seed) and a 2592-byte
/// verification key.
#[no_mangle]
pub extern "C" fn ml_dsa_87_generate_signing_and_verification_key() -> MlDsaKeyPairResult {
    generate::<CASMlDsa87>()
}

/// ML-DSA-87 signature (4627 bytes) of `message`.
#[no_mangle]
pub extern "C" fn ml_dsa_87_sign_message(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
) -> MlDsaSignature {
    sign::<CASMlDsa87>(signing_key, signing_key_length, message, message_length)
}

/// Verifies an ML-DSA-87 signature.
#[no_mangle]
pub extern "C" fn ml_dsa_87_verify_signature(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify::<CASMlDsa87>(verification_key, verification_key_length, signature, signature_length, message, message_length)
}

/// ML-DSA-87 signature of `message` bound to `context` (at most 255 bytes).
#[no_mangle]
pub extern "C" fn ml_dsa_87_sign_message_with_context(
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> MlDsaSignature {
    sign_with_context::<CASMlDsa87>(signing_key, signing_key_length, message, message_length, context, context_length)
}

/// Verifies an ML-DSA-87 signature made with `context`.
#[no_mangle]
pub extern "C" fn ml_dsa_87_verify_signature_with_context(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> CasVerifyResult {
    verify_with_context::<CASMlDsa87>(
        verification_key,
        verification_key_length,
        signature,
        signature_length,
        message,
        message_length,
        context,
        context_length,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::random::os_random::random_bytes;
    use crate::pqc::types::free_ml_dsa_key_pair_result;
    use cas_lib::error::CasError;

    type Generate = extern "C" fn() -> MlDsaKeyPairResult;
    type Sign = extern "C" fn(*const u8, usize, *const u8, usize) -> MlDsaSignature;
    type Verify = extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> CasVerifyResult;
    type SignContext = extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> MlDsaSignature;
    type VerifyContext = extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize, *const u8, usize) -> CasVerifyResult;

    struct Set {
        name: &'static str,
        lengths: (usize, usize, usize),
        generate: Generate,
        sign: Sign,
        verify: Verify,
        sign_context: SignContext,
        verify_context: VerifyContext,
    }

    const SETS: [Set; 3] = [
        Set {
            name: "ML-DSA-44",
            lengths: (32, 1312, 2420),
            generate: ml_dsa_44_generate_signing_and_verification_key,
            sign: ml_dsa_44_sign_message,
            verify: ml_dsa_44_verify_signature,
            sign_context: ml_dsa_44_sign_message_with_context,
            verify_context: ml_dsa_44_verify_signature_with_context,
        },
        Set {
            name: "ML-DSA-65",
            lengths: (32, 1952, 3309),
            generate: ml_dsa_65_generate_signing_and_verification_key,
            sign: ml_dsa_65_sign_message,
            verify: ml_dsa_65_verify_signature,
            sign_context: ml_dsa_65_sign_message_with_context,
            verify_context: ml_dsa_65_verify_signature_with_context,
        },
        Set {
            name: "ML-DSA-87",
            lengths: (32, 2592, 4627),
            generate: ml_dsa_87_generate_signing_and_verification_key,
            sign: ml_dsa_87_sign_message,
            verify: ml_dsa_87_verify_signature,
            sign_context: ml_dsa_87_sign_message_with_context,
            verify_context: ml_dsa_87_verify_signature_with_context,
        },
    ];

    /// A key pair as (signing key, verification key), freed.
    fn key_pair(set: &Set) -> (Vec<u8>, Vec<u8>) {
        let mut keys = (set.generate)();
        assert_eq!(0, keys.error_code);
        let pair = (
            take_bytes(keys.signing_key_ptr, keys.signing_key_length),
            take_bytes(keys.verification_key_ptr, keys.verification_key_length),
        );
        free_ml_dsa_key_pair_result(&mut keys);
        pair
    }

    fn take_signature(signature: MlDsaSignature) -> Result<Vec<u8>, i32> {
        if signature.error_code != 0 {
            assert!(signature.signature_ptr.is_null());
            return Err(signature.error_code);
        }
        let bytes = take_bytes(signature.signature_ptr, signature.signature_length);
        free_bytes(signature.signature_ptr);
        Ok(bytes)
    }

    fn sign(set: &Set, signing_key: &[u8], message: &[u8]) -> Result<Vec<u8>, i32> {
        take_signature((set.sign)(signing_key.as_ptr(), signing_key.len(), message.as_ptr(), message.len()))
    }

    fn sign_context(set: &Set, signing_key: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, i32> {
        take_signature((set.sign_context)(signing_key.as_ptr(), signing_key.len(), message.as_ptr(), message.len(), context.as_ptr(), context.len()))
    }

    fn verify(set: &Set, verification_key: &[u8], signature: &[u8], message: &[u8]) -> Result<bool, i32> {
        let result = (set.verify)(verification_key.as_ptr(), verification_key.len(), signature.as_ptr(), signature.len(), message.as_ptr(), message.len());
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    fn verify_context(set: &Set, verification_key: &[u8], signature: &[u8], message: &[u8], context: &[u8]) -> Result<bool, i32> {
        let result = (set.verify_context)(
            verification_key.as_ptr(),
            verification_key.len(),
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context.len(),
        );
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    #[test]
    fn ml_dsa_sign_and_verify_every_set_test() {
        let message = b"ML-DSA round trip";
        for set in &SETS {
            let (signing_key, verification_key) = key_pair(set);
            assert_eq!(set.lengths, (signing_key.len(), verification_key.len(), set.lengths.2), "{}", set.name);
            let signature = sign(set, &signing_key, message).unwrap();
            assert_eq!(set.lengths.2, signature.len(), "{}", set.name);
            assert_eq!(Ok(true), verify(set, &verification_key, &signature, message), "{}", set.name);
            assert_eq!(Ok(false), verify(set, &verification_key, &signature, b"ML-DSA round tripp"), "{}", set.name);
            // A plain signature is a signature with an empty context.
            assert_eq!(Ok(true), verify_context(set, &verification_key, &signature, message, &[]), "{}", set.name);
        }
    }

    #[test]
    fn ml_dsa_context_binds_the_signature_test() {
        let message = b"ML-DSA with a context";
        for set in &SETS {
            let (signing_key, verification_key) = key_pair(set);
            let signature = sign_context(set, &signing_key, message, b"application v1").unwrap();
            assert_eq!(Ok(true), verify_context(set, &verification_key, &signature, message, b"application v1"), "{}", set.name);
            assert_eq!(Ok(false), verify_context(set, &verification_key, &signature, message, b"application v2"), "{}", set.name);
            assert_eq!(Ok(false), verify(set, &verification_key, &signature, message), "{}", set.name);

            let longest = [7u8; 255];
            let signature = sign_context(set, &signing_key, message, &longest).unwrap();
            assert_eq!(Ok(true), verify_context(set, &verification_key, &signature, message, &longest), "{}", set.name);
            let invalid = cas_error_code(&CasError::InvalidParameters);
            assert_eq!(Err(invalid), sign_context(set, &signing_key, message, &[7u8; 256]), "{}", set.name);
            assert_eq!(Err(invalid), verify_context(set, &verification_key, &signature, message, &[7u8; 256]), "{}", set.name);
        }
    }

    /// The unnumbered functions are ML-DSA-65.
    #[test]
    fn ml_dsa_unnumbered_functions_are_ml_dsa_65_test() {
        let message = b"unnumbered";
        let mut keys = ml_dsa_generate_signing_and_verification_key();
        assert_eq!((32, 1952), (keys.signing_key_length, keys.verification_key_length));
        let signing_key = take_bytes(keys.signing_key_ptr, keys.signing_key_length);
        let verification_key = take_bytes(keys.verification_key_ptr, keys.verification_key_length);
        free_ml_dsa_key_pair_result(&mut keys);
        let signature = take_signature(ml_dsa_sign_message(signing_key.as_ptr(), signing_key.len(), message.as_ptr(), message.len())).unwrap();
        assert_eq!(Ok(true), verify(&SETS[1], &verification_key, &signature, message));
        let result = ml_dsa_verify_signature(verification_key.as_ptr(), verification_key.len(), signature.as_ptr(), signature.len(), message.as_ptr(), message.len());
        assert_eq!((true, 0), (result.is_valid, result.error_code));
    }

    #[test]
    fn ml_dsa_keys_and_signatures_from_another_set_are_rejected_test() {
        let message = b"cross-set";
        let invalid_key = cas_error_code(&CasError::InvalidKey);
        let invalid_signature = cas_error_code(&CasError::InvalidSignature);
        let keys: Vec<_> = SETS.iter().map(key_pair).collect();
        let signatures: Vec<_> = SETS.iter().zip(&keys).map(|(set, (signing_key, _))| sign(set, signing_key, message).unwrap()).collect();
        for (i, set) in SETS.iter().enumerate() {
            for (j, (_, verification_key)) in keys.iter().enumerate() {
                if i == j {
                    continue;
                }
                // Another set's verification key, or another set's signature.
                assert_eq!(Err(invalid_key), verify(set, verification_key, &signatures[i], message), "{} with {}'s key", set.name, SETS[j].name);
                assert_eq!(Err(invalid_signature), verify(set, &keys[i].1, &signatures[j], message), "{} with {}'s signature", set.name, SETS[j].name);
            }
            // Signing keys are all 32-byte seeds, so only the length is checked.
            let short_key = random_bytes(31).unwrap();
            assert_eq!(Err(invalid_key), sign(set, &short_key, message), "{}", set.name);
            let result = (set.sign)(std::ptr::null(), 32, message.as_ptr(), message.len());
            assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        }
    }
}
