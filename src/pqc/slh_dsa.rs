//! SLH-DSA (FIPS 205) signatures through cas-lib's `CASSlhDsa`.
//!
//! - `slh_dsa_generate_signing_and_verification_key`, `slh_dsa_sign_message`
//!   and `slh_dsa_verify_signature` are SLH-DSA-SHAKE-128f, as they always were.
//! - The `slh_dsa_parameter_set_*` functions take one of the twelve parameter
//!   sets as a `parameter_set` number (the `SLH_DSA_*` constants below), and add
//!   `_with_context` variants that bind the signature to a context string of up
//!   to 255 bytes (FIPS 205's `ctx`; the others use an empty one). An unknown
//!   number returns `InvalidParameters` (6).
//!
//! | Sets | Signing key | Verification key | Signature (s / f) |
//! |---|---|---|---|
//! | SHA2-128, SHAKE-128 | 64 B | 32 B | 7856 B / 17088 B |
//! | SHA2-192, SHAKE-192 | 96 B | 48 B | 16224 B / 35664 B |
//! | SHA2-256, SHAKE-256 | 128 B | 64 B | 29792 B / 49856 B |
//!
//! The "s" sets make small signatures slowly; the "f" sets sign fast but make
//! larger ones.

use cas_lib::error::{CasError, CasResult};
use cas_lib::pqc::cas_slh_dsa::{
    CASSlhDsa, CASSlhDsaSha2_128f, CASSlhDsaSha2_128s, CASSlhDsaSha2_192f, CASSlhDsaSha2_192s, CASSlhDsaSha2_256f, CASSlhDsaSha2_256s,
    CASSlhDsaShake128f, CASSlhDsaShake128s, CASSlhDsaShake192f, CASSlhDsaShake192s, CASSlhDsaShake256f, CASSlhDsaShake256s,
};

use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, verify_result, CasVerifyResult};
use crate::pqc::types::{SlhDsaKeyPairResult, SlhDsaSignature};

/// `parameter_set` for SLH-DSA-SHA2-128s.
pub const SLH_DSA_SHA2_128S: u32 = 0;
/// `parameter_set` for SLH-DSA-SHA2-128f.
pub const SLH_DSA_SHA2_128F: u32 = 1;
/// `parameter_set` for SLH-DSA-SHA2-192s.
pub const SLH_DSA_SHA2_192S: u32 = 2;
/// `parameter_set` for SLH-DSA-SHA2-192f.
pub const SLH_DSA_SHA2_192F: u32 = 3;
/// `parameter_set` for SLH-DSA-SHA2-256s.
pub const SLH_DSA_SHA2_256S: u32 = 4;
/// `parameter_set` for SLH-DSA-SHA2-256f.
pub const SLH_DSA_SHA2_256F: u32 = 5;
/// `parameter_set` for SLH-DSA-SHAKE-128s.
pub const SLH_DSA_SHAKE_128S: u32 = 6;
/// `parameter_set` for SLH-DSA-SHAKE-128f (the set the unnumbered functions use).
pub const SLH_DSA_SHAKE_128F: u32 = 7;
/// `parameter_set` for SLH-DSA-SHAKE-192s.
pub const SLH_DSA_SHAKE_192S: u32 = 8;
/// `parameter_set` for SLH-DSA-SHAKE-192f.
pub const SLH_DSA_SHAKE_192F: u32 = 9;
/// `parameter_set` for SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256S: u32 = 10;
/// `parameter_set` for SLH-DSA-SHAKE-256f.
pub const SLH_DSA_SHAKE_256F: u32 = 11;

/// Calls `$f::<set>(args)` for the set `$set` names, or evaluates `$unknown`.
macro_rules! with_parameter_set {
    ($set:expr, $f:ident($($arg:expr),*), $unknown:expr) => {
        match $set {
            SLH_DSA_SHA2_128S => $f::<CASSlhDsaSha2_128s>($($arg),*),
            SLH_DSA_SHA2_128F => $f::<CASSlhDsaSha2_128f>($($arg),*),
            SLH_DSA_SHA2_192S => $f::<CASSlhDsaSha2_192s>($($arg),*),
            SLH_DSA_SHA2_192F => $f::<CASSlhDsaSha2_192f>($($arg),*),
            SLH_DSA_SHA2_256S => $f::<CASSlhDsaSha2_256s>($($arg),*),
            SLH_DSA_SHA2_256F => $f::<CASSlhDsaSha2_256f>($($arg),*),
            SLH_DSA_SHAKE_128S => $f::<CASSlhDsaShake128s>($($arg),*),
            SLH_DSA_SHAKE_128F => $f::<CASSlhDsaShake128f>($($arg),*),
            SLH_DSA_SHAKE_192S => $f::<CASSlhDsaShake192s>($($arg),*),
            SLH_DSA_SHAKE_192F => $f::<CASSlhDsaShake192f>($($arg),*),
            SLH_DSA_SHAKE_256S => $f::<CASSlhDsaShake256s>($($arg),*),
            SLH_DSA_SHAKE_256F => $f::<CASSlhDsaShake256f>($($arg),*),
            _ => $unknown,
        }
    };
}

fn unknown_parameter_set() -> CasError {
    CasError::InvalidParameters
}

fn generate<S: CASSlhDsa>() -> SlhDsaKeyPairResult {
    let key_pair = S::generate_signing_and_verification_key();
    SlhDsaKeyPairResult {
        signing_key_ptr: export_bytes(&key_pair.signing_key),
        signing_key_length: key_pair.signing_key.len(),
        verification_key_ptr: export_bytes(&key_pair.verification_key),
        verification_key_length: key_pair.verification_key.len(),
        error_code: 0,
    }
}

fn into_signature(result: CasResult<Vec<u8>>) -> SlhDsaSignature {
    match result {
        Ok(signature) => SlhDsaSignature { signature_ptr: export_bytes(&signature), signature_length: signature.len(), error_code: 0 },
        Err(e) => SlhDsaSignature { signature_ptr: std::ptr::null_mut(), signature_length: 0, error_code: cas_error_code(&e) },
    }
}

/// Signs with set `S`; `context` is `None` for the plain signature.
fn sign<S: CASSlhDsa>(signing_key: Vec<u8>, message: Vec<u8>, context: Option<Vec<u8>>) -> CasResult<Vec<u8>> {
    match context {
        Some(context) => S::sign_message_with_context(message, context, signing_key),
        None => S::sign_message(message, signing_key),
    }
}

/// Verifies with set `S`; `context` is `None` for the plain signature.
fn verify<S: CASSlhDsa>(verification_key: Vec<u8>, signature: Vec<u8>, message: Vec<u8>, context: Option<Vec<u8>>) -> CasResult<bool> {
    match context {
        Some(context) => S::verify_signature_with_context(message, signature, context, verification_key),
        None => S::verify_signature(message, signature, verification_key),
    }
}

fn sign_ffi(
    parameter_set: u32,
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: Option<(*const u8, usize)>,
) -> SlhDsaSignature {
    into_signature((|| {
        let signing_key = bytes_from_ffi(signing_key, signing_key_length)?;
        let message = bytes_from_ffi(message, message_length)?;
        let context = context.map(|(ptr, length)| bytes_from_ffi(ptr, length)).transpose()?;
        with_parameter_set!(parameter_set, sign(signing_key, message, context), Err(unknown_parameter_set()))
    })())
}

#[allow(clippy::too_many_arguments)]
fn verify_ffi(
    parameter_set: u32,
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: Option<(*const u8, usize)>,
) -> CasVerifyResult {
    verify_result((|| {
        let verification_key = bytes_from_ffi(verification_key, verification_key_length)?;
        let signature = bytes_from_ffi(signature, signature_length)?;
        let message = bytes_from_ffi(message, message_length)?;
        let context = context.map(|(ptr, length)| bytes_from_ffi(ptr, length)).transpose()?;
        with_parameter_set!(parameter_set, verify(verification_key, signature, message, context), Err(unknown_parameter_set()))
    })())
}

/// SLH-DSA-SHAKE-128f key pair: a 64-byte signing key and a 32-byte
/// verification key.
#[no_mangle]
pub extern "C" fn slh_dsa_generate_signing_and_verification_key() -> SlhDsaKeyPairResult {
    generate::<CASSlhDsaShake128f>()
}

/// SLH-DSA-SHAKE-128f signature (17088 bytes) of `message`.
#[no_mangle]
pub extern "C" fn slh_dsa_sign_message(signing_key: *const u8, signing_key_length: usize, message: *const u8, message_length: usize) -> SlhDsaSignature {
    sign_ffi(SLH_DSA_SHAKE_128F, signing_key, signing_key_length, message, message_length, None)
}

/// Verifies an SLH-DSA-SHAKE-128f signature.
#[no_mangle]
pub extern "C" fn slh_dsa_verify_signature(
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify_ffi(SLH_DSA_SHAKE_128F, verification_key, verification_key_length, signature, signature_length, message, message_length, None)
}

/// Key pair for `parameter_set` (an `SLH_DSA_*` constant). Free it with
/// `free_slh_dsa_key_pair_result`. An unknown set returns `InvalidParameters`
/// and null pointers.
#[no_mangle]
pub extern "C" fn slh_dsa_parameter_set_generate_signing_and_verification_key(parameter_set: u32) -> SlhDsaKeyPairResult {
    with_parameter_set!(
        parameter_set,
        generate(),
        SlhDsaKeyPairResult {
            signing_key_ptr: std::ptr::null_mut(),
            signing_key_length: 0,
            verification_key_ptr: std::ptr::null_mut(),
            verification_key_length: 0,
            error_code: cas_error_code(&unknown_parameter_set()),
        }
    )
}

/// Signature of `message` with `parameter_set` (an `SLH_DSA_*` constant).
#[no_mangle]
pub extern "C" fn slh_dsa_parameter_set_sign_message(
    parameter_set: u32,
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
) -> SlhDsaSignature {
    sign_ffi(parameter_set, signing_key, signing_key_length, message, message_length, None)
}

/// Verifies a `parameter_set` signature of `message`.
#[no_mangle]
pub extern "C" fn slh_dsa_parameter_set_verify_signature(
    parameter_set: u32,
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
) -> CasVerifyResult {
    verify_ffi(parameter_set, verification_key, verification_key_length, signature, signature_length, message, message_length, None)
}

/// Signature of `message` with `parameter_set`, bound to `context` (at most
/// 255 bytes).
#[no_mangle]
pub extern "C" fn slh_dsa_parameter_set_sign_message_with_context(
    parameter_set: u32,
    signing_key: *const u8,
    signing_key_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> SlhDsaSignature {
    sign_ffi(parameter_set, signing_key, signing_key_length, message, message_length, Some((context, context_length)))
}

/// Verifies a `parameter_set` signature of `message` made with `context`.
#[no_mangle]
pub extern "C" fn slh_dsa_parameter_set_verify_signature_with_context(
    parameter_set: u32,
    verification_key: *const u8,
    verification_key_length: usize,
    signature: *const u8,
    signature_length: usize,
    message: *const u8,
    message_length: usize,
    context: *const u8,
    context_length: usize,
) -> CasVerifyResult {
    verify_ffi(
        parameter_set,
        verification_key,
        verification_key_length,
        signature,
        signature_length,
        message,
        message_length,
        Some((context, context_length)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use crate::pqc::types::free_slh_dsa_key_pair_result;
    use cas_lib::random::os_random::random_bytes;

    /// (set, name, (signing key, verification key, signature) lengths)
    const SETS: [(u32, &str, (usize, usize, usize)); 12] = [
        (SLH_DSA_SHA2_128S, "SHA2-128s", (64, 32, 7856)),
        (SLH_DSA_SHA2_128F, "SHA2-128f", (64, 32, 17088)),
        (SLH_DSA_SHA2_192S, "SHA2-192s", (96, 48, 16224)),
        (SLH_DSA_SHA2_192F, "SHA2-192f", (96, 48, 35664)),
        (SLH_DSA_SHA2_256S, "SHA2-256s", (128, 64, 29792)),
        (SLH_DSA_SHA2_256F, "SHA2-256f", (128, 64, 49856)),
        (SLH_DSA_SHAKE_128S, "SHAKE-128s", (64, 32, 7856)),
        (SLH_DSA_SHAKE_128F, "SHAKE-128f", (64, 32, 17088)),
        (SLH_DSA_SHAKE_192S, "SHAKE-192s", (96, 48, 16224)),
        (SLH_DSA_SHAKE_192F, "SHAKE-192f", (96, 48, 35664)),
        (SLH_DSA_SHAKE_256S, "SHAKE-256s", (128, 64, 29792)),
        (SLH_DSA_SHAKE_256F, "SHAKE-256f", (128, 64, 49856)),
    ];

    fn key_pair(set: u32) -> (Vec<u8>, Vec<u8>) {
        let mut keys = slh_dsa_parameter_set_generate_signing_and_verification_key(set);
        assert_eq!(0, keys.error_code);
        let pair = (take_bytes(keys.signing_key_ptr, keys.signing_key_length), take_bytes(keys.verification_key_ptr, keys.verification_key_length));
        free_slh_dsa_key_pair_result(&mut keys);
        pair
    }

    fn take_signature(signature: SlhDsaSignature) -> Result<Vec<u8>, i32> {
        if signature.error_code != 0 {
            assert!(signature.signature_ptr.is_null());
            return Err(signature.error_code);
        }
        let bytes = take_bytes(signature.signature_ptr, signature.signature_length);
        free_bytes(signature.signature_ptr);
        Ok(bytes)
    }

    fn sign(set: u32, signing_key: &[u8], message: &[u8], context: Option<&[u8]>) -> Result<Vec<u8>, i32> {
        take_signature(match context {
            Some(context) => slh_dsa_parameter_set_sign_message_with_context(
                set,
                signing_key.as_ptr(),
                signing_key.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
            ),
            None => slh_dsa_parameter_set_sign_message(set, signing_key.as_ptr(), signing_key.len(), message.as_ptr(), message.len()),
        })
    }

    fn verify(set: u32, verification_key: &[u8], signature: &[u8], message: &[u8], context: Option<&[u8]>) -> Result<bool, i32> {
        let result = match context {
            Some(context) => slh_dsa_parameter_set_verify_signature_with_context(
                set,
                verification_key.as_ptr(),
                verification_key.len(),
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
            ),
            None => slh_dsa_parameter_set_verify_signature(
                set,
                verification_key.as_ptr(),
                verification_key.len(),
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
            ),
        };
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    /// Every set: key and signature lengths, a context-bound signature that
    /// verifies only with its context, and a plain one that verifies as a
    /// signature with an empty context. The "s" sets are slow, so each set
    /// signs twice.
    #[test]
    fn slh_dsa_every_parameter_set_test() {
        let message = b"SLH-DSA parameter sets";
        for (set, name, lengths) in SETS {
            let (signing_key, verification_key) = key_pair(set);
            let signature = sign(set, &signing_key, message, Some(b"application v1")).unwrap();
            assert_eq!(lengths, (signing_key.len(), verification_key.len(), signature.len()), "{name}");
            assert_eq!(Ok(true), verify(set, &verification_key, &signature, message, Some(b"application v1")), "{name}");
            assert_eq!(Ok(false), verify(set, &verification_key, &signature, message, Some(b"application v2")), "{name}");
            assert_eq!(Ok(false), verify(set, &verification_key, &signature, message, None), "{name}");
            assert_eq!(Ok(false), verify(set, &verification_key, &signature, b"another message", Some(b"application v1")), "{name}");

            let plain = sign(set, &signing_key, message, None).unwrap();
            assert_eq!(Ok(true), verify(set, &verification_key, &plain, message, None), "{name}");
            assert_eq!(Ok(true), verify(set, &verification_key, &plain, message, Some(&[])), "{name}");
        }
    }

    /// The unnumbered functions are SLH-DSA-SHAKE-128f.
    #[test]
    fn slh_dsa_unnumbered_functions_are_shake_128f_test() {
        let message = b"unnumbered";
        let mut keys = slh_dsa_generate_signing_and_verification_key();
        assert_eq!((64, 32), (keys.signing_key_length, keys.verification_key_length));
        let signing_key = take_bytes(keys.signing_key_ptr, keys.signing_key_length);
        let verification_key = take_bytes(keys.verification_key_ptr, keys.verification_key_length);
        free_slh_dsa_key_pair_result(&mut keys);
        let signature = take_signature(slh_dsa_sign_message(signing_key.as_ptr(), signing_key.len(), message.as_ptr(), message.len())).unwrap();
        assert_eq!(Ok(true), verify(SLH_DSA_SHAKE_128F, &verification_key, &signature, message, None));
        let other = sign(SLH_DSA_SHAKE_128F, &signing_key, message, None).unwrap();
        let result = slh_dsa_verify_signature(verification_key.as_ptr(), verification_key.len(), other.as_ptr(), other.len(), message.as_ptr(), message.len());
        assert_eq!((true, 0), (result.is_valid, result.error_code));
    }

    #[test]
    fn slh_dsa_rejects_bad_parameters_test() {
        let invalid_parameters = cas_error_code(&CasError::InvalidParameters);
        let message = b"bad parameters";
        let (signing_key, verification_key) = key_pair(SLH_DSA_SHA2_128F);
        let signature = sign(SLH_DSA_SHA2_128F, &signing_key, message, None).unwrap();

        // An unknown parameter set.
        for set in [12, 99, u32::MAX] {
            let keys = slh_dsa_parameter_set_generate_signing_and_verification_key(set);
            assert_eq!(invalid_parameters, keys.error_code);
            assert!(keys.signing_key_ptr.is_null() && keys.verification_key_ptr.is_null());
            assert_eq!(Err(invalid_parameters), sign(set, &signing_key, message, None));
            assert_eq!(Err(invalid_parameters), verify(set, &verification_key, &signature, message, None));
        }

        // A context over 255 bytes.
        assert_eq!(Err(invalid_parameters), sign(SLH_DSA_SHA2_128F, &signing_key, message, Some(&[1u8; 256])));
        assert_eq!(Err(invalid_parameters), verify(SLH_DSA_SHA2_128F, &verification_key, &signature, message, Some(&[1u8; 256])));

        // Keys and signatures from another set: SHAKE-128f has the same key
        // lengths, so its keys are accepted but don't verify; 192f's lengths differ.
        assert_eq!(Ok(false), verify(SLH_DSA_SHAKE_128F, &verification_key, &signature, message, None));
        let (_, other_verification_key) = key_pair(SLH_DSA_SHA2_192F);
        assert_eq!(Err(cas_error_code(&CasError::InvalidKey)), verify(SLH_DSA_SHA2_128F, &other_verification_key, &signature, message, None));
        assert_eq!(Err(cas_error_code(&CasError::InvalidKey)), sign(SLH_DSA_SHA2_192F, &signing_key, message, None));
        assert!(verify(SLH_DSA_SHA2_192F, &other_verification_key, &signature, message, None).is_err());
        let short_key = random_bytes(63).unwrap();
        assert_eq!(Err(cas_error_code(&CasError::InvalidKey)), sign(SLH_DSA_SHA2_128F, &short_key, message, None));
        let result = slh_dsa_parameter_set_sign_message(SLH_DSA_SHA2_128F, std::ptr::null(), 64, message.as_ptr(), message.len());
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
    }
}
