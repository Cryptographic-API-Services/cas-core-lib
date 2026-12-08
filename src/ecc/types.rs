use std::ffi::{c_char, c_uchar};

use crate::helpers::free_cstring_field;

/// PEM-encoded elliptic-curve key pair from `ecdsa_generate_key_pair` or
/// `ecdh_generate_key_pair`: `private_key` is PKCS#8 (`PRIVATE KEY`) and
/// secret, `public_key` is SPKI (`PUBLIC KEY`).
///
/// The caller owns both strings and must free them: pass the struct to
/// [`free_ec_key_pair_result`], or call `free_cstring` (not `free_bytes`) once
/// on each pointer. Both are null when `error_code` is non-zero.
#[repr(C)]
pub struct EcKeyPairResult {
    pub private_key: *mut c_char,
    pub public_key: *mut c_char,
    /// `0` on success. `InvalidParameters` (6) for an unknown `curve`,
    /// `KeyGenerationFailed` (10) if the OS random number generator fails.
    pub error_code: i32,
}

/// ECDSA signature from `ecdsa_sign` (IEEE P1363) or `ecdsa_sign_der` (DER).
///
/// The caller owns `signature_ptr` and frees it with `free_bytes`. It is null
/// when `error_code` is non-zero.
#[repr(C)]
pub struct EcdsaSignatureResult {
    pub signature_ptr: *mut c_uchar,
    pub signature_length: usize,
    /// `0` on success. `InvalidPemKey` (5) for a key that can't be parsed or
    /// is for another curve, `InvalidParameters` (6) for an unknown `curve`.
    pub error_code: i32,
}

/// ECDH shared secret from `ecdh_diffie_hellman`: the x-coordinate of the
/// shared point, padded to the field size.
///
/// The caller owns `shared_secret_ptr` (secret) and frees it with
/// `free_bytes`. It is null when `error_code` is non-zero. Pass it through a
/// KDF such as `hkdf_sha256_derive` before using it as a key.
#[repr(C)]
pub struct EcdhSharedSecretResult {
    pub shared_secret_ptr: *mut c_uchar,
    pub shared_secret_length: usize,
    /// `0` on success. `InvalidPemKey` (5) for a key that can't be parsed, is
    /// for another curve, or (the peer's) isn't a valid point;
    /// `InvalidParameters` (6) for an unknown `curve`.
    pub error_code: i32,
}

/// Frees both strings of an [`EcKeyPairResult`] and nulls its fields, so a
/// second call is harmless. A null `result` (or null fields, after an error)
/// is ignored.
#[no_mangle]
pub extern "C" fn free_ec_key_pair_result(result: *mut EcKeyPairResult) {
    let Some(result) = (unsafe { result.as_mut() }) else { return };
    free_cstring_field(&mut result.private_key);
    free_cstring_field(&mut result.public_key);
}
