//! ECDSA and ECDH over NIST P-256, P-384, P-521 and secp256k1, through
//! cas-lib's `CASEcdsa` and `CASEcdh`. Every function takes the curve as a
//! `curve` number (the `EC_CURVE_*` constants below, an ABI contract like the
//! error codes); an unknown number returns `InvalidParameters` (6).
//!
//! | Curve | ECDSA hash (JOSE `alg`) | P1363 signature | ECDH shared secret |
//! |---|---|---|---|
//! | P-256 | SHA-256 (`ES256`) | 64 B | 32 B |
//! | P-384 | SHA-384 (`ES384`) | 96 B | 48 B |
//! | P-521 | SHA-512 (`ES512`) | 132 B | 66 B |
//! | secp256k1 | SHA-256 (`ES256K`) | 64 B | 32 B |
//!
//! Keys are PEM C strings: private keys PKCS#8 (SEC1 `EC PRIVATE KEY` is also
//! accepted), public keys SPKI. ECDSA hashes the message itself and signs
//! deterministically (RFC 6979). `ecdsa_sign` / `ecdsa_verify` use the
//! fixed-size IEEE P1363 `r || s` encoding (JOSE, COSE, WebCrypto);
//! `ecdsa_sign_der` / `ecdsa_verify_der` use ASN.1 DER (X.509, TLS, OpenSSL).
//! For secp256k1 those verifiers accept both the low-S and the high-S form of a
//! signature, so a third party can turn one valid signature into another.
//! `ecdsa_secp256k1_verify_low_s` / `ecdsa_secp256k1_verify_der_low_s` reject
//! high-S, as Bitcoin (BIP-62 / BIP-146) and Ethereum require. Signing always
//! gives low-S on secp256k1.
//! The ECDH shared secret is not a key: derive one from it with HKDF. Don't use
//! one key pair for both ECDSA and ECDH.

use std::ffi::{c_char, CString};

use cas_lib::ecc::cas_ecdh::{CASEcdh, CASEcdhP256, CASEcdhP384, CASEcdhP521, CASEcdhSecp256k1};
use cas_lib::ecc::cas_ecdsa::{CASEcdsa, CASEcdsaP256, CASEcdsaP384, CASEcdsaP521, CASEcdsaSecp256k1};
use cas_lib::ecc::types::EcKeyPair;
use cas_lib::error::{CasError, CasResult};
use libc::c_uchar;

use self::types::{EcKeyPairResult, EcdhSharedSecretResult, EcdsaSignatureResult};
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, string_from_c_str, verify_result, CasVerifyResult};

pub mod types;

/// `curve` for NIST P-256 (secp256r1).
pub const EC_CURVE_P256: u32 = 0;
/// `curve` for NIST P-384 (secp384r1).
pub const EC_CURVE_P384: u32 = 1;
/// `curve` for NIST P-521 (secp521r1).
pub const EC_CURVE_P521: u32 = 2;
/// `curve` for secp256k1.
pub const EC_CURVE_SECP256K1: u32 = 3;

/// Calls `$f::<ecdsa type>(args)` for `$curve`, or returns `InvalidParameters`.
macro_rules! ecdsa_curve {
    ($curve:expr, $f:ident($($arg:expr),*)) => {
        match $curve {
            EC_CURVE_P256 => $f::<CASEcdsaP256>($($arg),*),
            EC_CURVE_P384 => $f::<CASEcdsaP384>($($arg),*),
            EC_CURVE_P521 => $f::<CASEcdsaP521>($($arg),*),
            EC_CURVE_SECP256K1 => $f::<CASEcdsaSecp256k1>($($arg),*),
            _ => Err(CasError::InvalidParameters),
        }
    };
}

/// Calls `$f::<ecdh type>(args)` for `$curve`, or returns `InvalidParameters`.
macro_rules! ecdh_curve {
    ($curve:expr, $f:ident($($arg:expr),*)) => {
        match $curve {
            EC_CURVE_P256 => $f::<CASEcdhP256>($($arg),*),
            EC_CURVE_P384 => $f::<CASEcdhP384>($($arg),*),
            EC_CURVE_P521 => $f::<CASEcdhP521>($($arg),*),
            EC_CURVE_SECP256K1 => $f::<CASEcdhSecp256k1>($($arg),*),
            _ => Err(CasError::InvalidParameters),
        }
    };
}

fn ecdsa_generate<E: CASEcdsa>() -> CasResult<EcKeyPair> {
    E::generate_key_pair()
}

fn ecdh_generate<E: CASEcdh>() -> CasResult<EcKeyPair> {
    E::generate_key_pair()
}

fn ecdsa_sign_p1363<E: CASEcdsa>(private_key: String, message: Vec<u8>) -> CasResult<Vec<u8>> {
    E::sign(private_key, message)
}

fn ecdsa_sign_asn1<E: CASEcdsa>(private_key: String, message: Vec<u8>) -> CasResult<Vec<u8>> {
    E::sign_der(private_key, message)
}

fn ecdsa_verify_p1363<E: CASEcdsa>(public_key: String, message: Vec<u8>, signature: Vec<u8>) -> CasResult<bool> {
    E::verify(public_key, message, signature)
}

fn ecdsa_verify_asn1<E: CASEcdsa>(public_key: String, message: Vec<u8>, signature: Vec<u8>) -> CasResult<bool> {
    E::verify_der(public_key, message, signature)
}

fn ecdh_shared_secret<E: CASEcdh>(my_private_key: String, peer_public_key: String) -> CasResult<Vec<u8>> {
    E::diffie_hellman(my_private_key, peer_public_key)
}

fn into_key_pair(result: CasResult<EcKeyPair>) -> EcKeyPairResult {
    // PEM never holds a NUL, so CString::new can't fail on cas-lib's output.
    match result.and_then(|keys| {
        let private_key = CString::new(keys.private_key).map_err(|_| CasError::KeyGenerationFailed)?;
        let public_key = CString::new(keys.public_key).map_err(|_| CasError::KeyGenerationFailed)?;
        Ok((private_key, public_key))
    }) {
        Ok((private_key, public_key)) => {
            EcKeyPairResult { private_key: private_key.into_raw(), public_key: public_key.into_raw(), error_code: 0 }
        }
        Err(e) => EcKeyPairResult { private_key: std::ptr::null_mut(), public_key: std::ptr::null_mut(), error_code: cas_error_code(&e) },
    }
}

fn into_signature(result: CasResult<Vec<u8>>) -> EcdsaSignatureResult {
    match result {
        Ok(signature) => EcdsaSignatureResult { signature_ptr: export_bytes(&signature), signature_length: signature.len(), error_code: 0 },
        Err(e) => EcdsaSignatureResult { signature_ptr: std::ptr::null_mut(), signature_length: 0, error_code: cas_error_code(&e) },
    }
}

/// ECDSA key pair for `curve` (an `EC_CURVE_*` constant). Free it with
/// `free_ec_key_pair_result`.
#[no_mangle]
pub extern "C" fn ecdsa_generate_key_pair(curve: u32) -> EcKeyPairResult {
    into_key_pair(ecdsa_curve!(curve, ecdsa_generate()))
}

/// ECDSA signature of `message` in IEEE P1363 form (`r || s`, fixed size), with
/// the curve's hash. `private_key` is a NUL-terminated PEM.
#[no_mangle]
pub extern "C" fn ecdsa_sign(curve: u32, private_key: *const c_char, message: *const c_uchar, message_length: usize) -> EcdsaSignatureResult {
    into_signature((|| {
        let private_key = string_from_c_str(private_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        ecdsa_curve!(curve, ecdsa_sign_p1363(private_key, message))
    })())
}

/// ECDSA signature of `message` in ASN.1 DER form.
#[no_mangle]
pub extern "C" fn ecdsa_sign_der(curve: u32, private_key: *const c_char, message: *const c_uchar, message_length: usize) -> EcdsaSignatureResult {
    into_signature((|| {
        let private_key = string_from_c_str(private_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        ecdsa_curve!(curve, ecdsa_sign_asn1(private_key, message))
    })())
}

/// Verifies an IEEE P1363 ECDSA signature of `message`. `public_key` is a
/// NUL-terminated SPKI PEM.
#[no_mangle]
pub extern "C" fn ecdsa_verify(
    curve: u32,
    public_key: *const c_char,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        let public_key = string_from_c_str(public_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        let signature = bytes_from_ffi(signature, signature_length)?;
        ecdsa_curve!(curve, ecdsa_verify_p1363(public_key, message, signature))
    })())
}

/// Verifies a DER ECDSA signature of `message` (strict DER only).
#[no_mangle]
pub extern "C" fn ecdsa_verify_der(
    curve: u32,
    public_key: *const c_char,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        let public_key = string_from_c_str(public_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        let signature = bytes_from_ffi(signature, signature_length)?;
        ecdsa_curve!(curve, ecdsa_verify_asn1(public_key, message, signature))
    })())
}

/// Like `ecdsa_verify` for secp256k1, but a high-S signature (`s > n / 2`) is
/// not valid, as Bitcoin (BIP-62 / BIP-146) and Ethereum require. `public_key`
/// is a NUL-terminated SPKI PEM; the signature is IEEE P1363 (`r || s`).
#[no_mangle]
pub extern "C" fn ecdsa_secp256k1_verify_low_s(
    public_key: *const c_char,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        let public_key = string_from_c_str(public_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        let signature = bytes_from_ffi(signature, signature_length)?;
        CASEcdsaSecp256k1::verify_low_s(public_key, message, signature)
    })())
}

/// Like `ecdsa_verify_der` for secp256k1, but a high-S signature (`s > n / 2`)
/// is not valid, as Bitcoin (BIP-62 / BIP-146) and Ethereum require.
/// `public_key` is a NUL-terminated SPKI PEM; the signature is strict DER.
#[no_mangle]
pub extern "C" fn ecdsa_secp256k1_verify_der_low_s(
    public_key: *const c_char,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        let public_key = string_from_c_str(public_key)?;
        let message = bytes_from_ffi(message, message_length)?;
        let signature = bytes_from_ffi(signature, signature_length)?;
        CASEcdsaSecp256k1::verify_der_low_s(public_key, message, signature)
    })())
}

/// ECDH key pair for `curve` (an `EC_CURVE_*` constant). Free it with
/// `free_ec_key_pair_result`.
#[no_mangle]
pub extern "C" fn ecdh_generate_key_pair(curve: u32) -> EcKeyPairResult {
    into_key_pair(ecdh_curve!(curve, ecdh_generate()))
}

/// ECDH shared secret between `my_private_key` (PKCS#8 PEM) and
/// `peer_public_key` (SPKI PEM), both NUL-terminated. The peer's key is
/// checked to be a valid point on the curve.
#[no_mangle]
pub extern "C" fn ecdh_diffie_hellman(curve: u32, my_private_key: *const c_char, peer_public_key: *const c_char) -> EcdhSharedSecretResult {
    match (|| {
        let my_private_key = string_from_c_str(my_private_key)?;
        let peer_public_key = string_from_c_str(peer_public_key)?;
        ecdh_curve!(curve, ecdh_shared_secret(my_private_key, peer_public_key))
    })() {
        Ok(secret) => EcdhSharedSecretResult { shared_secret_ptr: export_bytes(&secret), shared_secret_length: secret.len(), error_code: 0 },
        Err(e) => EcdhSharedSecretResult { shared_secret_ptr: std::ptr::null_mut(), shared_secret_length: 0, error_code: cas_error_code(&e) },
    }
}

#[cfg(test)]
mod tests {
    use super::types::free_ec_key_pair_result;
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use std::ffi::CStr;

    /// (curve, name, P1363 signature length, ECDH shared secret length)
    const CURVES: [(u32, &str, usize, usize); 4] =
        [(EC_CURVE_P256, "P-256", 64, 32), (EC_CURVE_P384, "P-384", 96, 48), (EC_CURVE_P521, "P-521", 132, 66), (EC_CURVE_SECP256K1, "secp256k1", 64, 32)];

    fn key_pair(generate: extern "C" fn(u32) -> EcKeyPairResult, curve: u32) -> (CString, CString) {
        let mut keys = generate(curve);
        assert_eq!(0, keys.error_code);
        let pair = unsafe { (CStr::from_ptr(keys.private_key).to_owned(), CStr::from_ptr(keys.public_key).to_owned()) };
        free_ec_key_pair_result(&mut keys);
        assert!(keys.private_key.is_null() && keys.public_key.is_null());
        free_ec_key_pair_result(&mut keys);
        pair
    }

    fn sign(der: bool, curve: u32, private_key: &CStr, message: &[u8]) -> Result<Vec<u8>, i32> {
        let sign = if der { ecdsa_sign_der } else { ecdsa_sign };
        let result = sign(curve, private_key.as_ptr(), message.as_ptr(), message.len());
        if result.error_code != 0 {
            assert!(result.signature_ptr.is_null());
            return Err(result.error_code);
        }
        let signature = take_bytes(result.signature_ptr, result.signature_length);
        free_bytes(result.signature_ptr);
        Ok(signature)
    }

    fn verify(der: bool, curve: u32, public_key: &CStr, message: &[u8], signature: &[u8]) -> Result<bool, i32> {
        let verify = if der { ecdsa_verify_der } else { ecdsa_verify };
        let result = verify(curve, public_key.as_ptr(), message.as_ptr(), message.len(), signature.as_ptr(), signature.len());
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    fn shared_secret(curve: u32, my_private_key: &CStr, peer_public_key: &CStr) -> Result<Vec<u8>, i32> {
        let result = ecdh_diffie_hellman(curve, my_private_key.as_ptr(), peer_public_key.as_ptr());
        if result.error_code != 0 {
            assert!(result.shared_secret_ptr.is_null());
            return Err(result.error_code);
        }
        let secret = take_bytes(result.shared_secret_ptr, result.shared_secret_length);
        free_bytes(result.shared_secret_ptr);
        Ok(secret)
    }

    #[test]
    fn ecdsa_sign_and_verify_every_curve_test() {
        let message = b"ECDSA over the C ABI";
        for (curve, name, p1363_length, _) in CURVES {
            let (private_key, public_key) = key_pair(ecdsa_generate_key_pair, curve);
            assert!(private_key.to_str().unwrap().starts_with("-----BEGIN PRIVATE KEY-----"), "{name}");
            assert!(public_key.to_str().unwrap().starts_with("-----BEGIN PUBLIC KEY-----"), "{name}");

            let p1363 = sign(false, curve, &private_key, message).unwrap();
            assert_eq!(p1363_length, p1363.len(), "{name}");
            // RFC 6979: the same key and message give the same signature.
            assert_eq!(Ok(p1363.clone()), sign(false, curve, &private_key, message), "{name}");
            assert_eq!(Ok(true), verify(false, curve, &public_key, message, &p1363), "{name}");
            assert_eq!(Ok(false), verify(false, curve, &public_key, b"another message", &p1363), "{name}");

            let der = sign(true, curve, &private_key, message).unwrap();
            assert_eq!(0x30, der[0], "{name}: a DER SEQUENCE");
            assert_eq!(Ok(true), verify(true, curve, &public_key, message, &der), "{name}");
            assert_eq!(Ok(false), verify(true, curve, &public_key, b"another message", &der), "{name}");
            // Each verifier takes only its own encoding.
            assert_ne!(Ok(true), verify(false, curve, &public_key, message, &der), "{name}");
            assert_ne!(Ok(true), verify(true, curve, &public_key, message, &p1363), "{name}");
        }
    }

    fn verify_low_s(der: bool, public_key: &CStr, message: &[u8], signature: &[u8]) -> Result<bool, i32> {
        let verify = if der { ecdsa_secp256k1_verify_der_low_s } else { ecdsa_secp256k1_verify_low_s };
        let result = verify(public_key.as_ptr(), message.as_ptr(), message.len(), signature.as_ptr(), signature.len());
        if result.error_code == 0 { Ok(result.is_valid) } else { Err(result.error_code) }
    }

    /// The other valid form of a secp256k1 P1363 signature: `r || (n - s)`.
    fn flip_s(signature: &[u8]) -> Vec<u8> {
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
            0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ];
        let mut flipped = signature.to_vec();
        let mut borrow = 0;
        for i in (0..32).rev() {
            let difference = i32::from(ORDER[i]) - i32::from(signature[32 + i]) - borrow;
            borrow = i32::from(difference < 0);
            flipped[32 + i] = difference.rem_euclid(256) as u8;
        }
        flipped
    }

    /// A P1363 signature as strict DER.
    fn to_der(signature: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for integer in signature.chunks(32) {
            let start = integer.iter().position(|b| *b != 0).unwrap();
            let pad = integer[start] >= 0x80;
            body.extend([0x02, (32 - start + usize::from(pad)) as u8]);
            if pad {
                body.push(0);
            }
            body.extend(&integer[start..]);
        }
        let mut der = vec![0x30, body.len() as u8];
        der.extend(body);
        der
    }

    #[test]
    fn ecdsa_secp256k1_verify_low_s_rejects_high_s_test() {
        let message = b"low-S only";
        let (private_key, public_key) = key_pair(ecdsa_generate_key_pair, EC_CURVE_SECP256K1);
        let low = sign(false, EC_CURVE_SECP256K1, &private_key, message).unwrap();
        let low_der = sign(true, EC_CURVE_SECP256K1, &private_key, message).unwrap();
        assert_eq!(low_der, to_der(&low));
        let high = flip_s(&low);
        for (der, low, high) in [(false, low.clone(), high.clone()), (true, low_der, to_der(&high))] {
            assert_eq!(Ok(true), verify_low_s(der, &public_key, message, &low));
            assert_eq!(Ok(false), verify_low_s(der, &public_key, b"another message", &low));
            // The lenient verifier takes the high-S form, the strict one doesn't.
            assert_eq!(Ok(true), verify(der, EC_CURVE_SECP256K1, &public_key, message, &high));
            assert_eq!(Ok(false), verify_low_s(der, &public_key, message, &high));

            let (_, p256_public) = key_pair(ecdsa_generate_key_pair, EC_CURVE_P256);
            assert_eq!(Err(cas_error_code(&CasError::InvalidPemKey)), verify_low_s(der, &p256_public, message, &low));
            let verify = if der { ecdsa_secp256k1_verify_der_low_s } else { ecdsa_secp256k1_verify_low_s };
            let result = verify(std::ptr::null(), message.as_ptr(), message.len(), low.as_ptr(), low.len());
            assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        }
    }

    #[test]
    fn ecdh_agrees_on_every_curve_test() {
        for (curve, name, _, secret_length) in CURVES {
            let (alice_private, alice_public) = key_pair(ecdh_generate_key_pair, curve);
            let (bob_private, bob_public) = key_pair(ecdh_generate_key_pair, curve);
            let alice = shared_secret(curve, &alice_private, &bob_public).unwrap();
            assert_eq!(secret_length, alice.len(), "{name}");
            assert_eq!(Ok(alice.clone()), shared_secret(curve, &bob_private, &alice_public), "{name}");
            let (_, carol_public) = key_pair(ecdh_generate_key_pair, curve);
            assert_ne!(Ok(alice), shared_secret(curve, &alice_private, &carol_public), "{name}");
        }
    }

    #[test]
    fn ecc_rejects_other_curves_bad_keys_and_unknown_curves_test() {
        let invalid_pem = cas_error_code(&CasError::InvalidPemKey);
        let invalid_parameters = cas_error_code(&CasError::InvalidParameters);
        let message = b"bad input";
        let keys: Vec<_> = CURVES.iter().map(|(curve, ..)| key_pair(ecdsa_generate_key_pair, *curve)).collect();
        for (i, (curve, name, ..)) in CURVES.iter().enumerate() {
            let other = &keys[(i + 1) % CURVES.len()];
            assert_eq!(Err(invalid_pem), sign(false, *curve, &other.0, message), "{name} with another curve's key");
            assert_eq!(Err(invalid_pem), shared_secret(*curve, &keys[i].0, &other.1), "{name} with another curve's peer");
            let signature = sign(false, *curve, &keys[i].0, message).unwrap();
            assert_eq!(Err(invalid_pem), verify(false, *curve, &other.1, message, &signature), "{name}");
        }
        let not_pem = CString::new("not a PEM key").unwrap();
        assert_eq!(Err(invalid_pem), sign(false, EC_CURVE_P256, &not_pem, message));

        for curve in [4, u32::MAX] {
            let result = ecdsa_generate_key_pair(curve);
            assert_eq!(invalid_parameters, result.error_code);
            assert!(result.private_key.is_null() && result.public_key.is_null());
            assert_eq!(invalid_parameters, ecdh_generate_key_pair(curve).error_code);
            assert_eq!(Err(invalid_parameters), sign(false, curve, &keys[0].0, message));
            assert_eq!(Err(invalid_parameters), verify(true, curve, &keys[0].1, message, &[0x30]));
            assert_eq!(Err(invalid_parameters), shared_secret(curve, &keys[0].0, &keys[0].1));
        }
        let result = ecdsa_sign(EC_CURVE_P256, std::ptr::null(), message.as_ptr(), message.len());
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        free_ec_key_pair_result(std::ptr::null_mut());
    }
}
