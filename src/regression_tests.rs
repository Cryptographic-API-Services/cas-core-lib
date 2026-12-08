//! Values produced by earlier releases must keep verifying after a cas-lib
//! bump. Each one is hard-coded as the release produced it; add new ones here
//! rather than regenerating these.

use crate::ed25519::verify_with_public_key_bytes;
use crate::password_hashers::{argon2::argon2_verify_bytes, scrypt::scrypt_verify_bytes};
use crate::helpers::{free_bytes, take_bytes, CasVerifyResult};
use crate::pqc::types::{free_ml_kem_encapsulate_result, MlKemEncapsulateResult};
use crate::pqc::{ml_dsa, ml_kem, slh_dsa};
use std::ffi::{c_char, c_uchar, CString};

const PASSWORD: &str = "cas-core-lib regression";
const MESSAGE: &[u8] = b"cas-core-lib regression";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Argon2id and scrypt PHC strings and an Ed25519 signature from cas-core-lib
/// 1.0.0 (cas-lib 0.7.0, before the digest 0.11 / password-hash 0.6 upgrade).
#[test]
fn cas_core_lib_1_0_0_values_still_verify_test() {
    type Verify = extern "C" fn(*const c_char, *const c_uchar, usize) -> CasVerifyResult;
    let hashes: [(&str, Verify); 2] = [
        ("$argon2id$v=19$m=19456,t=2,p=1$vtLjXXmwRP5WJOtA8ALf0g$v1Sdz/TPUsrY1k0oLjJcJgkLrX9B/9YTHjKLbZS5Tqg", argon2_verify_bytes),
        ("$scrypt$ln=17,r=8,p=1$Pqr9kSHW6sksPDRp4VRFWQ$CVFp7skXsJGM5+mD1w0DIOz+Jmt62op5AN5AVqV2DKY", scrypt_verify_bytes),
    ];
    for (hash, verify) in hashes {
        let hash = CString::new(hash).unwrap();
        let result = verify(hash.as_ptr(), PASSWORD.as_ptr(), PASSWORD.len());
        assert_eq!((true, 0), (result.is_valid, result.error_code), "{hash:?}");
        let wrong = "wrong password";
        let result = verify(hash.as_ptr(), wrong.as_ptr(), wrong.len());
        assert_eq!((false, 0), (result.is_valid, result.error_code), "{hash:?}");
    }

    let public_key = hex("7b39b84794f168884fc8d242c0b8f313fd9286aa9f83dc83871d0bd71934a75c");
    let signature = hex("e635a47dced097fa7d6b8d13ab8f88a3d3cfe767d6cce87895506e87ba3ed0cf72c8c1b30883ff27ffee74fa17ed8d4512a47119993639977d5ba5e457749500");
    let result = verify_with_public_key_bytes(
        public_key.as_ptr(),
        public_key.len(),
        signature.as_ptr(),
        signature.len(),
        MESSAGE.as_ptr(),
        MESSAGE.len(),
    );
    assert_eq!((true, 0), (result.is_valid, result.error_code));
}

/// A `name=hex` line from `tests/data/cas_core_lib_1_0_0_pqc.txt`.
fn pqc_value(name: &str) -> Vec<u8> {
    let data = include_str!("../tests/data/cas_core_lib_1_0_0_pqc.txt");
    let line = data.lines().find(|line| line.starts_with(&format!("{name}="))).expect(name);
    hex(&line[name.len() + 1..])
}

/// SLH-DSA-SHAKE-128f, ML-DSA-65 and ML-KEM-1024 keys, signatures and a
/// ciphertext from cas-core-lib 1.0.0 (slh-dsa 0.0.3, before cas-lib 0.8.0's
/// slh-dsa 0.2): old signatures verify, old signing keys still sign, and the
/// old ciphertext decapsulates to the same shared secret.
#[test]
fn cas_core_lib_1_0_0_pqc_values_still_work_test() {
    type Sign = fn(*const u8, usize, *const u8, usize) -> (*mut u8, usize, i32);
    type Verify = extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> CasVerifyResult;
    fn slh_sign(key: *const u8, key_length: usize, message: *const u8, message_length: usize) -> (*mut u8, usize, i32) {
        let s = slh_dsa::slh_dsa_sign_message(key, key_length, message, message_length);
        (s.signature_ptr, s.signature_length, s.error_code)
    }
    fn ml_dsa_sign(key: *const u8, key_length: usize, message: *const u8, message_length: usize) -> (*mut u8, usize, i32) {
        let s = ml_dsa::ml_dsa_sign_message(key, key_length, message, message_length);
        (s.signature_ptr, s.signature_length, s.error_code)
    }
    let schemes: [(&str, Sign, Verify); 2] = [
        ("slh", slh_sign, slh_dsa::slh_dsa_verify_signature),
        ("mldsa", ml_dsa_sign, ml_dsa::ml_dsa_verify_signature),
    ];
    for (name, sign, verify) in schemes {
        let (signing_key, verification_key) = (pqc_value(&format!("{name}_sk")), pqc_value(&format!("{name}_vk")));
        let old_signature = pqc_value(&format!("{name}_sig"));
        let (signature_ptr, signature_length, error_code) = sign(signing_key.as_ptr(), signing_key.len(), MESSAGE.as_ptr(), MESSAGE.len());
        assert_eq!(0, error_code, "{name}");
        let new_signature = take_bytes(signature_ptr, signature_length);
        free_bytes(signature_ptr);
        for signature in [&old_signature, &new_signature] {
            let result = verify(
                verification_key.as_ptr(),
                verification_key.len(),
                signature.as_ptr(),
                signature.len(),
                MESSAGE.as_ptr(),
                MESSAGE.len(),
            );
            assert_eq!((true, 0), (result.is_valid, result.error_code), "{name}");
        }
    }

    let (secret_key, public_key) = (pqc_value("mlkem_sk"), pqc_value("mlkem_pk"));
    let decapsulate = |ciphertext: &[u8]| {
        let result = ml_kem::ml_kem_1024_decapsulate_shared_secret(secret_key.as_ptr(), secret_key.len(), ciphertext.as_ptr(), ciphertext.len());
        assert_eq!(0, result.error_code);
        let shared_secret = take_bytes(result.shared_secret_ptr, result.shared_secret_length);
        free_bytes(result.shared_secret_ptr);
        shared_secret
    };
    assert_eq!(pqc_value("mlkem_ss"), decapsulate(&pqc_value("mlkem_ct")));
    let mut encapsulated: MlKemEncapsulateResult = ml_kem::ml_kem_1024_encapsulate_shared_secret(public_key.as_ptr(), public_key.len());
    assert_eq!(0, encapsulated.error_code);
    let ciphertext = take_bytes(encapsulated.ciphertext_ptr, encapsulated.ciphertext_length);
    let shared_secret = take_bytes(encapsulated.shared_secret_ptr, encapsulated.shared_secret_length);
    free_ml_kem_encapsulate_result(&mut encapsulated);
    assert_eq!(shared_secret, decapsulate(&ciphertext));
}
