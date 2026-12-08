//! Values produced by earlier releases must keep verifying after a cas-lib
//! bump. Each one is hard-coded as the release produced it; add new ones here
//! rather than regenerating these.

use crate::ed25519::verify_with_public_key_bytes;
use crate::password_hashers::{argon2::argon2_verify_bytes, scrypt::scrypt_verify_bytes};
use crate::helpers::CasVerifyResult;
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
