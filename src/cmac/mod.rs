//! AES-CMAC (NIST SP 800-38B, RFC 4493) through cas-lib's `CASCMAC`: a 16-byte
//! tag under a 16-byte (AES-128) or 32-byte (AES-256) key. Verification is
//! constant-time in cas-lib.

use cas_lib::message::cas_cmac::{CMACAES128, CMACAES256};
use cas_lib::message::cmac::CASCMAC;
use libc::c_uchar;

use self::types::CmacSignResult;
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, verify_result, CasVerifyResult};

mod types;

fn sign<M: CASCMAC>(key: *const c_uchar, key_length: usize, message: *const c_uchar, message_length: usize) -> CmacSignResult {
    match (|| M::sign(bytes_from_ffi(key, key_length)?, bytes_from_ffi(message, message_length)?))() {
        Ok(tag) => CmacSignResult { tag_ptr: export_bytes(&tag), length: tag.len(), error_code: 0 },
        Err(e) => CmacSignResult { tag_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

fn verify<M: CASCMAC>(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    tag: *const c_uchar,
    tag_length: usize,
) -> CasVerifyResult {
    verify_result((|| M::verify(bytes_from_ffi(key, key_length)?, bytes_from_ffi(message, message_length)?, bytes_from_ffi(tag, tag_length)?))())
}

/// AES-128-CMAC: a 16-byte tag under a 16-byte key.
#[no_mangle]
pub extern "C" fn aes_128_cmac_sign(key: *const c_uchar, key_length: usize, message: *const c_uchar, message_length: usize) -> CmacSignResult {
    sign::<CMACAES128>(key, key_length, message, message_length)
}

/// Verifies an AES-128-CMAC tag.
#[no_mangle]
pub extern "C" fn aes_128_cmac_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    tag: *const c_uchar,
    tag_length: usize,
) -> CasVerifyResult {
    verify::<CMACAES128>(key, key_length, message, message_length, tag, tag_length)
}

/// AES-256-CMAC: a 16-byte tag under a 32-byte key.
#[no_mangle]
pub extern "C" fn aes_256_cmac_sign(key: *const c_uchar, key_length: usize, message: *const c_uchar, message_length: usize) -> CmacSignResult {
    sign::<CMACAES256>(key, key_length, message, message_length)
}

/// Verifies an AES-256-CMAC tag.
#[no_mangle]
pub extern "C" fn aes_256_cmac_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    tag: *const c_uchar,
    tag_length: usize,
) -> CasVerifyResult {
    verify::<CMACAES256>(key, key_length, message, message_length, tag, tag_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;

    type Sign = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize) -> CmacSignResult;
    type Verify = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, *const c_uchar, usize) -> CasVerifyResult;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn sign_with(sign: Sign, mac_key: &[u8], message: &[u8]) -> Vec<u8> {
        let result = sign(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len());
        assert_eq!(0, result.error_code);
        let tag = take_bytes(result.tag_ptr, result.length);
        free_bytes(result.tag_ptr);
        tag
    }

    fn verify_with(verify: Verify, mac_key: &[u8], message: &[u8], tag: &[u8]) -> bool {
        let result = verify(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len(), tag.as_ptr(), tag.len());
        assert_eq!(0, result.error_code);
        result.is_valid
    }

    /// NIST SP 800-38B appendix D examples (empty and 16-byte messages).
    #[test]
    fn aes_cmac_sp800_38b_test() {
        let message = hex("6bc1bee22e409f96e93d7e117393172a");
        let cases: [(Sign, Verify, &str, &str, &str); 2] = [
            (
                aes_128_cmac_sign,
                aes_128_cmac_verify,
                "2b7e151628aed2a6abf7158809cf4f3c",
                "bb1d6929e95937287fa37d129b756746",
                "070a16b46b4d4144f79bdd9dd04a287c",
            ),
            (
                aes_256_cmac_sign,
                aes_256_cmac_verify,
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "028962f61b7bf89efc6b551f4667d983",
                "28a7023f452e8f82bd4bf28d8c37c35c",
            ),
        ];
        for (sign, verify, mac_key, empty_tag, block_tag) in cases {
            let mac_key = hex(mac_key);
            for (message, expected) in [(&[][..], empty_tag), (&message[..], block_tag)] {
                let tag = sign_with(sign, &mac_key, message);
                assert_eq!(hex(expected), tag);
                assert!(verify_with(verify, &mac_key, message, &tag));
            }
        }
    }

    #[test]
    fn aes_cmac_rejects_bad_tags_and_keys_test() {
        let message = b"message to authenticate";
        let invalid_key = cas_error_code(&CasError::InvalidKey);
        let cases: [(Sign, Verify, usize); 2] = [(aes_128_cmac_sign, aes_128_cmac_verify, 16), (aes_256_cmac_sign, aes_256_cmac_verify, 32)];
        for (sign, verify, key_length) in cases {
            let mac_key: Vec<u8> = (0..key_length as u8).collect();
            let tag = sign_with(sign, &mac_key, message);
            assert_eq!(16, tag.len());
            let mut other_key = mac_key.clone();
            other_key[0] ^= 1;
            assert!(!verify_with(verify, &other_key, message, &tag));
            assert!(!verify_with(verify, &mac_key, b"message to authenticatf", &tag));
            let mut tampered = tag.clone();
            tampered[15] ^= 1;
            assert!(!verify_with(verify, &mac_key, message, &tampered));

            for wrong_length in [0, 24, if key_length == 16 { 32 } else { 16 }] {
                let wrong_key = vec![7u8; wrong_length];
                let result = sign(wrong_key.as_ptr(), wrong_key.len(), message.as_ptr(), message.len());
                assert_eq!((invalid_key, true), (result.error_code, result.tag_ptr.is_null()));
                let result = verify(wrong_key.as_ptr(), wrong_key.len(), message.as_ptr(), message.len(), tag.as_ptr(), tag.len());
                assert_eq!((false, invalid_key), (result.is_valid, result.error_code));
            }
            let result = sign(mac_key.as_ptr(), mac_key.len(), std::ptr::null(), 3);
            assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
        }
    }
}
