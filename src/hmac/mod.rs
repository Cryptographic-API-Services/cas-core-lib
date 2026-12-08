use cas_lib::message::cas_hmac::CASHMAC;
use cas_lib::message::hmac::{HMACSha256, HMACSha384, HMACSha3_256, HMACSha3_384, HMACSha3_512, HMACSha512};
use libc::c_uchar;

use self::types::HmacSignByteResult;
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes, verify_result, CasVerifyResult};

mod types;

/// Signs `message` with HMAC `M`, reporting null pointers and bad keys as
/// error codes.
fn sign<M: CASHMAC>(key: *const c_uchar, key_length: usize, message: *const c_uchar, message_length: usize) -> HmacSignByteResult {
    match (|| M::sign(bytes_from_ffi(key, key_length)?, bytes_from_ffi(message, message_length)?))() {
        Ok(tag) => HmacSignByteResult { result_bytes_ptr: export_bytes(&tag), length: tag.len(), error_code: 0 },
        Err(e) => HmacSignByteResult { result_bytes_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

/// Checks an HMAC `M` tag in constant time (cas-lib's `verify`).
fn verify<M: CASHMAC>(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify_result((|| {
        M::verify(
            bytes_from_ffi(key, key_length)?,
            bytes_from_ffi(message, message_length)?,
            bytes_from_ffi(signature, signature_length)?,
        )
    })())
}

/// HMAC-SHA-256: a 32-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sign_bytes(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha256>(key, key_length, message, message_length)
}

#[test]
fn hmac_sign_bytes_test() {
    let data_to_sign = "Bad Hmac Test";
    let data_to_sign_bytes: &[u8] = data_to_sign.as_bytes();
    let data_to_sign_length: usize = data_to_sign_bytes.len();
    let hmac_key = "ThisIsAHmacKeyBadNewsBears";
    let hmac_key_bytes = hmac_key.as_bytes();
    let hmac_key_bytes_length = hmac_key_bytes.len();
    let result: HmacSignByteResult = hmac_sign_bytes(
        hmac_key_bytes.as_ptr(),
        hmac_key_bytes_length,
        data_to_sign_bytes.as_ptr(),
        data_to_sign_length,
    );
    assert_ne!(data_to_sign_bytes.as_ptr(), result.result_bytes_ptr);
}

/// Verifies an HMAC-SHA-256 tag.
#[no_mangle]
pub extern "C" fn hmac_verify_bytes(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha256>(key, key_length, message, message_length, signature, signature_length)
}

#[test]
fn hmac_verify_bytes_test() {
    let data_to_sign = "Bad Hmac Test 1234567890";
    let data_to_sign_bytes: &[u8] = data_to_sign.as_bytes();
    let data_to_sign_length: usize = data_to_sign_bytes.len();
    let hmac_key = "ThisIsAHmacKeyBadNewsBears";
    let hmac_key_bytes = hmac_key.as_bytes();
    let hmac_key_bytes_length = hmac_key_bytes.len();
    let result: HmacSignByteResult = hmac_sign_bytes(
        hmac_key_bytes.as_ptr(),
        hmac_key_bytes_length,
        data_to_sign_bytes.as_ptr(),
        data_to_sign_length,
    );
    let valid = hmac_verify_bytes(
        hmac_key_bytes.as_ptr(),
        hmac_key_bytes_length,
        data_to_sign_bytes.as_ptr(),
        data_to_sign_length,
        result.result_bytes_ptr,
        result.length,
    );
    assert_eq!(true, valid.is_valid);
}

/// HMAC-SHA-512: a 64-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sha512_sign(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha512>(key, key_length, message, message_length)
}

/// Verifies an HMAC-SHA-512 tag.
#[no_mangle]
pub extern "C" fn hmac_sha512_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha512>(key, key_length, message, message_length, signature, signature_length)
}

/// HMAC-SHA-384: a 48-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sha384_sign(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha384>(key, key_length, message, message_length)
}

/// Verifies an HMAC-SHA-384 tag.
#[no_mangle]
pub extern "C" fn hmac_sha384_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha384>(key, key_length, message, message_length, signature, signature_length)
}

/// HMAC-SHA3-256: a 32-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_256_sign(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha3_256>(key, key_length, message, message_length)
}

/// Verifies an HMAC-SHA3-256 tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_256_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha3_256>(key, key_length, message, message_length, signature, signature_length)
}

/// HMAC-SHA3-384: a 48-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_384_sign(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha3_384>(key, key_length, message, message_length)
}

/// Verifies an HMAC-SHA3-384 tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_384_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha3_384>(key, key_length, message, message_length, signature, signature_length)
}

/// HMAC-SHA3-512: a 64-byte tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_512_sign(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
) -> HmacSignByteResult {
    sign::<HMACSha3_512>(key, key_length, message, message_length)
}

/// Verifies an HMAC-SHA3-512 tag.
#[no_mangle]
pub extern "C" fn hmac_sha3_512_verify(
    key: *const c_uchar,
    key_length: usize,
    message: *const c_uchar,
    message_length: usize,
    signature: *const c_uchar,
    signature_length: usize,
) -> CasVerifyResult {
    verify::<HMACSha3_512>(key, key_length, message, message_length, signature, signature_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::error::CasError;

    type Sign = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize) -> HmacSignByteResult;
    type Verify = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, *const c_uchar, usize) -> CasVerifyResult;

    /// Every HMAC export, with its tag length and its tag for RFC 4231 test
    /// case 2 (key "Jefe", message "what do ya want for nothing?").
    const HMACS: &[(Sign, Verify, usize, &str)] = &[
        (hmac_sign_bytes, hmac_verify_bytes, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (
            hmac_sha512_sign,
            hmac_sha512_verify,
            64,
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            hmac_sha384_sign,
            hmac_sha384_verify,
            48,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        ),
        // The same inputs through HMAC-SHA3 (Python's hmac + hashlib.sha3_*).
        (hmac_sha3_256_sign, hmac_sha3_256_verify, 32, "c7d4072e788877ae3596bbb0da73b887c9171f93095b294ae857fbe2645e1ba5"),
        (
            hmac_sha3_384_sign,
            hmac_sha3_384_verify,
            48,
            "f1101f8cbf9766fd6764d2ed61903f21ca9b18f57cf3e1a23ca13508a93243ce48c045dc007f26a21b3f5e0e9df4c20a",
        ),
        (
            hmac_sha3_512_sign,
            hmac_sha3_512_verify,
            64,
            "5a4bfeab6166427c7a3647b747292b8384537cdb89afb3bf5665e4c5e709350b287baec921fd7ca0ee7a0c31d022a95e1fc92ba9d77df883960275beb4e62024",
        ),
    ];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn sign_with(sign: Sign, mac_key: &[u8], message: &[u8]) -> Vec<u8> {
        let result = sign(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len());
        assert_eq!(0, result.error_code);
        let tag = take_bytes(result.result_bytes_ptr, result.length);
        free_bytes(result.result_bytes_ptr);
        tag
    }

    #[test]
    fn hmac_rfc4231_test() {
        for (sign, verify, tag_length, expected) in HMACS {
            let tag = sign_with(*sign, b"Jefe", b"what do ya want for nothing?");
            assert_eq!((*tag_length, hex(expected)), (tag.len(), tag.clone()));
            let mac_key = b"Jefe";
            let message = b"what do ya want for nothing?";
            let result = verify(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len(), tag.as_ptr(), tag.len());
            assert_eq!((true, 0), (result.is_valid, result.error_code));
        }
    }

    #[test]
    fn hmac_rejects_wrong_key_message_and_tag_test() {
        let mac_key = b"a key that is long enough for any of these";
        let message = b"message to authenticate";
        for (sign, verify, _, _) in HMACS {
            let tag = sign_with(*sign, mac_key, message);
            let check = |mac_key: &[u8], message: &[u8], tag: &[u8]| {
                let result = verify(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len(), tag.as_ptr(), tag.len());
                assert_eq!(0, result.error_code);
                result.is_valid
            };
            assert!(check(mac_key, message, &tag));
            assert!(!check(b"another key", message, &tag));
            assert!(!check(mac_key, b"message to authenticatf", &tag));
            let mut tampered = tag.clone();
            tampered[0] ^= 1;
            assert!(!check(mac_key, message, &tampered));
            assert!(!check(mac_key, message, &tag[..tag.len() - 1]));

            let null = sign(std::ptr::null(), 4, message.as_ptr(), message.len());
            assert_eq!((cas_error_code(&CasError::InvalidInput), true), (null.error_code, null.result_bytes_ptr.is_null()));
            let null = verify(mac_key.as_ptr(), mac_key.len(), message.as_ptr(), message.len(), std::ptr::null(), 4);
            assert_eq!((false, cas_error_code(&CasError::InvalidInput)), (null.is_valid, null.error_code));
        }
    }
}
