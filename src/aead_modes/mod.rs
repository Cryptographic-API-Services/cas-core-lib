//! More AEAD modes through cas-lib's `aead_modes` (`CASAeadSeal`), picked by a
//! `mode` number (the `AEAD_*` constants below, an ABI contract like the error
//! codes; an unknown number returns `InvalidParameters`).
//!
//! | Mode | Key | Nonce | Notes |
//! |---|---|---|---|
//! | `AEAD_XCHACHA20_POLY1305` | 32 B | 24 B | random nonces are safe for any number of messages |
//! | `AEAD_XAES_256_GCM` | 32 B | 24 B | C2SP; likewise |
//! | `AEAD_AES_128_SIV`, `AEAD_AES_256_SIV` | 32 B, 64 B | 16 B | RFC 5297, nonce-misuse resistant |
//! | `AEAD_AES_128_CCM`, `AEAD_AES_256_CCM` | 16 B, 32 B | 12 B | SP 800-38C; messages up to 16 MiB |
//! | `AEAD_AES_128_EAX`, `AEAD_AES_256_EAX` | 16 B, 32 B | 16 B | |
//! | `AEAD_AES_128_OCB3`, `AEAD_AES_256_OCB3` | 16 B, 32 B | 12 B | RFC 7253 |
//!
//! Every mode has a 16-byte tag. `aead_seal` draws a random nonce and returns
//! `nonce || ciphertext || tag` (AES-SIV: `nonce || tag || ciphertext`), and
//! `aead_open` takes that blob back. There are no caller-supplied-nonce
//! functions. AES-SIV is deterministic for a given key, nonce and AAD: reusing
//! a nonce reveals only whether two messages are equal.

use cas_lib::error::{CasError, CasResult};
use cas_lib::symmetric::aead_modes::{
    CASAES128Ccm, CASAES128Eax, CASAES128Ocb3, CASAES128SivCmac, CASAES256Ccm, CASAES256Eax, CASAES256Ocb3, CASAES256SivCmac, CASXAES256Gcm,
    CASXChacha20Poly1305,
};
use cas_lib::symmetric::cas_symmetric_encryption::CASAeadSeal;
use libc::c_uchar;

use self::types::AeadResult;
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};

mod types;

/// `mode` for XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305: u32 = 0;
/// `mode` for XAES-256-GCM.
pub const AEAD_XAES_256_GCM: u32 = 1;
/// `mode` for AES-128-SIV (CMAC).
pub const AEAD_AES_128_SIV: u32 = 2;
/// `mode` for AES-256-SIV (CMAC).
pub const AEAD_AES_256_SIV: u32 = 3;
/// `mode` for AES-128-CCM (12-byte nonce, 16-byte tag).
pub const AEAD_AES_128_CCM: u32 = 4;
/// `mode` for AES-256-CCM (12-byte nonce, 16-byte tag).
pub const AEAD_AES_256_CCM: u32 = 5;
/// `mode` for AES-128-EAX.
pub const AEAD_AES_128_EAX: u32 = 6;
/// `mode` for AES-256-EAX.
pub const AEAD_AES_256_EAX: u32 = 7;
/// `mode` for AES-128-OCB3.
pub const AEAD_AES_128_OCB3: u32 = 8;
/// `mode` for AES-256-OCB3.
pub const AEAD_AES_256_OCB3: u32 = 9;

/// Calls `$f::<mode type>(args)` for `$mode`, or returns `InvalidParameters`.
macro_rules! with_mode {
    ($mode:expr, $f:ident($($arg:expr),*)) => {
        match $mode {
            AEAD_XCHACHA20_POLY1305 => $f::<CASXChacha20Poly1305>($($arg),*),
            AEAD_XAES_256_GCM => $f::<CASXAES256Gcm>($($arg),*),
            AEAD_AES_128_SIV => $f::<CASAES128SivCmac>($($arg),*),
            AEAD_AES_256_SIV => $f::<CASAES256SivCmac>($($arg),*),
            AEAD_AES_128_CCM => $f::<CASAES128Ccm>($($arg),*),
            AEAD_AES_256_CCM => $f::<CASAES256Ccm>($($arg),*),
            AEAD_AES_128_EAX => $f::<CASAES128Eax>($($arg),*),
            AEAD_AES_256_EAX => $f::<CASAES256Eax>($($arg),*),
            AEAD_AES_128_OCB3 => $f::<CASAES128Ocb3>($($arg),*),
            AEAD_AES_256_OCB3 => $f::<CASAES256Ocb3>($($arg),*),
            _ => Err(CasError::InvalidParameters),
        }
    };
}

fn into_result(result: CasResult<Vec<u8>>) -> AeadResult {
    match result {
        Ok(bytes) => AeadResult { bytes_ptr: export_bytes(&bytes), length: bytes.len(), error_code: 0 },
        Err(e) => AeadResult { bytes_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

fn key_for<M: CASAeadSeal>() -> CasResult<Vec<u8>> {
    cas_lib::random::os_random::random_bytes(M::KEY_LEN)
}

fn seal<M: CASAeadSeal>(key: Vec<u8>, plaintext: Vec<u8>, aad: Vec<u8>) -> CasResult<Vec<u8>> {
    M::seal(key, plaintext, Some(aad))
}

fn open<M: CASAeadSeal>(key: Vec<u8>, sealed: Vec<u8>, aad: Vec<u8>) -> CasResult<Vec<u8>> {
    M::open(key, sealed, Some(aad))
}

/// A random key of the right length for `mode`, from the OS random number
/// generator.
#[no_mangle]
pub extern "C" fn aead_generate_key(mode: u32) -> AeadResult {
    into_result(with_mode!(mode, key_for()))
}

/// Encrypts `plaintext` under `key` with `mode` and a random nonce, binding
/// `aad` (empty for none). Returns `nonce || ciphertext || tag`.
#[no_mangle]
pub extern "C" fn aead_seal(
    mode: u32,
    key: *const c_uchar,
    key_length: usize,
    plaintext: *const c_uchar,
    plaintext_length: usize,
    aad: *const c_uchar,
    aad_length: usize,
) -> AeadResult {
    into_result((|| {
        let key = bytes_from_ffi(key, key_length)?;
        let plaintext = bytes_from_ffi(plaintext, plaintext_length)?;
        let aad = bytes_from_ffi(aad, aad_length)?;
        with_mode!(mode, seal(key, plaintext, aad))
    })())
}

/// Decrypts a blob from `aead_seal` with the same `mode`, key and `aad`.
#[no_mangle]
pub extern "C" fn aead_open(
    mode: u32,
    key: *const c_uchar,
    key_length: usize,
    sealed: *const c_uchar,
    sealed_length: usize,
    aad: *const c_uchar,
    aad_length: usize,
) -> AeadResult {
    into_result((|| {
        let key = bytes_from_ffi(key, key_length)?;
        let sealed = bytes_from_ffi(sealed, sealed_length)?;
        let aad = bytes_from_ffi(aad, aad_length)?;
        with_mode!(mode, open(key, sealed, aad))
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes, test_vector_text};
    use cas_lib::random::os_random::random_bytes;

    /// (mode, name, key length, nonce length)
    const MODES: [(u32, &str, usize, usize); 10] = [
        (AEAD_XCHACHA20_POLY1305, "XChaCha20-Poly1305", 32, 24),
        (AEAD_XAES_256_GCM, "XAES-256-GCM", 32, 24),
        (AEAD_AES_128_SIV, "AES-128-SIV", 32, 16),
        (AEAD_AES_256_SIV, "AES-256-SIV", 64, 16),
        (AEAD_AES_128_CCM, "AES-128-CCM", 16, 12),
        (AEAD_AES_256_CCM, "AES-256-CCM", 32, 12),
        (AEAD_AES_128_EAX, "AES-128-EAX", 16, 16),
        (AEAD_AES_256_EAX, "AES-256-EAX", 32, 16),
        (AEAD_AES_128_OCB3, "AES-128-OCB3", 16, 12),
        (AEAD_AES_256_OCB3, "AES-256-OCB3", 32, 12),
    ];

    fn take(result: AeadResult) -> Result<Vec<u8>, i32> {
        if result.error_code != 0 {
            assert!(result.bytes_ptr.is_null());
            return Err(result.error_code);
        }
        let bytes = take_bytes(result.bytes_ptr, result.length);
        free_bytes(result.bytes_ptr);
        Ok(bytes)
    }

    fn seal_with(mode: u32, key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, i32> {
        take(aead_seal(mode, key.as_ptr(), key.len(), plaintext.as_ptr(), plaintext.len(), aad.as_ptr(), aad.len()))
    }

    fn open_with(mode: u32, key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, i32> {
        take(aead_open(mode, key.as_ptr(), key.len(), sealed.as_ptr(), sealed.len(), aad.as_ptr(), aad.len()))
    }

    /// RFC 7253 (OCB3) and C2SP (XAES-256-GCM) vectors, opened through
    /// `aead_open` (tests/data/aead_kat.txt).
    #[test]
    fn aead_known_answers_test() {
        for i in 0..6 {
            let line = test_vector_text("aead_kat.txt", &format!("case{i}"));
            let fields: Vec<&str> = line.split('|').collect();
            let hex = |s: &str| -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() };
            let mode: u32 = fields[0].parse().unwrap();
            let (key, sealed, aad, plaintext) = (hex(fields[1]), hex(fields[2]), hex(fields[3]), hex(fields[4]));
            assert_eq!(Ok(plaintext), open_with(mode, &key, &sealed, &aad), "case{i}");
        }
    }

    #[test]
    fn aead_every_mode_round_trips_test() {
        let plaintext = b"sealed with another AEAD mode";
        for (mode, name, key_length, nonce_length) in MODES {
            let key = take(aead_generate_key(mode)).unwrap();
            assert_eq!(key_length, key.len(), "{name}");
            for aad in [&b""[..], b"header"] {
                let sealed = seal_with(mode, &key, plaintext, aad).unwrap();
                assert_eq!(nonce_length + plaintext.len() + 16, sealed.len(), "{name}");
                assert_eq!(Ok(plaintext.to_vec()), open_with(mode, &key, &sealed, aad), "{name}");
                // A fresh nonce each time.
                assert_ne!(Ok(sealed.clone()), seal_with(mode, &key, plaintext, aad), "{name}");
            }
            // The empty message.
            let sealed = seal_with(mode, &key, &[], &[]).unwrap();
            assert_eq!(Ok(Vec::new()), open_with(mode, &key, &sealed, &[]), "{name}");
        }
    }

    #[test]
    fn aead_rejects_tampering_and_bad_input_test() {
        let code = |e: CasError| Err(cas_error_code(&e));
        let plaintext = b"authenticate me";
        for (mode, name, key_length, nonce_length) in MODES {
            let key = take(aead_generate_key(mode)).unwrap();
            let sealed = seal_with(mode, &key, plaintext, b"aad").unwrap();
            for index in [0, nonce_length, sealed.len() - 1] {
                let mut tampered = sealed.clone();
                tampered[index] ^= 1;
                assert_eq!(code(CasError::DecryptionFailed), open_with(mode, &key, &tampered, b"aad"), "{name} byte {index}");
            }
            assert_eq!(code(CasError::DecryptionFailed), open_with(mode, &key, &sealed, b"aae"), "{name}");
            let other_key = take(aead_generate_key(mode)).unwrap();
            assert_eq!(code(CasError::DecryptionFailed), open_with(mode, &other_key, &sealed, b"aad"), "{name}");
            assert_eq!(code(CasError::InvalidKey), seal_with(mode, &key[..key_length - 1], plaintext, &[]), "{name}");
            assert_eq!(code(CasError::InvalidInput), open_with(mode, &key, &sealed[..nonce_length + 15], b"aad"), "{name}");
        }
        let some_key = random_bytes(32).unwrap();
        for mode in [10, u32::MAX] {
            assert_eq!(code(CasError::InvalidParameters), take(aead_generate_key(mode)));
            assert_eq!(code(CasError::InvalidParameters), seal_with(mode, &some_key, plaintext, &[]));
            assert_eq!(code(CasError::InvalidParameters), open_with(mode, &some_key, &random_bytes(64).unwrap(), &[]));
        }
        let result = aead_seal(AEAD_AES_128_EAX, std::ptr::null(), 16, plaintext.as_ptr(), plaintext.len(), std::ptr::null(), 0);
        assert_eq!(cas_error_code(&CasError::InvalidInput), result.error_code);
    }
}
