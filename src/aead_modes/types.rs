use std::ffi::c_uchar;

/// A key, sealed blob or plaintext from `aead_generate_key`, `aead_seal` or
/// `aead_open`.
///
/// The caller owns `bytes_ptr` and frees it once with `free_bytes`, which wipes
/// it (keys and plaintexts are secret). It is null when `error_code` is
/// non-zero.
#[repr(C)]
pub struct AeadResult {
    pub bytes_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidKey` (1) for a key of the wrong length,
    /// `InvalidInput` (4) for a sealed blob too short to hold a nonce and tag
    /// (or a null pointer with a non-zero length), `InvalidParameters` (6) for
    /// an unknown `mode`, `EncryptionFailed` (7) for an AES-CCM message over
    /// 16 MiB, `DecryptionFailed` (8) when the blob or AAD doesn't
    /// authenticate, and `RngFailed` (14) if the OS random number generator
    /// fails.
    pub error_code: i32,
}
