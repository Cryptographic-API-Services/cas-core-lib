use std::ffi::c_uchar;

/// AES-CMAC tag from `aes_128_cmac_sign` / `aes_256_cmac_sign`.
///
/// The caller owns `tag_ptr` and frees it once with `free_bytes`. It is null
/// when `error_code` is non-zero.
#[repr(C)]
pub struct CmacSignResult {
    pub tag_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidKey` (1) when the key isn't 16 bytes (AES-128)
    /// or 32 bytes (AES-256), and `InvalidInput` (4) for a null pointer with a
    /// non-zero length.
    pub error_code: i32,
}
