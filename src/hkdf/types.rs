use std::ffi::c_uchar;

/// Pseudorandom key or derived key from the `hkdf_*` and `x963_kdf_*`
/// functions.
///
/// The caller owns `key_ptr` and frees it once with `free_bytes`; it is secret,
/// and `free_bytes` wipes it. It is null when `error_code` is non-zero.
#[repr(C)]
pub struct HkdfResult {
    pub key_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidKey` (1) when a PRK is shorter than the hash
    /// output or an X9.63 shared secret is empty, `InvalidInput` (4) for a null
    /// pointer with a non-zero length, and `InvalidParameters` (6) for an
    /// output length of 0 or more than 255 times the hash output.
    pub error_code: i32,
}
