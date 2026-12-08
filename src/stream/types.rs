use std::ffi::c_uchar;

/// A new STREAM encryptor from `stream_encryptor_new`: its handle and the
/// header that goes first in the stream.
///
/// The caller owns `header_ptr` (not secret) and frees it once with
/// `free_bytes`. `encryptor` is a handle, not a pointer: pass it to
/// `stream_encryptor_next` / `stream_encryptor_last`, and to
/// `stream_encryptor_free` to abandon the stream early. On failure
/// `encryptor` is 0 and `header_ptr` is null.
#[repr(C)]
pub struct StreamEncryptorNewResult {
    pub encryptor: u64,
    pub header_ptr: *mut c_uchar,
    pub header_length: usize,
    /// `0` on success. `InvalidKey` (1) for a key that isn't 32 bytes,
    /// `InvalidParameters` (6) for an unknown `cipher` or a chunk size of 0 or
    /// more than 16 MiB, `RngFailed` (14) if the OS random number generator
    /// fails.
    pub error_code: i32,
}

/// A new STREAM decryptor from `stream_decryptor_new`. `decryptor` is a
/// handle, as for [`StreamEncryptorNewResult`]; it is 0 on failure.
#[repr(C)]
pub struct StreamDecryptorNewResult {
    pub decryptor: u64,
    /// `0` on success. `InvalidKey` (1), `InvalidNonce` (2) for a header of the
    /// wrong length for `cipher`, `InvalidParameters` (6) as for the encryptor.
    pub error_code: i32,
}

/// One sealed or opened chunk from the `stream_*_next` / `stream_*_last`
/// functions.
///
/// The caller owns `bytes_ptr` and frees it once with `free_bytes`, which wipes
/// it (an opened chunk is plaintext). It is null when `error_code` is non-zero.
#[repr(C)]
pub struct StreamChunkResult {
    pub bytes_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidInput` (4) for a chunk of the wrong length, or
    /// a handle that is unknown, already finished or freed (or in use on
    /// another thread); `DecryptionFailed` (8) for a chunk that doesn't
    /// authenticate (and for every chunk after one that didn't).
    pub error_code: i32,
}
