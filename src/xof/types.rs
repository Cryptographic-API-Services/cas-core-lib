use std::ffi::c_uchar;

/// Output of an extendable-output function from the `shake*`, `cshake*`,
/// `turboshake*`, `kt*` and `ascon_*xof128` functions.
///
/// The caller owns `output_ptr` and frees it once with `free_bytes`. It is
/// null when `error_code` is non-zero.
#[repr(C)]
pub struct XofResult {
    pub output_ptr: *mut c_uchar,
    pub length: usize,
    /// `0` on success. `InvalidParameters` (6) for an output length of 0 or
    /// more than 1 MiB, or an Ascon-CXOF128 customization string over 256
    /// bytes; `InvalidInput` (4) for a null pointer with a non-zero length.
    pub error_code: i32,
}
