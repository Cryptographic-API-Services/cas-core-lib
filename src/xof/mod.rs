//! Extendable-output functions (XOFs) through cas-lib's `CASXof` and
//! `CASCustomizableXof`: hashes that return `output_length` bytes (1 to 1 MiB).
//! A shorter output is a prefix of a longer one for the same input.
//!
//! | Functions | Standard | Customization string |
//! |---|---|---|
//! | `shake128_hash`, `shake256_hash` | FIPS 202 | none |
//! | `cshake128_hash`, `cshake256_hash` | NIST SP 800-185 | yes; `_with_function_name` also takes `N` |
//! | `turboshake128_hash`, `turboshake256_hash` | RFC 9861 | none (domain byte 0x1F) |
//! | `kt128_hash`, `kt256_hash` | RFC 9861 (KangarooTwelve) | yes |
//! | `ascon_xof128_hash` | NIST SP 800-232 | none |
//! | `ascon_cxof128_hash` | NIST SP 800-232 | yes, up to 256 bytes |
//!
//! The same input under different customization strings gives unrelated
//! output, which separates the uses of one function.

use cas_lib::error::CasResult;
use cas_lib::xof::cas_xof::{
    CASAsconCxof128, CASAsconXof128, CASCShake128, CASCShake256, CASCustomizableXof, CASKt128, CASKt256, CASShake128, CASShake256,
    CASTurboShake128, CASTurboShake256, CASXof,
};
use libc::c_uchar;

use self::types::XofResult;
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};

mod types;

fn into_result(result: CasResult<Vec<u8>>) -> XofResult {
    match result {
        Ok(output) => XofResult { output_ptr: export_bytes(&output), length: output.len(), error_code: 0 },
        Err(e) => XofResult { output_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

fn hash<X: CASXof>(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    into_result(bytes_from_ffi(data, data_length).and_then(|data| X::hash(data, output_length)))
}

fn hash_customized<X: CASCustomizableXof>(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    into_result((|| X::hash_customized(bytes_from_ffi(data, data_length)?, bytes_from_ffi(customization, customization_length)?, output_length))())
}

/// SHAKE128 (FIPS 202) of `data`: `output_length` bytes.
#[no_mangle]
pub extern "C" fn shake128_hash(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    hash::<CASShake128>(data, data_length, output_length)
}

/// SHAKE256 (FIPS 202) of `data`: `output_length` bytes.
#[no_mangle]
pub extern "C" fn shake256_hash(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    hash::<CASShake256>(data, data_length, output_length)
}

/// cSHAKE128 (SP 800-185) of `data` under `customization` (`S`).
#[no_mangle]
pub extern "C" fn cshake128_hash(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    hash_customized::<CASCShake128>(data, data_length, customization, customization_length, output_length)
}

/// cSHAKE256 (SP 800-185) of `data` under `customization` (`S`).
#[no_mangle]
pub extern "C" fn cshake256_hash(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    hash_customized::<CASCShake256>(data, data_length, customization, customization_length, output_length)
}

/// cSHAKE128 under the function name `N` and customization `S`. `N` is for
/// functions NIST defines on cSHAKE (KMAC, TupleHash); applications should
/// leave it empty and use `cshake128_hash`.
#[no_mangle]
pub extern "C" fn cshake128_hash_with_function_name(
    data: *const c_uchar,
    data_length: usize,
    function_name: *const c_uchar,
    function_name_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    into_result((|| {
        CASCShake128::hash_with_function_name(
            bytes_from_ffi(data, data_length)?,
            bytes_from_ffi(function_name, function_name_length)?,
            bytes_from_ffi(customization, customization_length)?,
            output_length,
        )
    })())
}

/// cSHAKE256 under the function name `N` and customization `S`. `N` is for
/// functions NIST defines on cSHAKE (KMAC, TupleHash); applications should
/// leave it empty and use `cshake256_hash`.
#[no_mangle]
pub extern "C" fn cshake256_hash_with_function_name(
    data: *const c_uchar,
    data_length: usize,
    function_name: *const c_uchar,
    function_name_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    into_result((|| {
        CASCShake256::hash_with_function_name(
            bytes_from_ffi(data, data_length)?,
            bytes_from_ffi(function_name, function_name_length)?,
            bytes_from_ffi(customization, customization_length)?,
            output_length,
        )
    })())
}

/// TurboSHAKE128 (RFC 9861, domain byte 0x1F) of `data`.
#[no_mangle]
pub extern "C" fn turboshake128_hash(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    hash::<CASTurboShake128>(data, data_length, output_length)
}

/// TurboSHAKE256 (RFC 9861, domain byte 0x1F) of `data`.
#[no_mangle]
pub extern "C" fn turboshake256_hash(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    hash::<CASTurboShake256>(data, data_length, output_length)
}

/// KT128 (KangarooTwelve, RFC 9861) of `data` under `customization`.
#[no_mangle]
pub extern "C" fn kt128_hash(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    hash_customized::<CASKt128>(data, data_length, customization, customization_length, output_length)
}

/// KT256 (RFC 9861) of `data` under `customization`.
#[no_mangle]
pub extern "C" fn kt256_hash(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    hash_customized::<CASKt256>(data, data_length, customization, customization_length, output_length)
}

/// Ascon-XOF128 (SP 800-232) of `data`.
#[no_mangle]
pub extern "C" fn ascon_xof128_hash(data: *const c_uchar, data_length: usize, output_length: usize) -> XofResult {
    hash::<CASAsconXof128>(data, data_length, output_length)
}

/// Ascon-CXOF128 (SP 800-232) of `data` under `customization` (at most 256 bytes).
#[no_mangle]
pub extern "C" fn ascon_cxof128_hash(
    data: *const c_uchar,
    data_length: usize,
    customization: *const c_uchar,
    customization_length: usize,
    output_length: usize,
) -> XofResult {
    hash_customized::<CASAsconCxof128>(data, data_length, customization, customization_length, output_length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes, test_vector_text};
    use cas_lib::error::CasError;

    type Plain = extern "C" fn(*const c_uchar, usize, usize) -> XofResult;
    type Customized = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, usize) -> XofResult;
    type Named = extern "C" fn(*const c_uchar, usize, *const c_uchar, usize, *const c_uchar, usize, usize) -> XofResult;

    const PLAIN: [(&str, Plain); 5] = [
        ("shake128", shake128_hash),
        ("shake256", shake256_hash),
        ("turboshake128", turboshake128_hash),
        ("turboshake256", turboshake256_hash),
        ("ascon_xof128", ascon_xof128_hash),
    ];
    const CUSTOMIZED: [(&str, Customized); 5] = [
        ("cshake128", cshake128_hash),
        ("cshake256", cshake256_hash),
        ("kt128", kt128_hash),
        ("kt256", kt256_hash),
        ("ascon_cxof128", ascon_cxof128_hash),
    ];
    const NAMED: [(&str, Named); 2] = [("cshake128", cshake128_hash_with_function_name), ("cshake256", cshake256_hash_with_function_name)];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn take(result: XofResult) -> Result<Vec<u8>, i32> {
        if result.error_code != 0 {
            assert!(result.output_ptr.is_null());
            return Err(result.error_code);
        }
        let output = take_bytes(result.output_ptr, result.length);
        free_bytes(result.output_ptr);
        Ok(output)
    }

    /// The 14 cases of tests/data/xof_kat.txt: one or two known answers per function.
    #[test]
    fn xof_known_answers_test() {
        for i in 0..14 {
            let line = test_vector_text("xof_kat.txt", &format!("case{i}"));
            let fields: Vec<&str> = line.split('|').collect();
            let (function, data, customization, function_name) = (fields[0], hex(fields[1]), hex(fields[2]), hex(fields[3]));
            let (output_length, expected): (usize, _) = (fields[4].parse().unwrap(), hex(fields[5]));
            let output = if let Some((_, plain)) = PLAIN.iter().find(|(name, _)| *name == function) {
                assert!(customization.is_empty() && function_name.is_empty(), "case{i}");
                take(plain(data.as_ptr(), data.len(), output_length))
            } else if !function_name.is_empty() {
                let (_, named) = NAMED.iter().find(|(name, _)| *name == function).unwrap();
                let (n, s) = (&function_name, &customization);
                take(named(data.as_ptr(), data.len(), n.as_ptr(), n.len(), s.as_ptr(), s.len(), output_length))
            } else {
                let (_, customized) = CUSTOMIZED.iter().find(|(name, _)| *name == function).unwrap();
                take(customized(data.as_ptr(), data.len(), customization.as_ptr(), customization.len(), output_length))
            };
            assert_eq!(Ok(expected), output, "case{i} ({function})");
        }
    }

    #[test]
    fn xof_lengths_prefixes_and_customization_test() {
        let data = b"extendable output";
        for (name, plain) in PLAIN {
            let long = take(plain(data.as_ptr(), data.len(), 200)).unwrap();
            let short = take(plain(data.as_ptr(), data.len(), 17)).unwrap();
            assert_eq!((200, &long[..17]), (long.len(), &short[..]), "{name}");
        }
        for (name, customized) in CUSTOMIZED {
            let output = |customization: &[u8]| take(customized(data.as_ptr(), data.len(), customization.as_ptr(), customization.len(), 32)).unwrap();
            assert_ne!(output(b"app v1"), output(b"app v2"), "{name}");
            // An empty customization string (null pointer, length 0) is allowed.
            assert_eq!(Ok(output(b"")), take(customized(data.as_ptr(), data.len(), std::ptr::null(), 0, 32)), "{name}");
        }
        // cSHAKE with an empty N and S is SHAKE.
        for ((_, named), (_, shake)) in NAMED.iter().zip([PLAIN[0], PLAIN[1]]) {
            let cshake = take(named(data.as_ptr(), data.len(), std::ptr::null(), 0, std::ptr::null(), 0, 48)).unwrap();
            assert_eq!(Ok(cshake), take(shake(data.as_ptr(), data.len(), 48)));
        }
    }

    #[test]
    fn xof_rejects_bad_lengths_test() {
        let invalid_parameters = Err(cas_error_code(&CasError::InvalidParameters));
        let data = b"data";
        for (name, plain) in PLAIN {
            for length in [0, (1 << 20) + 1] {
                assert_eq!(invalid_parameters, take(plain(data.as_ptr(), data.len(), length)), "{name} {length}");
            }
            assert_eq!(Err(cas_error_code(&CasError::InvalidInput)), take(plain(std::ptr::null(), 4, 32)), "{name}");
        }
        for (name, customized) in CUSTOMIZED {
            assert_eq!(invalid_parameters, take(customized(data.as_ptr(), data.len(), std::ptr::null(), 0, 0)), "{name}");
        }
        let long = [b'c'; 257];
        assert_eq!(invalid_parameters, take(ascon_cxof128_hash(data.as_ptr(), data.len(), long.as_ptr(), long.len(), 32)));
        assert!(take(ascon_cxof128_hash(data.as_ptr(), data.len(), long.as_ptr(), 256, 32)).is_ok());
    }
}
