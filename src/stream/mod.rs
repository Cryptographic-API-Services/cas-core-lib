//! Streaming AEAD (STREAM-BE32) through cas-lib's `symmetric::stream`, for
//! data too large to seal in one piece. A 32-byte key and a `cipher` number
//! (the `STREAM_*` constants below, an ABI contract like the error codes):
//! AES-256-GCM and ChaCha20-Poly1305 (7-byte header) or XChaCha20-Poly1305
//! (19-byte header).
//!
//! Encrypting: `stream_encryptor_new` returns a handle and the random header,
//! which goes first. `stream_encryptor_next` seals exactly `chunk_size` bytes;
//! `stream_encryptor_last` seals the final 0 to `chunk_size` bytes and ends
//! the stream. Each sealed chunk is `ciphertext || tag` (16 bytes of tag).
//! Decrypting mirrors it: `stream_decryptor_new` takes the header,
//! `stream_decryptor_next` takes `chunk_size + 16` bytes, and
//! `stream_decryptor_last` the final chunk. The stream is complete only once
//! `stream_decryptor_last` succeeds; reordered, dropped, duplicated or
//! truncated chunks fail, and after any failure the decryptor refuses every
//! further chunk. Both sides must use the same `chunk_size` (1 byte to 16
//! MiB); it isn't stored in the stream.
//!
//! Handles are numbers from a table, not pointers, so a stale, freed or
//! made-up handle gets `InvalidInput` instead of touching freed memory, and
//! freeing twice is harmless. `_last` releases the handle whatever its
//! outcome; `stream_*_free` abandons a stream early (and is a no-op for a
//! finished one). The state is wiped when it is dropped. A handle must not be
//! used from two threads at once: the second call gets `InvalidInput`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use cas_lib::error::{CasError, CasResult};
use cas_lib::symmetric::stream::{CASStreamCipher, CASStreamDecryptor, CASStreamEncryptor};
use libc::c_uchar;

use self::types::{StreamChunkResult, StreamDecryptorNewResult, StreamEncryptorNewResult};
use crate::helpers::{bytes_from_ffi, cas_error_code, export_bytes};

mod types;

/// `cipher` for STREAM over AES-256-GCM.
pub const STREAM_AES_256_GCM: u32 = 0;
/// `cipher` for STREAM over ChaCha20-Poly1305.
pub const STREAM_CHACHA20_POLY1305: u32 = 1;
/// `cipher` for STREAM over XChaCha20-Poly1305.
pub const STREAM_XCHACHA20_POLY1305: u32 = 2;

fn cipher(number: u32) -> CasResult<CASStreamCipher> {
    match number {
        STREAM_AES_256_GCM => Ok(CASStreamCipher::Aes256Gcm),
        STREAM_CHACHA20_POLY1305 => Ok(CASStreamCipher::ChaCha20Poly1305),
        STREAM_XCHACHA20_POLY1305 => Ok(CASStreamCipher::XChaCha20Poly1305),
        _ => Err(CasError::InvalidParameters),
    }
}

/// Live streams by handle. A state is taken out of its table for each call and
/// put back afterwards, so streams don't wait on each other's crypto.
struct Table<T> {
    states: OnceLock<Mutex<HashMap<u64, T>>>,
}

/// Handles count up from 1 across both tables; 0 is never a handle.
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

impl<T> Table<T> {
    const fn new() -> Self {
        Table { states: OnceLock::new() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, T>> {
        // A poisoned lock only means another call panicked; the map is still
        // consistent, since it is only touched by insert and remove.
        self.states.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, state: T) -> u64 {
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(handle, state);
        handle
    }

    fn take(&self, handle: u64) -> CasResult<T> {
        self.lock().remove(&handle).ok_or(CasError::InvalidInput)
    }

    fn put_back(&self, handle: u64, state: T) {
        self.lock().insert(handle, state);
    }
}

static ENCRYPTORS: Table<CASStreamEncryptor> = Table::new();
static DECRYPTORS: Table<CASStreamDecryptor> = Table::new();

fn into_chunk(result: CasResult<Vec<u8>>) -> StreamChunkResult {
    match result {
        Ok(bytes) => StreamChunkResult { bytes_ptr: export_bytes(&bytes), length: bytes.len(), error_code: 0 },
        Err(e) => StreamChunkResult { bytes_ptr: std::ptr::null_mut(), length: 0, error_code: cas_error_code(&e) },
    }
}

/// Starts a stream under a 32-byte `key` with chunks of `chunk_size` plaintext
/// bytes. Write the returned header first, then each sealed chunk.
#[no_mangle]
pub extern "C" fn stream_encryptor_new(cipher_number: u32, key: *const c_uchar, key_length: usize, chunk_size: usize) -> StreamEncryptorNewResult {
    match (|| CASStreamEncryptor::new(cipher(cipher_number)?, bytes_from_ffi(key, key_length)?, chunk_size))() {
        Ok((encryptor, header)) => StreamEncryptorNewResult {
            encryptor: ENCRYPTORS.insert(encryptor),
            header_ptr: export_bytes(&header),
            header_length: header.len(),
            error_code: 0,
        },
        Err(e) => StreamEncryptorNewResult { encryptor: 0, header_ptr: std::ptr::null_mut(), header_length: 0, error_code: cas_error_code(&e) },
    }
}

/// Seals the next chunk, which must be exactly `chunk_size` bytes.
#[no_mangle]
pub extern "C" fn stream_encryptor_next(encryptor: u64, chunk: *const c_uchar, chunk_length: usize) -> StreamChunkResult {
    into_chunk((|| {
        let chunk = bytes_from_ffi(chunk, chunk_length)?;
        let mut state = ENCRYPTORS.take(encryptor)?;
        let sealed = state.encrypt_next(chunk);
        ENCRYPTORS.put_back(encryptor, state);
        sealed
    })())
}

/// Seals the final chunk (0 to `chunk_size` bytes) and ends the stream. The
/// handle is released whether or not it succeeds.
#[no_mangle]
pub extern "C" fn stream_encryptor_last(encryptor: u64, chunk: *const c_uchar, chunk_length: usize) -> StreamChunkResult {
    into_chunk((|| {
        let state = ENCRYPTORS.take(encryptor)?;
        state.encrypt_last(bytes_from_ffi(chunk, chunk_length)?)
    })())
}

/// Abandons a stream, wiping its state. Harmless for 0, unknown, finished or
/// already freed handles.
#[no_mangle]
pub extern "C" fn stream_encryptor_free(encryptor: u64) {
    drop(ENCRYPTORS.take(encryptor));
}

/// Opens a stream that starts with `header`, under a 32-byte `key`, with
/// chunks of `chunk_size` plaintext bytes.
#[no_mangle]
pub extern "C" fn stream_decryptor_new(
    cipher_number: u32,
    key: *const c_uchar,
    key_length: usize,
    header: *const c_uchar,
    header_length: usize,
    chunk_size: usize,
) -> StreamDecryptorNewResult {
    match (|| CASStreamDecryptor::new(cipher(cipher_number)?, bytes_from_ffi(key, key_length)?, bytes_from_ffi(header, header_length)?, chunk_size))() {
        Ok(decryptor) => StreamDecryptorNewResult { decryptor: DECRYPTORS.insert(decryptor), error_code: 0 },
        Err(e) => StreamDecryptorNewResult { decryptor: 0, error_code: cas_error_code(&e) },
    }
}

/// Opens the next chunk, which must be exactly `chunk_size + 16` bytes. The
/// plaintext isn't final until `stream_decryptor_last` succeeds.
#[no_mangle]
pub extern "C" fn stream_decryptor_next(decryptor: u64, chunk: *const c_uchar, chunk_length: usize) -> StreamChunkResult {
    into_chunk((|| {
        let chunk = bytes_from_ffi(chunk, chunk_length)?;
        let mut state = DECRYPTORS.take(decryptor)?;
        let opened = state.decrypt_next(chunk);
        DECRYPTORS.put_back(decryptor, state);
        opened
    })())
}

/// Opens the final chunk (16 to `chunk_size + 16` bytes) and ends the stream.
/// The handle is released whether or not it succeeds.
#[no_mangle]
pub extern "C" fn stream_decryptor_last(decryptor: u64, chunk: *const c_uchar, chunk_length: usize) -> StreamChunkResult {
    into_chunk((|| {
        let state = DECRYPTORS.take(decryptor)?;
        state.decrypt_last(bytes_from_ffi(chunk, chunk_length)?)
    })())
}

/// Abandons a stream being decrypted, wiping its state. Harmless for 0,
/// unknown, finished or already freed handles.
#[no_mangle]
pub extern "C" fn stream_decryptor_free(decryptor: u64) {
    drop(DECRYPTORS.take(decryptor));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::{free_bytes, take_bytes};
    use cas_lib::random::os_random::random_bytes;

    const CIPHERS: [(u32, usize); 3] = [(STREAM_AES_256_GCM, 7), (STREAM_CHACHA20_POLY1305, 7), (STREAM_XCHACHA20_POLY1305, 19)];
    const CHUNK: usize = 64;

    fn take(result: StreamChunkResult) -> Result<Vec<u8>, i32> {
        if result.error_code != 0 {
            assert!(result.bytes_ptr.is_null());
            return Err(result.error_code);
        }
        let bytes = take_bytes(result.bytes_ptr, result.length);
        free_bytes(result.bytes_ptr);
        Ok(bytes)
    }

    /// Encrypts `data` into (header, chunks) through the FFI.
    fn encrypt(cipher_number: u32, stream_key: &[u8], data: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let started = stream_encryptor_new(cipher_number, stream_key.as_ptr(), stream_key.len(), CHUNK);
        assert_eq!(0, started.error_code);
        let header = take_bytes(started.header_ptr, started.header_length);
        free_bytes(started.header_ptr);
        let mut chunks = Vec::new();
        let mut rest = data;
        while rest.len() > CHUNK {
            let (head, tail) = rest.split_at(CHUNK);
            chunks.push(take(stream_encryptor_next(started.encryptor, head.as_ptr(), head.len())).unwrap());
            rest = tail;
        }
        chunks.push(take(stream_encryptor_last(started.encryptor, rest.as_ptr(), rest.len())).unwrap());
        (header, chunks)
    }

    /// Decrypts (header, chunks) through the FFI, the last chunk as the final one.
    fn decrypt(cipher_number: u32, stream_key: &[u8], header: &[u8], chunks: &[Vec<u8>]) -> Result<Vec<u8>, i32> {
        let opened = stream_decryptor_new(cipher_number, stream_key.as_ptr(), stream_key.len(), header.as_ptr(), header.len(), CHUNK);
        if opened.error_code != 0 {
            return Err(opened.error_code);
        }
        let (last, rest) = chunks.split_last().unwrap();
        let mut out = Vec::new();
        for chunk in rest {
            match take(stream_decryptor_next(opened.decryptor, chunk.as_ptr(), chunk.len())) {
                Ok(plaintext) => out.extend(plaintext),
                Err(e) => {
                    stream_decryptor_free(opened.decryptor);
                    return Err(e);
                }
            }
        }
        out.extend(take(stream_decryptor_last(opened.decryptor, last.as_ptr(), last.len()))?);
        Ok(out)
    }

    #[test]
    fn stream_round_trips_and_matches_cas_lib_test() {
        for (cipher_number, header_length) in CIPHERS {
            let stream_key = random_bytes(32).unwrap();
            for length in [0, 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
                let data = random_bytes(length).unwrap();
                let (header, chunks) = encrypt(cipher_number, &stream_key, &data);
                assert_eq!(header_length, header.len());
                assert_eq!(length.div_ceil(CHUNK).max(1), chunks.len());
                assert_eq!(Ok(data.clone()), decrypt(cipher_number, &stream_key, &header, &chunks), "{cipher_number} {length}");

                // The same wire format cas-lib reads.
                let mut decryptor = CASStreamDecryptor::new(cipher(cipher_number).unwrap(), stream_key.clone(), header, CHUNK).unwrap();
                let (last, rest) = chunks.split_last().unwrap();
                let mut plaintext = Vec::new();
                for chunk in rest {
                    plaintext.extend(decryptor.decrypt_next(chunk.clone()).unwrap());
                }
                plaintext.extend(decryptor.decrypt_last(last.clone()).unwrap());
                assert_eq!(data, plaintext);
            }
        }
    }

    #[test]
    fn stream_rejects_reordered_dropped_and_truncated_streams_test() {
        for (cipher_number, _) in CIPHERS {
            let stream_key = random_bytes(32).unwrap();
            let (header, chunks) = encrypt(cipher_number, &stream_key, &random_bytes(4 * CHUNK + 10).unwrap());
            assert_eq!(5, chunks.len());
            let failed = |chunks: Vec<Vec<u8>>| decrypt(cipher_number, &stream_key, &header, &chunks).is_err();
            let mut reordered = chunks.clone();
            reordered.swap(1, 2);
            assert!(failed(reordered));
            let mut dropped = chunks.clone();
            dropped.remove(2);
            assert!(failed(dropped));
            assert!(failed(chunks[..4].to_vec()), "truncated after a full chunk");
            let mut tampered = chunks.clone();
            tampered[4][0] ^= 1;
            assert!(failed(tampered));
            assert!(decrypt(cipher_number, &random_bytes(32).unwrap(), &header, &chunks).is_err());
        }
    }

    #[test]
    fn stream_handles_are_safe_to_misuse_test() {
        let invalid_input = cas_error_code(&CasError::InvalidInput);
        let stream_key = random_bytes(32).unwrap();
        let chunk = random_bytes(CHUNK).unwrap();

        // Unknown handles, freed handles and finished handles.
        for handle in [0, u64::MAX] {
            assert_eq!(Err(invalid_input), take(stream_encryptor_next(handle, chunk.as_ptr(), chunk.len())));
            assert_eq!(Err(invalid_input), take(stream_decryptor_last(handle, chunk.as_ptr(), chunk.len())));
            stream_encryptor_free(handle);
            stream_decryptor_free(handle);
        }
        let started = stream_encryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), stream_key.len(), CHUNK);
        free_bytes(started.header_ptr);
        stream_encryptor_free(started.encryptor);
        stream_encryptor_free(started.encryptor);
        assert_eq!(Err(invalid_input), take(stream_encryptor_next(started.encryptor, chunk.as_ptr(), chunk.len())));
        let started = stream_encryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), stream_key.len(), CHUNK);
        free_bytes(started.header_ptr);
        take(stream_encryptor_last(started.encryptor, chunk.as_ptr(), 3)).unwrap();
        assert_eq!(Err(invalid_input), take(stream_encryptor_last(started.encryptor, chunk.as_ptr(), 3)));
        stream_encryptor_free(started.encryptor);

        // A wrong-length chunk is refused, and the encryptor carries on.
        let started = stream_encryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), stream_key.len(), CHUNK);
        free_bytes(started.header_ptr);
        assert_eq!(Err(invalid_input), take(stream_encryptor_next(started.encryptor, chunk.as_ptr(), CHUNK - 1)));
        assert!(take(stream_encryptor_next(started.encryptor, chunk.as_ptr(), CHUNK)).is_ok());
        stream_encryptor_free(started.encryptor);

        // Bad parameters.
        let code = |e: CasError| cas_error_code(&e);
        let bad = stream_encryptor_new(3, stream_key.as_ptr(), stream_key.len(), CHUNK);
        assert_eq!((code(CasError::InvalidParameters), 0, true), (bad.error_code, bad.encryptor, bad.header_ptr.is_null()));
        assert_eq!(code(CasError::InvalidKey), stream_encryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), 31, CHUNK).error_code);
        assert_eq!(code(CasError::InvalidParameters), stream_encryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), 32, 0).error_code);
        let header = random_bytes(6).unwrap();
        let bad = stream_decryptor_new(STREAM_AES_256_GCM, stream_key.as_ptr(), 32, header.as_ptr(), header.len(), CHUNK);
        assert_eq!((code(CasError::InvalidNonce), 0), (bad.error_code, bad.decryptor));
    }
}
