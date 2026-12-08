use zeroizing_alloc::ZeroAlloc;

#[global_allocator]
static ALLOC: ZeroAlloc<std::alloc::System> = ZeroAlloc(std::alloc::System);
pub mod aes;
pub mod aead_modes;
pub mod aes_kw;
pub mod aes_gcm_siv;
pub mod blake2;
pub mod cmac;
pub mod ecc;
pub mod ed25519;
pub mod helpers;
pub mod random;
pub mod hkdf;
pub mod hmac;
pub mod rsa;
pub mod sha;
pub mod x25519;
pub mod ascon_aead;
pub mod chacha20_poly1305;
pub mod zstd;
pub mod stream;
pub mod xof;
pub mod hpke;
#[cfg(test)]
mod free_tests;
#[cfg(test)]
mod regression_tests;
pub mod pqc {
    pub mod slh_dsa;
    pub mod ml_dsa;
    pub mod ml_kem;
    pub mod x_wing;
    pub mod types;
}

pub mod password_hashers {
    pub mod types;
    pub mod argon2;
    pub mod scrypt;
    pub mod bcrypt;
    pub mod pbkdf2;
    pub mod yescrypt;
}