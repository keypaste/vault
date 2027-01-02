use std::ffi::{c_char, c_int, c_ulonglong, c_void};

pub const ARGON2ID13: c_int = 2;

/// `crypto_hash_sha256_state`. A test compares the size with the library.
#[repr(C)]
pub struct Sha256 {
    state: [u32; 8],
    count: u64,
    rest: [u8; 64],
}

impl Default for Sha256 {
    fn default() -> Self {
        Self {
            state: [0; 8],
            count: 0,
            rest: [0; 64],
        }
    }
}

unsafe extern "C" {
    pub fn sodium_init() -> c_int;
    pub fn sodium_memcmp(a: *const c_void, b: *const c_void, length: usize) -> c_int;
    pub fn randombytes_buf(out: *mut c_void, length: usize);
    pub fn crypto_hash_sha256_init(state: *mut Sha256) -> c_int;
    pub fn crypto_hash_sha256_update(
        state: *mut Sha256,
        data: *const u8,
        length: c_ulonglong,
    ) -> c_int;
    pub fn crypto_hash_sha256_final(state: *mut Sha256, out: *mut u8) -> c_int;
    pub fn crypto_kdf_hkdf_sha256_extract(
        out: *mut u8,
        salt: *const u8,
        salt_length: usize,
        key: *const u8,
        key_length: usize,
    ) -> c_int;
    pub fn crypto_kdf_hkdf_sha256_expand(
        out: *mut u8,
        out_length: usize,
        info: *const c_char,
        info_length: usize,
        key: *const u8,
    ) -> c_int;
    pub fn crypto_pwhash(
        out: *mut u8,
        out_length: c_ulonglong,
        password: *const c_char,
        password_length: c_ulonglong,
        salt: *const u8,
        passes: c_ulonglong,
        memory: usize,
        algorithm: c_int,
    ) -> c_int;
    pub fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        out: *mut u8,
        out_length: *mut c_ulonglong,
        plain: *const u8,
        plain_length: c_ulonglong,
        context: *const u8,
        context_length: c_ulonglong,
        unused: *const u8,
        nonce: *const u8,
        key: *const u8,
    ) -> c_int;
    pub fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        out: *mut u8,
        out_length: *mut c_ulonglong,
        unused: *mut u8,
        cipher: *const u8,
        cipher_length: c_ulonglong,
        context: *const u8,
        context_length: c_ulonglong,
        nonce: *const u8,
        key: *const u8,
    ) -> c_int;
    pub fn crypto_sign_seed_keypair(public: *mut u8, secret: *mut u8, seed: *const u8) -> c_int;
    pub fn crypto_sign_detached(
        signature: *mut u8,
        signature_length: *mut c_ulonglong,
        message: *const u8,
        message_length: c_ulonglong,
        secret: *const u8,
    ) -> c_int;
    pub fn crypto_sign_verify_detached(
        signature: *const u8,
        message: *const u8,
        message_length: c_ulonglong,
        public: *const u8,
    ) -> c_int;
    pub fn crypto_kem_xwing_seed_keypair(
        public: *mut u8,
        secret: *mut u8,
        seed: *const u8,
    ) -> c_int;
    pub fn crypto_kem_xwing_enc(ciphertext: *mut u8, shared: *mut u8, public: *const u8) -> c_int;
    pub fn crypto_kem_xwing_dec(shared: *mut u8, ciphertext: *const u8, secret: *const u8)
    -> c_int;
}

#[cfg(test)]
unsafe extern "C" {
    pub fn crypto_hash_sha256_statebytes() -> usize;
    pub fn crypto_kem_xwing_enc_deterministic(
        ciphertext: *mut u8,
        shared: *mut u8,
        public: *const u8,
        input: *const u8,
    ) -> c_int;
}
