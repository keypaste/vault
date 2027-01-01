//! The only calls to libsodium.
#![allow(unsafe_code)]
use crate::contract::{Error, Hash, Place, Result};
use std::ffi::{c_char, c_int, c_ulonglong, c_void};
use std::ptr;
use std::sync::Once;
use zeroize::Zeroize;

mod sodium;
#[cfg(test)]
mod tests;

pub const NONCE: usize = 24;
pub const TAG: usize = 16;
pub const OPENING_PUBLIC: usize = 1_216;
pub const CIPHERTEXT: usize = 1_120;
pub const SIGNATURE: usize = 64;

/// A secret of fixed length. It stays at one address, and a drop wipes it.
pub struct Secret<const N: usize>(Box<[u8; N]>);

pub type Key = Secret<32>;

impl<const N: usize> Secret<N> {
    pub fn random() -> Self {
        Self::fill(random_into)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != N {
            return Err(Error::Damaged(Place::Input));
        }
        Ok(Self::fill(|secret| secret.copy_from_slice(bytes)))
    }

    pub fn bytes(&self) -> &[u8; N] {
        &self.0
    }

    fn fill(write: impl FnOnce(&mut [u8])) -> Self {
        let mut secret = Self(Box::new([0; N]));
        write(secret.0.as_mut_slice());
        secret
    }
}

// The key of an object stays with each copy of the row that names it.
impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Self {
        Self::fill(|secret| secret.copy_from_slice(self.0.as_slice()))
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Secret bytes of any length. A drop wipes them.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Takes bytes that no earlier reallocation has copied.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Makes zero bytes and lets `write` change them.
    pub fn filled(length: usize, write: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        let mut secret = Self(vec![0; length]);
        write(&mut secret.0)?;
        Ok(secret)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Gives up the protection, for bytes that hold no secret.
    pub fn into_public(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Secret text. A drop wipes it.
pub struct SecretText(String);

impl SecretText {
    /// Takes text that no earlier reallocation has copied.
    pub fn new(text: String) -> Self {
        Self(text)
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Argon2id cost inside the limits of the format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cost {
    passes: u64,
    memory_kib: usize,
}

impl Cost {
    pub fn new(passes: u64, memory_kib: u64) -> Result<Self> {
        if !(3..=16).contains(&passes) || !(65_536..=1_048_576).contains(&memory_kib) {
            return Err(Error::InvalidInput);
        }
        let memory_kib = usize::try_from(memory_kib).map_err(|_| Error::TooLarge)?;
        Ok(Self { passes, memory_kib })
    }

    pub fn passes(self) -> u64 {
        self.passes
    }

    pub fn memory_kib(self) -> u64 {
        self.memory_kib as u64
    }
}

// Every other call needs this first. libsodium chooses its code for the processor here.
fn start() {
    static START: Once = Once::new();
    // SAFETY: the function takes nothing and accepts repeated calls.
    START.call_once(|| done(unsafe { sodium::sodium_init() }.min(0)));
}

// For calls that fail only when the library itself is broken. libsodium stops the process too
// when it has no random numbers.
#[allow(clippy::panic)]
fn done(status: c_int) {
    if status != 0 {
        panic!("libsodium failed");
    }
}

fn random_into(bytes: &mut [u8]) {
    start();
    // SAFETY: the slice is borrowed for exactly this length.
    unsafe { sodium::randombytes_buf(bytes.as_mut_ptr().cast(), bytes.len()) }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    random_into(&mut bytes);
    bytes
}

/// SHA-256 of the parts in order, without a joined copy.
pub fn sha256(parts: &[&[u8]]) -> Hash {
    start();
    let mut state = sodium::Sha256::default();
    let mut hash = [0; 32];
    // SAFETY: the state has the size that the library reports, and each part gives its length.
    unsafe {
        done(sodium::crypto_hash_sha256_init(&mut state));
        for part in parts {
            done(sodium::crypto_hash_sha256_update(
                &mut state,
                part.as_ptr(),
                part.len() as c_ulonglong,
            ));
        }
        done(sodium::crypto_hash_sha256_final(
            &mut state,
            hash.as_mut_ptr(),
        ));
    }
    Hash(hash)
}

/// HKDF-SHA-256 with empty salt and 32 output bytes.
pub fn derive(key: &[u8], info: &[u8]) -> Key {
    start();
    let mut seed = Key::fill(|_| {});
    Key::fill(|out| {
        // SAFETY: both outputs have 32 bytes, and a null salt has length zero.
        unsafe {
            done(sodium::crypto_kdf_hkdf_sha256_extract(
                seed.0.as_mut_ptr(),
                ptr::null(),
                0,
                key.as_ptr(),
                key.len(),
            ));
            done(sodium::crypto_kdf_hkdf_sha256_expand(
                out.as_mut_ptr(),
                out.len(),
                info.as_ptr().cast::<c_char>(),
                info.len(),
                seed.0.as_ptr(),
            ));
        }
    })
}

pub fn argon2id(input: &Hash, salt: &[u8; 16], cost: Cost) -> Result<Key> {
    start();
    let memory = cost.memory_kib.checked_mul(1024).ok_or(Error::TooLarge)?;
    let mut status = 0;
    let key = Key::fill(|out| {
        // SAFETY: the lengths match the buffers, and the cost is inside the limits.
        status = unsafe {
            sodium::crypto_pwhash(
                out.as_mut_ptr(),
                out.len() as c_ulonglong,
                input.0.as_ptr().cast::<c_char>(),
                input.0.len() as c_ulonglong,
                salt.as_ptr(),
                cost.passes,
                memory,
                sodium::ARGON2ID13,
            )
        };
    });
    // With a valid cost, only missing memory can stop it.
    if status == 0 {
        Ok(key)
    } else {
        Err(Error::TooLarge)
    }
}

/// XChaCha20-Poly1305. The tag follows the ciphertext.
pub fn encrypt(key: &Key, nonce: &[u8; NONCE], context: &[u8], plain: &[u8]) -> Vec<u8> {
    start();
    let mut out = vec![0; plain.len().saturating_add(TAG)];
    // SAFETY: the output has room for the plaintext and the tag.
    done(unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.as_mut_ptr(),
            ptr::null_mut(),
            plain.as_ptr(),
            plain.len() as c_ulonglong,
            context.as_ptr(),
            context.len() as c_ulonglong,
            ptr::null(),
            nonce.as_ptr(),
            key.0.as_ptr(),
        )
    });
    out
}

pub fn decrypt(
    key: &Key,
    nonce: &[u8; NONCE],
    context: &[u8],
    cipher: &[u8],
) -> Result<SecretBytes> {
    start();
    let length = cipher
        .len()
        .checked_sub(TAG)
        .ok_or(Error::Damaged(Place::Input))?;
    let mut plain = SecretBytes(vec![0; length]);
    // SAFETY: the output has room for the ciphertext without its tag.
    let status = unsafe {
        sodium::crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.0.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            cipher.as_ptr(),
            cipher.len() as c_ulonglong,
            context.as_ptr(),
            context.len() as c_ulonglong,
            nonce.as_ptr(),
            key.0.as_ptr(),
        )
    };
    if status == 0 {
        Ok(plain)
    } else {
        Err(Error::Damaged(Place::Input))
    }
}

fn signing_pair(seed: &Key) -> ([u8; 32], Secret<64>) {
    start();
    let mut public = [0; 32];
    let secret = Secret::fill(|secret| {
        // SAFETY: the public key has 32 bytes, the secret key 64 and the seed 32.
        done(unsafe {
            sodium::crypto_sign_seed_keypair(
                public.as_mut_ptr(),
                secret.as_mut_ptr(),
                seed.0.as_ptr(),
            )
        });
    });
    (public, secret)
}

pub fn signing_public(seed: &Key) -> [u8; 32] {
    signing_pair(seed).0
}

/// Returns the public key and the signature.
pub fn sign(seed: &Key, message: &[u8]) -> ([u8; 32], [u8; SIGNATURE]) {
    let (public, secret) = signing_pair(seed);
    let mut signature = [0; SIGNATURE];
    // SAFETY: the signature has 64 bytes, and the secret key has 64.
    done(unsafe {
        sodium::crypto_sign_detached(
            signature.as_mut_ptr(),
            ptr::null_mut(),
            message.as_ptr(),
            message.len() as c_ulonglong,
            secret.0.as_ptr(),
        )
    });
    (public, signature)
}

pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; SIGNATURE]) -> bool {
    start();
    // SAFETY: the signature has 64 bytes, the public key 32, and the message gives its length.
    let status = unsafe {
        sodium::crypto_sign_verify_detached(
            signature.as_ptr(),
            message.as_ptr(),
            message.len() as c_ulonglong,
            public.as_ptr(),
        )
    };
    status == 0
}

pub fn opening_public(seed: &Key) -> [u8; OPENING_PUBLIC] {
    opening_pair(seed).0
}

fn opening_pair(seed: &Key) -> ([u8; OPENING_PUBLIC], Key) {
    start();
    let mut public = [0; OPENING_PUBLIC];
    let secret = Key::fill(|secret| {
        // SAFETY: the public key has 1,216 bytes, the secret key and the seed have 32.
        done(unsafe {
            sodium::crypto_kem_xwing_seed_keypair(
                public.as_mut_ptr(),
                secret.as_mut_ptr(),
                seed.0.as_ptr(),
            )
        });
    });
    (public, secret)
}

/// X-Wing. Returns the ciphertext and the shared secret, or refuses an invalid public key.
pub fn encapsulate(public: &[u8; OPENING_PUBLIC]) -> Result<([u8; CIPHERTEXT], Key)> {
    start();
    let mut ciphertext = [0; CIPHERTEXT];
    let mut status = 0;
    let shared = Key::fill(|shared| {
        // SAFETY: the ciphertext has 1,120 bytes, the secret 32 and the public key 1,216.
        status = unsafe {
            sodium::crypto_kem_xwing_enc(
                ciphertext.as_mut_ptr(),
                shared.as_mut_ptr(),
                public.as_ptr(),
            )
        };
    });
    if status == 0 {
        Ok((ciphertext, shared))
    } else {
        Err(Error::Damaged(Place::Input))
    }
}

/// X-Wing. Returns the shared secret and the public key of the seed.
///
/// An altered ciphertext usually gives another shared secret, not an error.
pub fn decapsulate(
    seed: &Key,
    ciphertext: &[u8; CIPHERTEXT],
) -> Result<(Key, [u8; OPENING_PUBLIC])> {
    let (public, secret) = opening_pair(seed);
    let mut status = 0;
    let shared = Key::fill(|shared| {
        // SAFETY: the shared secret has 32 bytes, the ciphertext 1,120 and the secret key 32.
        status = unsafe {
            sodium::crypto_kem_xwing_dec(
                shared.as_mut_ptr(),
                ciphertext.as_ptr(),
                secret.0.as_ptr(),
            )
        };
    });
    if status == 0 {
        Ok((shared, public))
    } else {
        Err(Error::Damaged(Place::Input))
    }
}

/// Compares in a time that does not depend on the values.
pub fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    start();
    // SAFETY: both arrays have 32 bytes.
    unsafe { sodium::sodium_memcmp(a.as_ptr().cast::<c_void>(), b.as_ptr().cast(), 32) == 0 }
}
