//! Fixed-size adapters for the installed libsodium. The lab never derives a password key here.
use std::ffi::{c_char, c_int};
use vault_base::{Result, crypto};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

unsafe extern "C" {
    fn crypto_sign_ed25519_seed_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    fn crypto_sign_ed25519_detached(
        sig: *mut u8,
        size: *mut u64,
        msg: *const u8,
        len: u64,
        sk: *const u8,
    ) -> c_int;
    fn crypto_sign_ed25519_verify_detached(
        sig: *const u8,
        msg: *const u8,
        len: u64,
        pk: *const u8,
    ) -> c_int;
    fn crypto_kdf_hkdf_sha256_extract(
        prk: *mut u8,
        salt: *const u8,
        n: usize,
        ikm: *const u8,
        len: usize,
    ) -> c_int;
    fn crypto_kdf_hkdf_sha256_expand(
        out: *mut u8,
        n: usize,
        context: *const c_char,
        len: usize,
        prk: *const u8,
    ) -> c_int;
}

fn check(status: c_int) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err("authentication_or_crypto_failed")
    }
}

fn keypair(seed: &[u8; 32], secret: &mut [u8; 64]) -> Result<[u8; 32]> {
    crypto::init()?;
    let mut pk = [0; 32];
    // SAFETY: the 32-byte seed and the separate Ed25519 output buffers have fixed sizes.
    check(unsafe {
        crypto_sign_ed25519_seed_keypair(pk.as_mut_ptr(), secret.as_mut_ptr(), seed.as_ptr())
    })?;
    Ok(pk)
}

pub(super) fn writer(seed: &[u8; 32]) -> Result<[u8; 32]> {
    keypair(seed, &mut Zeroizing::new([0; 64]))
}

pub(super) fn sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64]> {
    let mut secret = Zeroizing::new([0; 64]);
    keypair(seed, &mut secret)?;
    let mut sig = [0; 64];
    let mut len = 0;
    // SAFETY: Ed25519 writes 64 bytes. The message and secret remain live and distinct.
    check(unsafe {
        crypto_sign_ed25519_detached(
            sig.as_mut_ptr(),
            &mut len,
            message.as_ptr(),
            message.len() as u64,
            secret.as_ptr(),
        )
    })?;
    if len != 64 {
        return Err("unexpected_signature_length");
    }
    Ok(sig)
}

pub(super) fn verify(writer: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    crypto::init()?;
    // SAFETY: all slices are readable for their declared lengths and Ed25519 sizes.
    check(unsafe {
        crypto_sign_ed25519_verify_detached(
            signature.as_ptr(),
            message.as_ptr(),
            message.len() as u64,
            writer.as_ptr(),
        )
    })
}

pub(super) fn extract(salt: &[u8], secret: &[u8]) -> Result<Key> {
    crypto::init()?;
    let mut key = Key::new([0; 32]);
    // SAFETY: SHA-256 extract writes 32 bytes and both inputs carry their exact lengths.
    check(unsafe {
        crypto_kdf_hkdf_sha256_extract(
            key.as_mut_ptr(),
            salt.as_ptr(),
            salt.len(),
            secret.as_ptr(),
            secret.len(),
        )
    })?;
    Ok(key)
}

pub(super) fn expand(prk: &[u8; 32], context: &[u8]) -> Result<Key> {
    let mut key = Key::new([0; 32]);
    // SAFETY: both keys are 32 bytes. The context is a counted sequence of octets.
    check(unsafe {
        crypto_kdf_hkdf_sha256_expand(
            key.as_mut_ptr(),
            key.len(),
            context.as_ptr().cast(),
            context.len(),
            prk.as_ptr(),
        )
    })?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_5869_appendix_a1_first_32_bytes() -> Result<()> {
        let salt: Vec<_> = (0..=12).collect();
        let info: Vec<_> = (0xf0..=0xf9).collect();
        let prk = extract(&salt, &[0x0b; 22])?;
        assert_eq!(
            crypto::hex(&prk[..]),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        assert_eq!(
            crypto::hex(&expand(&prk, &info)?[..]),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
        Ok(())
    }
}
