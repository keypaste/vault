//! Version 1 uses the installed libsodium implementation for every cryptographic operation.
use crate::{INVALID, LIMIT, Result, UNSUPPORTED};
use std::{
    ffi::{c_char, c_int, c_void},
    ptr,
};
use zeroize::Zeroizing;

const FAILURE: &str = "authentication_or_crypto_failed";
const ARGON2ID13: c_int = 2;
const OPS: u64 = 2;
const MEMORY: usize = 64 * 1024 * 1024;
const KEY: usize = 32;
pub(crate) const HEADER: usize = 48;
pub(crate) const TAG: usize = 16;
pub(crate) const VAULT: &[u8; 8] = b"VLTEXP\x01\x01";
pub(crate) const RECEIPT: &[u8; 8] = b"VLTREV\x01\x01";

#[cfg_attr(target_env = "msvc", link(name = "libsodium"))]
#[cfg_attr(not(target_env = "msvc"), link(name = "sodium"))]
unsafe extern "C" {
    fn sodium_init() -> c_int;
    fn sodium_memzero(buf: *mut c_void, size: usize);
    fn randombytes_buf(buf: *mut c_void, size: usize);
    fn crypto_pwhash(
        out: *mut u8,
        length: u64,
        password: *const c_char,
        password_len: u64,
        salt: *const u8,
        ops: u64,
        memory: usize,
        algorithm: c_int,
    ) -> c_int;
    fn crypto_aead_xchacha20poly1305_ietf_encrypt(
        cipher: *mut u8,
        written: *mut u64,
        body: *const u8,
        len: u64,
        aad: *const u8,
        aad_len: u64,
        secret: *const u8,
        nonce: *const u8,
        key: *const u8,
    ) -> c_int;
    fn crypto_aead_xchacha20poly1305_ietf_decrypt(
        out: *mut u8,
        written: *mut u64,
        secret: *mut u8,
        cipher: *const u8,
        len: u64,
        aad: *const u8,
        aad_len: u64,
        nonce: *const u8,
        key: *const u8,
    ) -> c_int;
    fn crypto_hash_sha256(out: *mut u8, message: *const u8, len: u64) -> c_int;
}

pub(crate) fn init() -> Result<()> {
    // SAFETY: sodium_init takes no pointers and accepts repeated calls.
    if unsafe { sodium_init() } < 0 {
        Err(FAILURE)
    } else {
        Ok(())
    }
}

pub(crate) fn wipe(bytes: &mut [u8]) {
    // SAFETY: this is the entire exclusive mutable slice.
    unsafe { sodium_memzero(bytes.as_mut_ptr().cast(), bytes.len()) }
}

pub(crate) fn random(bytes: &mut [u8]) {
    // SAFETY: the buffer is exclusively borrowed for the supplied byte count.
    unsafe { randombytes_buf(bytes.as_mut_ptr().cast(), bytes.len()) }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

#[cfg(feature = "scoped")]
pub(crate) fn unhex<const N: usize>(text: &str) -> Result<[u8; N]> {
    fn nibble(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(INVALID),
        }
    }
    if text.len() != N * 2 {
        return Err(INVALID);
    }
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(out)
}

pub(crate) fn identifier() -> String {
    let mut id = [0; 16];
    random(&mut id);
    hex(&id)
}

pub(crate) fn fingerprint(bytes: &[u8]) -> Result<String> {
    Ok(hex(&sha256(bytes)?))
}

pub(crate) fn sha256(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut digest = [0; 32];
    // SAFETY: SHA-256 writes 32 bytes and reads only the provided slice.
    if unsafe { crypto_hash_sha256(digest.as_mut_ptr(), bytes.as_ptr(), bytes.len() as u64) } != 0 {
        return Err(FAILURE);
    }
    Ok(digest)
}

pub(crate) struct Reader {
    header: [u8; HEADER],
    key: Box<Zeroizing<[u8; KEY]>>,
}

impl Reader {
    pub(crate) fn new(header: [u8; HEADER], prefix: &[u8; 8], password: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err("empty_password");
        }
        if !header.starts_with(prefix) {
            return Err(UNSUPPORTED);
        }
        // Keep one allocation for the derived key as ownership moves through verification.
        let mut key = Box::new(Zeroizing::new([0; KEY]));
        // SAFETY: bytes 8..24 supply the salt, and the key and password lengths match their buffers.
        let status = unsafe {
            crypto_pwhash(
                key.as_mut_ptr(),
                KEY as u64,
                password.as_ptr().cast(),
                password.len() as u64,
                header[8..24].as_ptr(),
                OPS,
                MEMORY,
                ARGON2ID13,
            )
        };
        if status != 0 {
            return Err(FAILURE);
        }
        Ok(Self { header, key })
    }

    pub(crate) fn open(self, cipher: &[u8]) -> Result<crate::buffer::Buffer> {
        open_bytes(
            &self.key,
            self.header.last_chunk().ok_or(INVALID)?,
            &self.header,
            cipher,
        )
    }
}

pub(crate) struct Writer(Reader);

impl Writer {
    pub(crate) fn fresh(prefix: &[u8; 8], password: &[u8]) -> Result<Self> {
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(prefix);
        random(&mut header[8..]);
        Ok(Self(Reader::new(header, prefix, password)?))
    }

    // Consuming the writer binds a fresh salt and nonce to a single encryption.
    pub(crate) fn seal(self, body: &[u8]) -> Result<Sealed> {
        if !(1..=LIMIT).contains(&body.len()) {
            return Err(UNSUPPORTED);
        }
        let reader = self.0;
        let mut bytes = vec![0; HEADER + body.len() + TAG];
        bytes[..HEADER].copy_from_slice(&reader.header);
        seal_into(
            &reader.key,
            reader.header.last_chunk().ok_or(INVALID)?,
            &reader.header,
            body,
            &mut bytes[HEADER..],
        )?;
        Ok(Sealed { bytes, reader })
    }
}

pub(crate) fn open_bytes(
    key: &[u8; KEY],
    nonce: &[u8; 24],
    aad: &[u8],
    cipher: &[u8],
) -> Result<crate::buffer::Buffer> {
    if !(TAG + 1..=TAG + LIMIT).contains(&cipher.len()) {
        return Err(UNSUPPORTED);
    }
    let mut clear = crate::buffer::Buffer::new(cipher.len() - TAG)?;
    open_into(key, nonce, aad, cipher, &mut clear)?;
    Ok(clear)
}

pub(crate) fn open_into(
    key: &[u8; KEY],
    nonce: &[u8; 24],
    aad: &[u8],
    cipher: &[u8],
    clear: &mut [u8],
) -> Result<()> {
    if !(1..=LIMIT).contains(&clear.len()) || cipher.len() != clear.len() + TAG {
        return Err(UNSUPPORTED);
    }
    let mut written = 0;
    // SAFETY: distinct buffers, exact plaintext capacity, exact AAD length, fixed nonce and key.
    let status = unsafe {
        crypto_aead_xchacha20poly1305_ietf_decrypt(
            clear.as_mut_ptr(),
            &mut written,
            ptr::null_mut(),
            cipher.as_ptr(),
            cipher.len() as u64,
            aad.as_ptr(),
            aad.len() as u64,
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if status != 0 || written != clear.len() as u64 {
        return Err(FAILURE);
    }
    Ok(())
}

pub(crate) fn seal_into(
    key: &[u8; KEY],
    nonce: &[u8; 24],
    aad: &[u8],
    body: &[u8],
    output: &mut [u8],
) -> Result<()> {
    if !(1..=LIMIT).contains(&body.len()) || output.len() != body.len() + TAG {
        return Err(UNSUPPORTED);
    }
    let mut written = 0;
    // SAFETY: the separate output slice has room for the message and tag.
    let status = unsafe {
        crypto_aead_xchacha20poly1305_ietf_encrypt(
            output.as_mut_ptr(),
            &mut written,
            body.as_ptr(),
            body.len() as u64,
            aad.as_ptr(),
            aad.len() as u64,
            ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if status != 0 || written != (body.len() + TAG) as u64 {
        return Err(FAILURE);
    }
    Ok(())
}

pub(crate) struct Sealed {
    bytes: Vec<u8>,
    reader: Reader,
}

impl Sealed {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn verify(self, disk: &[u8], expected: &[u8]) -> Result<()> {
        if disk != self.bytes {
            return Err(INVALID);
        }
        drop(self.bytes);
        let verified = self.reader.open(&disk[HEADER..])?;
        if &*verified != expected {
            return Err(INVALID);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_keep_the_full_sha256_digest() -> Result<()> {
        init()?;
        assert_eq!(
            fingerprint(b"abc")?,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[test]
    fn publication_requires_exact_bytes_and_authenticated_read_back() -> Result<()> {
        init()?;
        let body = b"synthetic";
        let write = || Writer::fresh(VAULT, b"synthetic password")?.seal(body);
        let sealed = write()?;
        let mut disk = sealed.bytes().to_vec();
        disk[HEADER] ^= 1;
        assert_eq!(sealed.verify(&disk, body), Err(INVALID));
        let mut sealed = write()?;
        let disk = sealed.bytes().to_vec();
        sealed.reader.key[0] ^= 1;
        assert_eq!(sealed.verify(&disk, body), Err(FAILURE));
        Ok(())
    }
}
