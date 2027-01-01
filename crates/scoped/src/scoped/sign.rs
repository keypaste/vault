use std::{ffi::c_int, ptr};
use vault_base::{Result, crypto};
use zeroize::Zeroizing;

const FAILURE: &str = "authentication_or_crypto_failed";

unsafe extern "C" {
    fn crypto_sign_ed25519_seed_keypair(public: *mut u8, secret: *mut u8, seed: *const u8)
    -> c_int;
    fn crypto_sign_ed25519_detached(
        signature: *mut u8,
        written: *mut u64,
        message: *const u8,
        len: u64,
        secret: *const u8,
    ) -> c_int;
    fn crypto_sign_ed25519_verify_detached(
        signature: *const u8,
        message: *const u8,
        len: u64,
        public: *const u8,
    ) -> c_int;
}

/// A device's Ed25519 signing key. Only its public key identifies the writer.
pub struct SigningKey {
    secret: Box<Zeroizing<[u8; 64]>>,
    public: [u8; 32],
}

impl SigningKey {
    /// Create a fresh signing identity for one device.
    pub fn generate() -> Result<Self> {
        crypto::init()?;
        let mut seed = Zeroizing::new([0; 32]);
        crypto::random(&mut seed[..]);
        Self::from_seed(&seed)
    }

    pub(super) fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        crypto::init()?;
        let mut public = [0; 32];
        let mut secret = Box::new(Zeroizing::new([0; 64]));
        // SAFETY: the 32-byte seed and the distinct 32- and 64-byte outputs match Ed25519.
        let status = unsafe {
            crypto_sign_ed25519_seed_keypair(
                public.as_mut_ptr(),
                secret.as_mut_ptr(),
                seed.as_ptr(),
            )
        };
        if status != 0 {
            return Err(FAILURE);
        }
        Ok(Self { secret, public })
    }

    pub(super) fn seed(&self) -> &[u8; 32] {
        // A libsodium Ed25519 secret key is the seed followed by the public key.
        self.secret.first_chunk().expect("fixed 64-byte key")
    }

    /// Return the public key used to verify this device's signatures.
    pub fn writer(&self) -> [u8; 32] {
        self.public
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let mut signature = [0; 64];
        // SAFETY: both fixed buffers are 64 bytes, the slice supplies its length and written is optional.
        let status = unsafe {
            crypto_sign_ed25519_detached(
                signature.as_mut_ptr(),
                ptr::null_mut(),
                message.as_ptr(),
                message.len() as u64,
                self.secret.as_ptr(),
            )
        };
        if status != 0 {
            return Err(FAILURE);
        }
        Ok(signature)
    }
}

/// The caller supplies the expected public key independently of the signed message.
pub(super) fn verify(expected: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    crypto::init()?;
    // SAFETY: the signature and public key have Ed25519 sizes and the slice supplies its length.
    let status = unsafe {
        crypto_sign_ed25519_verify_detached(
            signature.as_ptr(),
            message.as_ptr(),
            message.len() as u64,
            expected.as_ptr(),
        )
    };
    if status != 0 {
        return Err(FAILURE);
    }
    Ok(())
}

use super::envelope::{GroupKey, OVERHEAD};
use vault_base::{INVALID, LIMIT, UNSUPPORTED};

// This signature profile is independent of the device transport and the content cipher.
const ED25519: u16 = 1;
use super::format::Format;
const HEADER: usize = 8 + 2 + 4;
const ED_SIGNATURE: usize = 64;
const MAX_SIGNATURE: usize = 65536;

impl GroupKey {
    /// Encrypt and sign one unpublished group update. The store never receives the signing key.
    pub fn seal_update(&self, writer: &SigningKey, body: &[u8]) -> Result<Vec<u8>> {
        self.seal_index(writer, body, Format::Scoped3)
    }

    pub(super) fn seal_index(
        &self,
        writer: &SigningKey,
        body: &[u8],
        format: Format,
    ) -> Result<Vec<u8>> {
        self.seal_signed(writer, body, format.update())
    }

    pub(super) fn seal_signed(
        &self,
        writer: &SigningKey,
        body: &[u8],
        header: &[u8; 8],
    ) -> Result<Vec<u8>> {
        if body.len() > LIMIT - HEADER - OVERHEAD - ED_SIGNATURE {
            return Err(UNSUPPORTED);
        }
        let mut packet = Vec::with_capacity(HEADER + OVERHEAD + body.len() + ED_SIGNATURE);
        packet.extend_from_slice(header);
        packet.extend_from_slice(&ED25519.to_be_bytes());
        packet.extend_from_slice(&(ED_SIGNATURE as u32).to_be_bytes());
        let mut binding = self.scope.context(3);
        binding.extend_from_slice(&packet);
        let encrypted = self.key.seal(&binding, body)?;
        binding.extend_from_slice(&crypto::sha256(&encrypted)?);
        packet.extend_from_slice(&encrypted);
        packet.extend_from_slice(&writer.sign(&binding)?);
        Ok(packet)
    }

    /// The caller pins the expected writer independently. The signature alone cannot prove freshness.
    pub fn open_update(
        &self,
        expected_writer: &[u8; 32],
        packet: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.open_index(expected_writer, packet, Format::Scoped3)
    }

    pub(super) fn open_index(
        &self,
        expected_writer: &[u8; 32],
        packet: &[u8],
        format: Format,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.open_signed(expected_writer, packet, format.update())
    }

    pub(super) fn open_signed(
        &self,
        expected_writer: &[u8; 32],
        packet: &[u8],
        prefix: &[u8; 8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !packet.starts_with(prefix) || packet.len() > LIMIT {
            return Err(UNSUPPORTED);
        }
        let (header, rest) = packet.split_at_checked(HEADER).ok_or(INVALID)?;
        let scheme = u16::from_be_bytes(header[8..10].try_into().map_err(|_| INVALID)?);
        let size = u32::from_be_bytes(header[10..].try_into().map_err(|_| INVALID)?) as usize;
        if scheme != ED25519 || size > MAX_SIGNATURE {
            return Err(UNSUPPORTED);
        }
        if size != ED_SIGNATURE || rest.len() <= size + OVERHEAD {
            return Err(INVALID);
        }
        let (encrypted, signature) = rest.split_at(rest.len() - size);
        let mut binding = self.scope.context(3);
        binding.extend_from_slice(header);
        let aad_len = binding.len();
        binding.extend_from_slice(&crypto::sha256(encrypted)?);
        verify(
            expected_writer,
            &binding,
            signature.try_into().map_err(|_| INVALID)?,
        )?;
        let mut body = Zeroizing::new(vec![0; encrypted.len() - OVERHEAD]);
        self.key.open(&binding[..aad_len], encrypted, &mut body)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_bind_the_expected_device_and_every_message_byte() -> Result<()> {
        let key = SigningKey::generate()?;
        let other = SigningKey::generate()?;
        let message = b"synthetic\0change";
        let mut signature = key.sign(message)?;
        verify(&key.writer(), message, &signature)?;
        assert_eq!(verify(&other.writer(), message, &signature), Err(FAILURE));
        assert_eq!(
            verify(&key.writer(), b"synthetic\0Change", &signature),
            Err(FAILURE)
        );
        signature[63] ^= 1;
        assert_eq!(verify(&key.writer(), message, &signature), Err(FAILURE));
        Ok(())
    }

    #[test]
    fn restoring_the_seed_preserves_the_signing_identity() -> Result<()> {
        let original = SigningKey::from_seed(&[7; 32])?;
        let restored = SigningKey::from_seed(&[7; 32])?;
        assert_eq!(original.writer(), restored.writer());
        verify(
            &original.writer(),
            b"restored",
            &restored.sign(b"restored")?,
        )
    }
}

#[cfg(test)]
mod profiles {
    use super::*;
    use crate::scoped::Id;

    #[test]
    fn update_checks_writer_scope_profile_and_framing() -> Result<()> {
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let writer = SigningKey::generate()?;
        let packet = key.seal_update(&writer, b"synthetic change")?;
        let open = |p: &[u8]| key.open_update(&writer.writer(), p);
        assert_eq!(open(&packet)?.as_slice(), b"synthetic change");
        assert!(
            key.open_update(&SigningKey::generate()?.writer(), &packet)
                .is_err()
        );
        let other = GroupKey::generate(key.scope.owner, key.scope.vault)?;
        assert!(other.open_update(&writer.writer(), &packet).is_err());
        for offset in [0, 6, 7, 8, 10, 13, 14, 38, packet.len() - 1] {
            let mut modified = packet.clone();
            modified[offset] ^= 1;
            assert!(open(&modified).is_err());
        }
        for n in 0..packet.len() {
            assert!(open(&packet[..n]).is_err());
        }
        let mut future = packet;
        future[8..10].copy_from_slice(&2u16.to_be_bytes());
        future[10..14].copy_from_slice(&2420u32.to_be_bytes());
        future.resize(future.len() - 64 + 2420, 0);
        assert_eq!(open(&future).err(), Some(UNSUPPORTED));
        Ok(())
    }
}
