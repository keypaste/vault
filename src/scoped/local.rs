//! Local envelopes belong to the host. Keep them out of shared stores and exports.
//! The personal envelope adds a 32-byte challenge after the standard header, ciphertext and tag.
//! Each local grant or signing seed uses its own nonce, ciphertext and tag.
use super::{GroupKey, Id, Scope, SigningKey, envelope::Secret};
use crate::{INVALID, LIMIT, Result, UNSUPPORTED, crypto};
use zeroize::Zeroizing;

// The factor mask completes the eight-byte prefix authenticated by Reader and Writer.
const PERSONAL: &[u8; 7] = b"VLTLK\x01\x01";
const GRANT: u8 = 4;
const WRITER: &[u8; 8] = b"VLTLSG\x01\x01";
const PASSWORD: u8 = 1;
const KEY_FILE: u8 = 2;
const HARDWARE: u8 = 4;

/// The host obtains a repeatable secret response of 20 through 64 bytes from its device.
/// The challenge is public and untrusted until decryption succeeds. Use a dedicated
/// credential and return an error on cancellation. Keep the response secret, since
/// a saved response can substitute for the device on this envelope.
pub trait Hardware {
    fn respond(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Supply exactly the enrolled factors. All are required, and at least one must be set.
/// Password and key file are exact nonempty byte strings of at most 8 MiB each.
/// The host owns and clears these borrowed inputs.
pub struct Factors<'a> {
    pub password: Option<&'a [u8]>,
    pub key_file: Option<&'a [u8]>,
    pub hardware: Option<&'a dyn Hardware>,
}

impl<'a> Factors<'a> {
    pub fn password(password: &'a [u8]) -> Self {
        Self {
            password: Some(password),
            key_file: None,
            hardware: None,
        }
    }

    fn prefix(&self) -> Result<[u8; 8]> {
        let mut mask = if self.hardware.is_some() { HARDWARE } else { 0 };
        for (slot, value) in [(PASSWORD, self.password), (KEY_FILE, self.key_file)] {
            if let Some(value) = value {
                if value.is_empty() {
                    return Err(if slot == PASSWORD {
                        "empty_password"
                    } else {
                        INVALID
                    });
                }
                if value.len() > LIMIT {
                    return Err(UNSUPPORTED);
                }
                mask |= slot;
            }
        }
        if mask == 0 {
            return Err(INVALID);
        }
        let mut prefix = [0; 8];
        prefix[..7].copy_from_slice(PERSONAL);
        prefix[7] = mask;
        Ok(prefix)
    }

    fn input(
        &self,
        prefix: &[u8; 8],
        owner: Id,
        vault: Id,
        challenge: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let response = match self.hardware {
            Some(device) => {
                let response = device.respond(challenge)?;
                if !(20..=64).contains(&response.len()) {
                    return Err(INVALID);
                }
                response
            }
            None if challenge == &[0; 32] => Zeroizing::new(Vec::new()),
            None => return Err(INVALID),
        };
        let slots = [
            (PASSWORD, self.password.unwrap_or_default()),
            (KEY_FILE, self.key_file.unwrap_or_default()),
            (HARDWARE, response.as_slice()),
        ];
        // Reserve once to avoid leaving factor bytes in a reallocated buffer.
        let size = slots
            .iter()
            .map(|(_, value)| 5 + value.len())
            .sum::<usize>();
        let mut input = Zeroizing::new(Vec::with_capacity(
            prefix.len() + 2 * 16 + challenge.len() + size,
        ));
        input.extend_from_slice(prefix);
        input.extend_from_slice(owner.bytes());
        input.extend_from_slice(vault.bytes());
        input.extend_from_slice(challenge);
        for (slot, value) in slots {
            input.push(slot);
            input.extend_from_slice(&(value.len() as u32).to_be_bytes());
            input.extend_from_slice(value);
        }
        Ok(input)
    }
}

/// A local key for one owner and vault. Drop it after opening the selected grants
/// and signing identities. Retaining it permits opening the rest without factors.
pub struct PersonalKey {
    owner: Id,
    vault: Id,
    key: Secret,
}

impl PersonalKey {
    fn check_ids(owner: Id, vault: Id) -> Result<()> {
        owner.check()?;
        vault.check()?;
        if owner == vault {
            return Err(INVALID);
        }
        Ok(())
    }

    /// Enroll a fresh personal key once. Store only its encrypted envelope.
    pub fn create(owner: Id, vault: Id, factors: &Factors<'_>) -> Result<(Self, Vec<u8>)> {
        Self::check_ids(owner, vault)?;
        let prefix = factors.prefix()?;
        let key = Secret::random()?;
        let mut challenge = [0; 32];
        if factors.hardware.is_some() {
            crypto::random(&mut challenge);
        }
        let writer = crypto::Writer::fresh(
            &prefix,
            factors.input(&prefix, owner, vault, &challenge)?.as_slice(),
        )?;
        let sealed = writer.seal(key.0.as_slice())?;
        let mut bytes = Vec::with_capacity(sealed.bytes().len() + challenge.len());
        bytes.extend_from_slice(sealed.bytes());
        sealed.verify(&bytes, key.0.as_slice())?;
        bytes.extend_from_slice(&challenge);
        Ok((Self { owner, vault, key }, bytes))
    }

    /// Open a personal envelope using independent owner and vault IDs.
    pub fn unlock(bytes: &[u8], owner: Id, vault: Id, factors: &Factors<'_>) -> Result<Self> {
        Self::check_ids(owner, vault)?;
        let prefix = factors.prefix()?;
        let (packet, challenge) = bytes.split_last_chunk::<32>().ok_or(INVALID)?;
        let (header, cipher) = packet
            .split_first_chunk::<{ crypto::HEADER }>()
            .ok_or(INVALID)?;
        // Reject malformed packets and mismatched factor sets before prompting the device.
        if cipher.len() != 32 + crypto::TAG || !header.starts_with(&prefix) {
            return Err(INVALID);
        }
        crypto::init()?;
        let reader = crypto::Reader::new(
            *header,
            &prefix,
            factors.input(&prefix, owner, vault, challenge)?.as_slice(),
        )?;
        let body = reader.open(cipher)?;
        if *body == [0; 32] {
            return Err(INVALID);
        }
        let mut key = Secret::empty();
        key.0.copy_from_slice(&body);
        Ok(Self { owner, vault, key })
    }

    fn group_context(&self, scope: Scope) -> Result<Vec<u8>> {
        scope.check()?;
        if scope.owner != self.owner || scope.vault != self.vault {
            return Err(INVALID);
        }
        Ok(scope.context(GRANT))
    }

    /// Protect one local group generation independently of the signing identity.
    pub fn wrap_group(&self, grant: &GroupKey) -> Result<Vec<u8>> {
        self.key
            .seal(&self.group_context(grant.scope)?, grant.key.0.as_slice())
    }

    /// The caller supplies the expected group and current generation from trusted state.
    pub fn open_group(&self, bytes: &[u8], expected: Scope) -> Result<GroupKey> {
        let mut key = Secret::empty();
        self.key
            .open(&self.group_context(expected)?, bytes, key.0.as_mut_slice())?;
        if **key.0 == [0; 32] {
            return Err(INVALID);
        }
        Ok(GroupKey {
            scope: expected,
            key: key.into(),
        })
    }

    fn device_context(&self, public: &[u8; 1216]) -> Vec<u8> {
        let mut aad = b"VLTLDK\x01\x01".to_vec();
        aad.extend_from_slice(self.owner.bytes());
        aad.extend_from_slice(self.vault.bytes());
        aad.extend_from_slice(public);
        aad
    }

    pub fn wrap_device(&self, device: &super::DeviceKey) -> Result<Vec<u8>> {
        self.key
            .seal(&self.device_context(&device.public_key()), device.seed())
    }

    pub fn open_device(&self, bytes: &[u8], expected: &[u8; 1216]) -> Result<super::DeviceKey> {
        let mut seed = Secret::empty();
        self.key
            .open(&self.device_context(expected), bytes, seed.0.as_mut_slice())?;
        let device = super::DeviceKey::from_seed(&seed.0)?;
        if device.public_key() != *expected {
            return Err(INVALID);
        }
        Ok(device)
    }

    fn writer_context(&self, writer: &[u8; 32]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(8 + 2 * 16 + 32);
        aad.extend_from_slice(WRITER);
        aad.extend_from_slice(self.owner.bytes());
        aad.extend_from_slice(self.vault.bytes());
        aad.extend_from_slice(writer);
        aad
    }

    /// Protect this device's signing seed in its own local envelope.
    pub fn wrap_signer(&self, signer: &SigningKey) -> Result<Vec<u8>> {
        self.key
            .seal(&self.writer_context(&signer.writer()), signer.seed())
    }

    /// The caller supplies the expected public writer key independently.
    pub fn open_signer(&self, bytes: &[u8], expected: [u8; 32]) -> Result<SigningKey> {
        let mut seed = Secret::empty();
        self.key.open(
            &self.writer_context(&expected),
            bytes,
            seed.0.as_mut_slice(),
        )?;
        let signer = SigningKey::from_seed(&seed.0)?;
        if signer.writer() != expected {
            return Err(INVALID);
        }
        Ok(signer)
    }
}

#[cfg(test)]
mod tests;
