//! The box that the factors of an identity open.
use super::{
    DAMAGED, LOCKED, LockLabel, array, decode, encode, encode_secret, fixed, length, lock, pad,
    unlock, unpad,
};
use crate::contract::{Error, Hash, MAX_UNLOCK_BOX, MAX_UNLOCK_HEADER, Result};
use crate::crypto::{self, Cost, Key, SecretBytes, SecretText, sha256};
use unicode_normalization::UnicodeNormalization;

const MAGIC: &[u8; 4] = b"KPB2";
const ARGON2ID: u64 = 1;

/// What a person gives to unlock.
#[derive(Clone, Copy, Default)]
pub struct Factors<'a> {
    pub password: Option<&'a str>,
    pub file: Option<&'a [u8]>,
    pub hardware: Option<&'a [u8; 20]>,
}

impl Factors<'_> {
    fn input(&self) -> Result<Hash> {
        let password = self.password.map(normalized);
        let parts = [
            password.as_ref().map(|text| text.text().as_bytes()),
            self.file,
            self.hardware.map(<[u8; 20]>::as_slice),
        ];
        if parts.iter().all(Option::is_none) || parts.contains(&Some(b"")) {
            return Err(Error::InvalidInput);
        }
        let factors = encode_secret(|list| {
            list.array(parts.len())?;
            parts.iter().try_for_each(|part| match part {
                Some(bytes) => list.bytes(bytes),
                None => list.null(),
            })
        })?;
        Ok(sha256(&[b"KPV2 factors", factors.bytes()]))
    }

    fn key(&self, salt: &[u8; 16], cost: Cost) -> Result<Key> {
        crypto::argon2id(&self.input()?, salt, cost)
    }
}

/// The NFC form. Systems type the same letter in different forms.
fn normalized(text: &str) -> SecretText {
    let size = text.nfc().map(char::len_utf8).sum();
    // With the exact size, no reallocation leaves a copy.
    let mut normal = String::with_capacity(size);
    normal.extend(text.nfc());
    SecretText::new(normal)
}

/// An unlock box whose header is valid. Nothing is unlocked yet.
pub struct UnlockBox<'a> {
    header: &'a [u8],
    cost: Cost,
    salt: [u8; 16],
    challenge: [u8; 32],
    locked: &'a [u8],
}

impl<'a> UnlockBox<'a> {
    /// Checks the cost here, before a caller can spend memory on it.
    pub fn read(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_UNLOCK_BOX {
            return Err(DAMAGED);
        }
        let rest = bytes.strip_prefix(MAGIC).ok_or(DAMAGED)?;
        let (size, rest) = rest.split_first_chunk::<4>().ok_or(DAMAGED)?;
        let size = usize::try_from(u32::from_be_bytes(*size)).map_err(|_| DAMAGED)?;
        if size > MAX_UNLOCK_HEADER {
            return Err(DAMAGED);
        }
        let (header, locked) = rest.split_at_checked(size).ok_or(DAMAGED)?;
        if newer(header)? {
            return Err(Error::NeedsNewerApp);
        }
        if locked.len() < LOCKED {
            return Err(DAMAGED);
        }
        decode(header, |fields| {
            array(fields, 5)?;
            if fields.uint()? != ARGON2ID {
                return Err(DAMAGED);
            }
            let cost = Cost::new(fields.uint()?, fields.uint()?).map_err(|_| DAMAGED)?;
            Ok(Self {
                header,
                cost,
                salt: fixed(fields)?,
                challenge: fixed(fields)?,
                locked,
            })
        })
    }

    pub fn cost(&self) -> Cost {
        self.cost
    }

    /// The bytes that a hardware key answers.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    /// Returns the encoded keyring.
    pub fn open(&self, factors: &Factors<'_>) -> Result<SecretBytes> {
        let key = factors.key(&self.salt, self.cost)?;
        let padded = unlock(&key, LockLabel::Unlock, self.header, self.locked)?;
        Ok(SecretBytes::new(unpad(padded.bytes())?.to_vec()))
    }
}

// A later method can have other fields, so only the first number says what is newer.
fn newer(header: &[u8]) -> Result<bool> {
    decode(header, |fields| {
        let count = fields.array()?;
        let method = fields.uint()?;
        for _ in 1..count {
            fields.skip()?;
        }
        Ok(method > ARGON2ID)
    })
}

/// Locks an encoded keyring with all given factors.
pub fn seal_unlock_box(
    keyring: &[u8],
    factors: &Factors<'_>,
    cost: Cost,
    challenge: &[u8; 32],
) -> Result<Vec<u8>> {
    let salt = crypto::random();
    let header = encode(|fields| {
        fields.array(5)?;
        fields.uint(ARGON2ID)?;
        fields.uint(cost.passes())?;
        fields.uint(cost.memory_kib())?;
        fields.bytes(&salt)?;
        fields.bytes(challenge)
    })?;
    let key = factors.key(&salt, cost)?;
    let locked = lock(&key, LockLabel::Unlock, &header, pad(keyring)?.bytes())?;
    let bytes = [MAGIC.as_slice(), &length(&header)?, &header, &locked].concat();
    if bytes.len() > MAX_UNLOCK_BOX {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
