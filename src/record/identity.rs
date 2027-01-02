//! Identity records, keyrings and the boxes that a code or a device opens.
use super::{OpeningPublic, Record, SigningPublic};
use crate::contract::{
    Error, Hash, IdentityId, MAX_DEVICES, Result, SectionId, VaultId, ensure, need,
};
use crate::crypto::{self, Key, SecretBytes, SecretText, sha256};
use crate::wire::{
    LockLabel, SignLabel, array, decode, encode_secret, fixed, hash, list, optional, pad, unpad,
    unwrap, wrap, write_list, write_optional,
};
use keypaste_cbor::{Decoder, Encoder};

/// The ID of an identity or organization comes from its first signing key.
pub fn identity_id(first: &SigningPublic) -> IdentityId {
    sha256(&[b"KPV2 person", first])
}

/// Someone who signs and opens.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Party {
    pub id: IdentityId,
    pub signing: SigningPublic,
    pub opening: OpeningPublic,
}

#[derive(Clone)]
pub struct KeyPair {
    pub opening: Key,
    pub signing: Key,
}

impl KeyPair {
    pub fn random() -> Self {
        Self {
            opening: Key::random(),
            signing: Key::random(),
        }
    }

    fn read(pair: &mut Decoder<'_>) -> Result<Self> {
        array(pair, 2)?;
        Ok(Self {
            opening: Key::from_slice(pair.bytes()?)?,
            signing: Key::from_slice(pair.bytes()?)?,
        })
    }

    fn write(&self, pair: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        pair.array(2)?;
        pair.bytes(self.opening.bytes())?;
        pair.bytes(self.signing.bytes())
    }

    fn is(&self, other: &Self) -> bool {
        crypto::same(self.opening.bytes(), other.opening.bytes())
            && crypto::same(self.signing.bytes(), other.signing.bytes())
    }
}

#[derive(Clone)]
pub struct Keyring {
    pub id: IdentityId,
    pub current: KeyPair,
    /// Newest first.
    pub earlier: Vec<KeyPair>,
}

impl Keyring {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let ring = decode(bytes, |ring| {
            array(ring, 3)?;
            Ok(Self {
                id: hash(ring)?,
                current: KeyPair::read(ring)?,
                earlier: list(ring, KeyPair::read)?,
            })
        })?;
        let pairs = || std::iter::once(&ring.current).chain(&ring.earlier);
        let once = (0..)
            .zip(pairs())
            .all(|(at, pair)| !pairs().skip(at).skip(1).any(|other| pair.is(other)));
        need(once, "repeated pair")?;
        Ok(ring)
    }

    pub fn encode(&self) -> Result<SecretBytes> {
        encode_secret(|ring| {
            ring.array(3)?;
            ring.bytes(&self.id.0)?;
            self.current.write(ring)?;
            write_list(ring, &self.earlier, |ring, pair| pair.write(ring))
        })
    }

    pub fn commitment(&self) -> Result<Hash> {
        Ok(sha256(&[self.encode()?.bytes()]))
    }

    pub fn party(&self) -> Party {
        self.party_with(&self.current)
    }

    /// The public keys of each pair, newest first.
    pub fn parties(&self) -> impl Iterator<Item = Party> {
        let pairs = std::iter::once(&self.current).chain(&self.earlier);
        pairs.map(|pair| self.party_with(pair))
    }

    fn party_with(&self, pair: &KeyPair) -> Party {
        Party {
            id: self.id,
            signing: crypto::signing_public(&pair.signing),
            opening: crypto::opening_public(&pair.opening),
        }
    }

    /// The pair, current or earlier, that a record names.
    pub fn pair(&self, signing: &SigningPublic, opening: &OpeningPublic) -> Result<&KeyPair> {
        let pair = std::iter::once(&self.current)
            .chain(&self.earlier)
            .find(|pair| {
                crypto::signing_public(&pair.signing) == *signing
                    && crypto::opening_public(&pair.opening) == *opening
            });
        ensure(pair.is_some(), Error::DidNotOpen, "no matching keys")?;
        pair.ok_or(Error::DidNotOpen)
    }
}

/// The two public keys of a recovery code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeKeys {
    pub opening: OpeningPublic,
    pub proving: SigningPublic,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub public: OpeningPublic,
    pub delivery: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Home {
    pub vault: VaultId,
    pub section: SectionId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityRecord {
    pub id: IdentityId,
    pub previous: Option<Hash>,
    pub signing: SigningPublic,
    pub opening: OpeningPublic,
    pub code: CodeKeys,
    pub recovery_box: Hash,
    pub keyring: Hash,
    /// In increasing order of the public key.
    pub devices: Vec<Device>,
    pub home: Home,
    pub device_receipt: Option<Hash>,
}

impl IdentityRecord {
    pub fn party(&self) -> Party {
        Party {
            id: self.id,
            signing: self.signing,
            opening: self.opening,
        }
    }

    pub fn has_keys_of(&self, other: &Self) -> bool {
        self.signing == other.signing && self.opening == other.opening
    }

    /// Requires the keyring that this record names.
    pub fn check_keyring(&self, ring: &Keyring) -> Result<()> {
        need(ring.commitment()? == self.keyring, "keyring commitment")?;
        need(ring.id == self.id, "keyring of another person")?;
        need(ring.party() == self.party(), "keyring keys")
    }
}

impl Record for IdentityRecord {
    const LABEL: SignLabel = SignLabel::Person;
    const POSITIONS: usize = 10;

    fn read(record: &mut Decoder<'_>) -> Result<Self> {
        let found = Self {
            id: hash(record)?,
            previous: optional(record, hash)?,
            signing: fixed(record)?,
            opening: fixed(record)?,
            code: {
                array(record, 2)?;
                CodeKeys {
                    opening: fixed(record)?,
                    proving: fixed(record)?,
                }
            },
            recovery_box: hash(record)?,
            keyring: hash(record)?,
            devices: list(record, |device| {
                array(device, 2)?;
                Ok(Device {
                    public: fixed(device)?,
                    delivery: hash(device)?,
                })
            })?,
            home: {
                array(record, 2)?;
                Home {
                    vault: hash(record)?,
                    section: hash(record)?,
                }
            },
            device_receipt: optional(record, hash)?,
        };
        need(
            found.devices.is_sorted_by(|a, b| a.public < b.public),
            "devices",
        )?;
        need(found.devices.len() <= MAX_DEVICES, "too many devices")?;
        Ok(found)
    }

    fn write(&self, record: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        record.bytes(&self.id.0)?;
        write_optional(record, self.previous.as_ref().map(Hash::bytes))?;
        record.bytes(&self.signing)?;
        record.bytes(&self.opening)?;
        record.array(2)?;
        record.bytes(&self.code.opening)?;
        record.bytes(&self.code.proving)?;
        record.bytes(&self.recovery_box.0)?;
        record.bytes(&self.keyring.0)?;
        write_list(record, &self.devices, |record, device| {
            record.array(2)?;
            record.bytes(&device.public)?;
            record.bytes(&device.delivery.0)
        })?;
        record.array(2)?;
        record.bytes(&self.home.vault.0)?;
        record.bytes(&self.home.section.0)?;
        write_optional(record, self.device_receipt.as_ref().map(Hash::bytes))
    }
}

const FINDER: usize = 16;
/// 26 letters, a space and 52 letters.
const PRINTED: usize = 79;

/// A printed code. Its first half only finds the record.
pub struct RecoveryCode {
    pub finder: [u8; FINDER],
    pub secret: Key,
}

impl RecoveryCode {
    pub fn new(id: &IdentityId, secret: Key) -> Self {
        let [finder @ .., _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] = id.0;
        Self { finder, secret }
    }

    /// True if this code belongs to the identity and these are its keys.
    pub fn is_present(&self, id: &IdentityId, keys: &CodeKeys) -> bool {
        id.0.starts_with(&self.finder) && self.keys() == *keys
    }

    pub fn parse(text: &str) -> Result<Self> {
        let invalid = Error::InvalidInput;
        let (finder, secret) = text.split_once(' ').ok_or(invalid)?;
        let finder = base32::decode(finder).ok_or(invalid)?;
        let secret = base32::decode(secret).ok_or(invalid)?;
        Ok(Self {
            finder: finder.bytes().try_into().map_err(|_| invalid)?,
            secret: Key::from_slice(secret.bytes()).map_err(|_| invalid)?,
        })
    }

    pub fn print(&self) -> SecretText {
        let mut text = String::with_capacity(PRINTED);
        base32::encode(&self.finder, &mut text);
        text.push(' ');
        base32::encode(self.secret.bytes(), &mut text);
        SecretText::new(text)
    }

    pub fn keys(&self) -> CodeKeys {
        CodeKeys {
            opening: crypto::opening_public(&self.opening_seed()),
            proving: crypto::signing_public(&self.proving_seed()),
        }
    }

    fn opening_seed(&self) -> Key {
        crypto::derive(self.secret.bytes(), b"KPV2 code open")
    }

    /// The seed that signs a kit proof.
    pub fn proving_seed(&self) -> Key {
        crypto::derive(self.secret.bytes(), b"KPV2 code prove")
    }
}

mod base32 {
    use crate::crypto::SecretBytes;
    use zeroize::Zeroizing;

    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    pub fn encode(bytes: &[u8], text: &mut String) {
        let bit = |at: usize| {
            let byte = bytes.get(at / 8).copied().unwrap_or(0);
            usize::from(byte & (128 >> (at % 8)) != 0)
        };
        for start in (0..bytes.len().saturating_mul(8)).step_by(5) {
            let index = (start..start.saturating_add(5)).fold(0, |value, at| value << 1 | bit(at));
            text.extend(ALPHABET.get(index).map(|&letter| char::from(letter)));
        }
    }

    /// Accepts any case. Refuses another letter, a wrong length and nonzero unused bits.
    pub fn decode(text: &str) -> Option<SecretBytes> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(text.len()));
        let (mut value, mut bits) = (0_u32, 0_u32);
        for letter in text.bytes() {
            let letter = letter.to_ascii_uppercase();
            let index = ALPHABET.iter().position(|&known| known == letter)?;
            value = value << 5 | u32::try_from(index).ok()?;
            bits = bits.checked_add(5)?;
            if let Some(left) = bits.checked_sub(8) {
                bytes.push((value >> left) as u8);
                value &= (1_u32 << left).checked_sub(1)?;
                bits = left;
            }
        }
        let bytes = SecretBytes::new(std::mem::take(&mut *bytes));
        (bits < 5 && value == 0).then_some(bytes)
    }
}

pub fn seal_recovery_box(code: &CodeKeys, ring: &Keyring) -> Result<Vec<u8>> {
    let plain = pad(ring.encode()?.bytes())?;
    wrap(
        &code.opening,
        LockLabel::Recovery,
        &ring.id.0,
        plain.bytes(),
    )
}

/// Requires the present code of this identity. Another one names another person or other keys.
pub fn open_recovery_box(
    code: &RecoveryCode,
    id: &IdentityId,
    present: &CodeKeys,
    sealed: &[u8],
) -> Result<Keyring> {
    let is_present = code.is_present(id, present);
    ensure(is_present, Error::DidNotOpen, "incorrect or replaced code")?;
    let plain = unwrap(&code.opening_seed(), LockLabel::Recovery, &id.0, sealed)?;
    Keyring::decode(unpad(plain.bytes())?)
}

/// Wraps an unlock box for one device.
pub fn seal_delivery(
    device: &OpeningPublic,
    id: &IdentityId,
    unlock_box: &[u8],
) -> Result<Vec<u8>> {
    wrap(device, LockLabel::Device, &id.0, unlock_box)
}

pub fn open_delivery(device: &Key, id: &IdentityId, delivery: &[u8]) -> Result<SecretBytes> {
    unwrap(device, LockLabel::Device, &id.0, delivery)
}

/// Shows one service that a person has the code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KitProof {
    pub id: IdentityId,
    pub service: String,
    pub purpose: String,
    pub challenge: [u8; 32],
}

impl Record for KitProof {
    const LABEL: SignLabel = SignLabel::Kit;
    const POSITIONS: usize = 4;

    fn read(proof: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            id: hash(proof)?,
            service: proof.text()?.to_owned(),
            purpose: proof.text()?.to_owned(),
            challenge: fixed(proof)?,
        })
    }

    fn write(&self, proof: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        proof.bytes(&self.id.0)?;
        proof.text(&self.service)?;
        proof.text(&self.purpose)?;
        proof.bytes(&self.challenge)
    }
}
