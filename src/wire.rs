//! Bytes that every record shares: CBOR, padding, locks, wraps and signatures.
use crate::contract::{Error, Hash, MAX_BLOCK, Place, Result, ensure, need};
use crate::crypto::{
    self, CIPHERTEXT, Key, NONCE, OPENING_PUBLIC, SIGNATURE, SecretBytes, TAG, sha256,
};
use keypaste_cbor::{Decoder, Encoder};

#[cfg(test)]
mod tests;
mod unlock_box;

pub use unlock_box::{Factors, UnlockBox, seal_unlock_box};

const DAMAGED: Error = Error::Damaged(Place::Input);
const MARK: usize = 32;
/// The least length of a lock.
const LOCKED: usize = MARK + NONCE + TAG;
const WRAP_METHOD: u8 = 1;
/// The least length of a wrap.
pub const LEAST_WRAP: usize = 1 + CIPHERTEXT + LOCKED;

#[derive(Clone, Copy, Debug)]
pub enum LockLabel {
    Unlock,
    Recovery,
    Device,
    Offer,
    Accept,
    Organization,
    Section,
    Current,
    History,
}

impl LockLabel {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Unlock => b"unlock",
            Self::Recovery => b"recovery",
            Self::Device => b"device",
            Self::Offer => b"offer",
            Self::Accept => b"accept",
            Self::Organization => b"organization",
            Self::Section => b"section",
            Self::Current => b"current",
            Self::History => b"history",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum SignLabel {
    Person,
    Owner,
    Access,
    Save,
    Vote,
    Kit,
    Offer,
    Accept,
    Confirm,
    Blocks,
}

impl SignLabel {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Person => b"person",
            Self::Owner => b"owner",
            Self::Access => b"access",
            Self::Save => b"save",
            Self::Vote => b"vote",
            Self::Kit => b"kit",
            Self::Offer => b"offer",
            Self::Accept => b"accept",
            Self::Confirm => b"confirm",
            Self::Blocks => b"blocks",
        }
    }
}

impl From<keypaste_cbor::Error> for Error {
    fn from(_: keypaste_cbor::Error) -> Self {
        DAMAGED
    }
}

/// Encodes one value. The writer runs twice, first to measure, so no secret is copied.
pub fn encode(write: impl Fn(&mut Encoder<'_>) -> keypaste_cbor::Result<()>) -> Result<Vec<u8>> {
    encode_secret(write).map(SecretBytes::into_public)
}

/// As `encode`. The bytes are wiped also after an error.
pub fn encode_secret(
    write: impl Fn(&mut Encoder<'_>) -> keypaste_cbor::Result<()>,
) -> Result<SecretBytes> {
    let run = |mut encoder: Encoder<'_>| {
        write(&mut encoder)?;
        encoder.finish()
    };
    let size = run(Encoder::sizing()).map_err(|_| Error::InvalidInput)?;
    SecretBytes::filled(size, |bytes| {
        let written = run(Encoder::new(bytes));
        written.map(|_| ()).map_err(|_| Error::InvalidInput)
    })
}

/// Decodes one value that uses all the bytes.
pub fn decode<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
) -> Result<T> {
    let mut decoder = Decoder::new(bytes);
    let value = read(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

/// Reads a byte string of fixed length.
pub fn fixed<const N: usize>(decoder: &mut Decoder<'_>) -> Result<[u8; N]> {
    decoder.bytes()?.try_into().map_err(|_| DAMAGED)
}

pub fn hash(decoder: &mut Decoder<'_>) -> Result<Hash> {
    fixed(decoder).map(Hash)
}

pub fn flag(decoder: &mut Decoder<'_>) -> Result<bool> {
    Ok(decoder.boolean()?)
}

/// Reads a value or null.
pub fn optional<'a, T>(
    decoder: &mut Decoder<'a>,
    read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
) -> Result<Option<T>> {
    if decoder.is_null() {
        decoder.null()?;
        return Ok(None);
    }
    read(decoder).map(Some)
}

/// Reads an array of any length.
pub fn list<'a, T>(
    decoder: &mut Decoder<'a>,
    mut read: impl FnMut(&mut Decoder<'a>) -> Result<T>,
) -> Result<Vec<T>> {
    let count = decoder.array()?;
    (0..count).map(|_| read(decoder)).collect()
}

pub fn write_optional(
    encoder: &mut Encoder<'_>,
    bytes: Option<&[u8]>,
) -> keypaste_cbor::Result<()> {
    match bytes {
        Some(bytes) => encoder.bytes(bytes),
        None => encoder.null(),
    }
}

/// Writes an array with one value for each element.
pub fn write_list<T>(
    encoder: &mut Encoder<'_>,
    values: &[T],
    mut write: impl FnMut(&mut Encoder<'_>, &T) -> keypaste_cbor::Result<()>,
) -> keypaste_cbor::Result<()> {
    encoder.array(values.len())?;
    values.iter().try_for_each(|value| write(encoder, value))
}

/// Requires an array of exactly this length.
pub fn array(decoder: &mut Decoder<'_>, length: usize) -> Result<()> {
    if decoder.array()? == length {
        Ok(())
    } else {
        Err(DAMAGED)
    }
}

fn length(bytes: &[u8]) -> Result<[u8; 4]> {
    let length = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
    Ok(length.to_be_bytes())
}

fn padded(length: usize) -> Option<usize> {
    let whole = length.checked_add(4)?;
    whole.checked_next_multiple_of(if whole <= 16_384 { 256 } else { 4_096 })
}

pub fn pad(plain: &[u8]) -> Result<SecretBytes> {
    let size = padded(plain.len()).ok_or(Error::TooLarge)?;
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(&length(plain)?);
    bytes.extend_from_slice(plain);
    bytes.resize(size, 0);
    Ok(SecretBytes::new(bytes))
}

pub fn unpad(bytes: &[u8]) -> Result<&[u8]> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or(DAMAGED)?;
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| DAMAGED)?;
    let (plain, zeros) = rest.split_at_checked(length).ok_or(DAMAGED)?;
    if padded(length) != Some(bytes.len()) || zeros.iter().any(|&byte| byte != 0) {
        return Err(DAMAGED);
    }
    Ok(plain)
}

fn mark(key: &Key, label: LockLabel, context: &[u8], nonce: &[u8; NONCE]) -> Result<[u8; MARK]> {
    let check = crypto::derive(key.bytes(), &[b"KPV2 check ", label.bytes()].concat());
    let length = length(context)?;
    Ok(sha256(&[b"KPV2 mark", check.bytes(), &length, context, nonce]).0)
}

fn lock_key(key: &Key, label: LockLabel) -> Key {
    crypto::derive(key.bytes(), &[b"KPV2 lock ", label.bytes()].concat())
}

pub fn lock(key: &Key, label: LockLabel, context: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = crypto::random();
    let mark = mark(key, label, context, &nonce)?;
    let cipher = crypto::encrypt(&lock_key(key, label), &nonce, context, plain);
    Ok([mark.as_slice(), &nonce, &cipher].concat())
}

/// A wrong key, label or context did not open. Anything else that was changed is damaged.
pub fn unlock(key: &Key, label: LockLabel, context: &[u8], locked: &[u8]) -> Result<SecretBytes> {
    if !(LOCKED..=MAX_BLOCK).contains(&locked.len()) {
        return Err(DAMAGED);
    }
    let (stored, rest) = locked.split_first_chunk::<MARK>().ok_or(DAMAGED)?;
    let (nonce, cipher) = rest.split_first_chunk::<NONCE>().ok_or(DAMAGED)?;
    if !crypto::same(stored, &mark(key, label, context, nonce)?) {
        return Err(Error::DidNotOpen);
    }
    crypto::decrypt(&lock_key(key, label), nonce, context, cipher)
}

fn wrap_context(context: &[u8], public: &[u8; OPENING_PUBLIC]) -> Vec<u8> {
    [&[WRAP_METHOD], context, &sha256(&[public]).0].concat()
}

pub fn wrap(
    public: &[u8; OPENING_PUBLIC],
    label: LockLabel,
    context: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>> {
    let (ciphertext, shared) = crypto::encapsulate(public)?;
    let locked = lock(&shared, label, &wrap_context(context, public), plain)?;
    Ok([&[WRAP_METHOD], ciphertext.as_slice(), &locked].concat())
}

pub fn unwrap(seed: &Key, label: LockLabel, context: &[u8], wrapped: &[u8]) -> Result<SecretBytes> {
    let (&method, rest) = wrapped.split_first().ok_or(DAMAGED)?;
    match method {
        0 => return Err(DAMAGED),
        WRAP_METHOD => {}
        _ => return Err(Error::NeedsNewerApp),
    }
    let (ciphertext, locked) = rest.split_first_chunk::<CIPHERTEXT>().ok_or(DAMAGED)?;
    let (shared, public) = crypto::decapsulate(seed, ciphertext)?;
    unlock(&shared, label, &wrap_context(context, &public), locked)
}

fn message(label: SignLabel, data: &[u8]) -> Result<Vec<u8>> {
    let label = label.bytes();
    let hash = sha256(&[data]);
    Ok([b"KPV2 sign ".as_slice(), &length(label)?, label, &hash.0].concat())
}

/// Signs one encoded value and returns the seal.
pub fn sign(seed: &Key, label: SignLabel, data: &[u8]) -> Result<Vec<u8>> {
    let (public, signature) = crypto::sign(seed, &message(label, data)?);
    encode(|seal| {
        seal.array(3)?;
        seal.bytes(data)?;
        seal.bytes(&public)?;
        seal.bytes(&signature)
    })
}

/// A seal whose signature passed. Its data is not yet decoded.
pub struct Seal<'a> {
    pub data: &'a [u8],
    pub signer: [u8; 32],
    /// A later signature method has more parts. Only its first signature is checked.
    pub newer: bool,
}

/// Checks a seal and refuses a later signature method.
pub fn open_seal(seal: &[u8], label: SignLabel) -> Result<Seal<'_>> {
    let seal = open_any_seal(seal, label)?;
    ensure(!seal.newer, Error::NeedsNewerApp, "signature method")?;
    Ok(seal)
}

pub fn open_any_seal(seal: &[u8], label: SignLabel) -> Result<Seal<'_>> {
    decode(seal, |seal| {
        let parts = seal.array()?;
        let data = seal.bytes()?;
        let signer = fixed(seal)?;
        let signature = fixed::<SIGNATURE>(seal)?;
        for _ in 3..parts {
            seal.skip()?;
        }
        need(
            crypto::verify(&signer, &message(label, data)?, &signature),
            "signature",
        )?;
        Ok(Seal {
            data,
            signer,
            newer: parts > 3,
        })
    })
}
