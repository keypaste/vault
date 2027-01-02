//! Invitations. An offer and an answer carry two signatures each: of a party and of the secret.
use super::{OpeningPublic, Record, SigningPublic, encode_record, open};
use crate::contract::{Error, Hash, Result, SectionId, VaultId, ensure};
use crate::crypto::{CIPHERTEXT, Key, sha256};
use crate::wire::{
    self, LockLabel, SignLabel, array, decode, encode, fixed, flag, hash, unwrap, wrap,
};
use keypaste_cbor::{Decoder, Encoder};

/// A wrap of a 32-byte challenge.
const WRAPPED: usize = 1 + CIPHERTEXT + 72 + 32;
const UNPROVEN: Error = Error::InvitationNotProven;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Member = 0,
    Device = 1,
    Owner = 2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Target {
    IdentityRecord(Hash),
    /// A new device of the issuer. It has no record of its own.
    Device {
        signing: SigningPublic,
        opening: Box<OpeningPublic>,
    },
}

/// What an invitation offers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Terms {
    pub purpose: Purpose,
    pub vault: VaultId,
    pub section: SectionId,
    pub issuer: Hash,
    pub target: Target,
    /// The number of a role, or 0 for a device.
    pub role: u64,
    pub history: bool,
    pub expiry: u64,
}

impl Terms {
    fn read(terms: &mut Decoder<'_>) -> Result<Self> {
        array(terms, 8)?;
        let purpose = match terms.uint()? {
            0 => Purpose::Member,
            1 => Purpose::Device,
            2 => Purpose::Owner,
            _ => return Err(UNPROVEN),
        };
        Ok(Self {
            purpose,
            vault: hash(terms)?,
            section: hash(terms)?,
            issuer: hash(terms)?,
            target: if purpose == Purpose::Device {
                array(terms, 2)?;
                Target::Device {
                    signing: fixed(terms)?,
                    opening: Box::new(fixed(terms)?),
                }
            } else {
                Target::IdentityRecord(hash(terms)?)
            },
            role: terms.uint()?,
            history: flag(terms)?,
            expiry: terms.uint()?,
        })
    }

    fn write(&self, terms: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        terms.array(8)?;
        terms.uint(self.purpose as u64)?;
        terms.bytes(&self.vault.0)?;
        terms.bytes(&self.section.0)?;
        terms.bytes(&self.issuer.0)?;
        match &self.target {
            Target::IdentityRecord(record) => terms.bytes(&record.0)?,
            Target::Device { signing, opening } => {
                terms.array(2)?;
                terms.bytes(signing)?;
                terms.bytes(opening.as_slice())?;
            }
        }
        terms.uint(self.role)?;
        terms.boolean(self.history)?;
        terms.uint(self.expiry)
    }

    fn context(&self) -> Result<Hash> {
        Ok(sha256(&[&encode(|terms| self.write(terms))?]))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Offer {
    pub terms: Terms,
    /// The hash of the challenge.
    pub check: Hash,
    pub wrapped: [u8; WRAPPED],
}

impl Record for Offer {
    const LABEL: SignLabel = SignLabel::Offer;
    const POSITIONS: usize = 3;

    fn read(offer: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            terms: Terms::read(offer)?,
            check: hash(offer)?,
            wrapped: fixed(offer)?,
        })
    }

    fn write(&self, offer: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        self.terms.write(offer)?;
        offer.bytes(&self.check.0)?;
        offer.bytes(&self.wrapped)
    }
}

/// What the target sends back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
    pub offer: Hash,
    /// The challenge that the offer wrapped.
    pub challenge: [u8; 32],
    pub check: Hash,
    pub wrapped: [u8; WRAPPED],
}

impl Record for Answer {
    const LABEL: SignLabel = SignLabel::Accept;
    const POSITIONS: usize = 4;

    fn read(answer: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            offer: hash(answer)?,
            challenge: fixed(answer)?,
            check: hash(answer)?,
            wrapped: fixed(answer)?,
        })
    }

    fn write(&self, answer: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        answer.bytes(&self.offer.0)?;
        answer.bytes(&self.challenge)?;
        answer.bytes(&self.check.0)?;
        answer.bytes(&self.wrapped)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Confirmation {
    pub offer: Hash,
    pub answer: Hash,
    /// The challenge that the answer wrapped.
    pub challenge: [u8; 32],
    pub time: u64,
}

impl Record for Confirmation {
    const LABEL: SignLabel = SignLabel::Confirm;
    const POSITIONS: usize = 4;

    fn read(confirmation: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            offer: hash(confirmation)?,
            answer: hash(confirmation)?,
            challenge: fixed(confirmation)?,
            time: confirmation.uint()?,
        })
    }

    fn write(&self, confirmation: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        confirmation.bytes(&self.offer.0)?;
        confirmation.bytes(&self.answer.0)?;
        confirmation.bytes(&self.challenge)?;
        confirmation.uint(self.time)
    }
}

/// Signs a part of the exchange for a party, and that signature with the secret.
pub fn seal_double<T: Record>(seed: &Key, secret: &Key, part: &T) -> Result<Vec<u8>> {
    let first = wire::sign(seed, T::LABEL, &encode_record(part)?)?;
    let witness = encode(|witness| {
        witness.array(1)?;
        witness.bytes(&sha256(&[&first]).0)
    })?;
    let second = wire::sign(secret, T::LABEL, &witness)?;
    encode(|double| {
        double.array(2)?;
        double.bytes(&first)?;
        double.bytes(&second)
    })
}

/// A part of the exchange whose two signatures passed.
#[derive(Debug)]
pub struct Double<T> {
    pub part: T,
    pub signer: SigningPublic,
    /// The public key of the secret.
    pub proof_key: SigningPublic,
}

pub fn open_double<T: Record>(double: &[u8]) -> Result<Double<T>> {
    let (first, second) = decode(double, |double| {
        array(double, 2)?;
        Ok((double.bytes()?, double.bytes()?))
    })?;
    let part = open::<T>(first)?;
    let witness = wire::open_seal(second, T::LABEL)?;
    let named = decode(witness.data, |witness| {
        array(witness, 1)?;
        hash(witness)
    })?;
    proven(named == sha256(&[first]), "proof of another part")?;
    Ok(Double {
        part: part.body,
        signer: part.signer,
        proof_key: witness.signer,
    })
}

fn proven(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, UNPROVEN, reason)
}

/// A complete exchange. The signers still have to match the parties that the terms name.
#[derive(Debug)]
pub struct Receipt {
    pub terms: Terms,
    pub issuer: SigningPublic,
    pub target: SigningPublic,
    /// The public key of the secret. It occurs in only one receipt.
    pub proof_key: SigningPublic,
}

impl Receipt {
    pub fn open(receipt: &[u8]) -> Result<Self> {
        let (package, proof, confirmation) = decode(receipt, |parts| {
            array(parts, 3)?;
            Ok((parts.bytes()?, parts.bytes()?, parts.bytes()?))
        })?;
        let offer = open_double::<Offer>(package)?;
        let answer = open_double::<Answer>(proof)?;
        let offer_hash = sha256(&[package]);
        proven(answer.part.offer == offer_hash, "answer to another offer")?;
        let challenge = sha256(&[&answer.part.challenge]);
        proven(challenge == offer.part.check, "offer answer")?;
        proven(answer.proof_key == offer.proof_key, "proof secret")?;
        let last = open::<Confirmation>(confirmation)?;
        let named = &last.body;
        proven(named.offer == offer_hash, "confirmation of another offer")?;
        proven(
            named.answer == sha256(&[proof]),
            "confirmation of another answer",
        )?;
        let challenge = sha256(&[&named.challenge]);
        proven(challenge == answer.part.check, "confirmation answer")?;
        proven(last.signer == offer.signer, "confirmation signer")?;
        let terms = offer.part.terms;
        ensure(
            named.time < terms.expiry,
            Error::InvitationExpiredOrUsed,
            "confirmed after expiry",
        )?;
        Ok(Self {
            terms,
            issuer: offer.signer,
            target: answer.signer,
            proof_key: offer.proof_key,
        })
    }
}

pub fn seal_receipt(package: &[u8], proof: &[u8], confirmation: &[u8]) -> Result<Vec<u8>> {
    encode(|receipt| {
        receipt.array(3)?;
        receipt.bytes(package)?;
        receipt.bytes(proof)?;
        receipt.bytes(confirmation)
    })
}

fn seal_challenge(
    opening: &OpeningPublic,
    label: LockLabel,
    context: &Hash,
    challenge: &[u8; 32],
) -> Result<[u8; WRAPPED]> {
    wrap(opening, label, &context.0, challenge)?
        .try_into()
        .map_err(|_| Error::InvalidInput)
}

fn open_challenge(
    seed: &Key,
    label: LockLabel,
    context: &Hash,
    wrapped: &[u8; WRAPPED],
) -> Result<[u8; 32]> {
    let challenge = unwrap(seed, label, &context.0, wrapped)?;
    challenge.bytes().try_into().map_err(|_| UNPROVEN)
}

/// Wraps the challenge of an offer for its target.
pub fn seal_offer_challenge(
    target: &OpeningPublic,
    terms: &Terms,
    challenge: &[u8; 32],
) -> Result<[u8; WRAPPED]> {
    seal_challenge(target, LockLabel::Offer, &terms.context()?, challenge)
}

pub fn open_offer_challenge(target: &Key, offer: &Offer) -> Result<[u8; 32]> {
    open_challenge(
        target,
        LockLabel::Offer,
        &offer.terms.context()?,
        &offer.wrapped,
    )
}

/// Wraps the challenge of an answer for the issuer. `offer` is the hash of the package.
pub fn seal_answer_challenge(
    issuer: &OpeningPublic,
    offer: &Hash,
    challenge: &[u8; 32],
) -> Result<[u8; WRAPPED]> {
    seal_challenge(issuer, LockLabel::Accept, offer, challenge)
}

pub fn open_answer_challenge(issuer: &Key, answer: &Answer) -> Result<[u8; 32]> {
    open_challenge(issuer, LockLabel::Accept, &answer.offer, &answer.wrapped)
}
