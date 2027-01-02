//! Signed records. Each type is one structure of the format, without the rules between records.
use crate::contract::{Error, Result, ensure, need};
use crate::crypto::Key;
use crate::wire::{self, SignLabel, decode, encode};
use keypaste_cbor::{Decoder, Encoder};

mod access;
mod identity;
mod invitation;
mod owner;
mod save;
#[cfg(test)]
mod tests;

pub use access::{AccessList, MemberRow, Role, SectionKeys, open_copy, seal_copy};
pub use identity::{
    CodeKeys, Device, Home, IdentityRecord, KeyPair, Keyring, KitProof, Party, RecoveryCode,
    identity_id, open_delivery, open_recovery_box, seal_delivery, seal_recovery_box,
};
pub use invitation::{
    Answer, Confirmation, Double, Offer, Purpose, Receipt, Target, Terms, open_answer_challenge,
    open_double, open_offer_challenge, seal_answer_challenge, seal_double, seal_offer_challenge,
    seal_receipt,
};
pub use owner::{
    OwnerRecord, OwnerRow, Roster, Vote, encode_votes, open_key_copy, seal_key_copy, valid_votes,
};
pub use save::{BlockList, Save};

pub type SigningPublic = [u8; 32];
pub type OpeningPublic = [u8; crate::crypto::OPENING_PUBLIC];

/// A signed array. The number of its positions is its version.
pub trait Record: Sized {
    const LABEL: SignLabel;
    const POSITIONS: usize;
    /// Reads the positions after the array head.
    fn read(positions: &mut Decoder<'_>) -> Result<Self>;
    fn write(&self, positions: &mut Encoder<'_>) -> keypaste_cbor::Result<()>;
}

#[derive(Clone, Debug)]
pub struct Signed<T> {
    pub body: T,
    pub signer: SigningPublic,
}

pub fn seal<T: Record>(seed: &Key, record: &T) -> Result<Vec<u8>> {
    wire::sign(seed, T::LABEL, &encode_record(record)?)
}

fn encode_record<T: Record>(record: &T) -> Result<Vec<u8>> {
    encode(|positions| {
        positions.array(T::POSITIONS)?;
        record.write(positions)
    })
}

/// Opens a record of exactly this version.
pub fn open<T: Record>(seal: &[u8]) -> Result<Signed<T>> {
    let (record, newer) = open_known(seal)?;
    ensure(!newer, Error::NeedsNewerApp, "newer record")?;
    record
}

/// Reads the known positions of a record. The flag says that a newer app wrote it.
///
/// A newer record can have known positions that this app cannot read.
pub fn open_known<T: Record>(seal: &[u8]) -> Result<(Result<Signed<T>>, bool)> {
    let seal = wire::open_any_seal(seal, T::LABEL)?;
    let longer = decode(seal.data, |positions| {
        let count = positions.array()?;
        need(count >= T::POSITIONS, "signed fields")?;
        for _ in 0..count {
            positions.skip()?;
        }
        Ok(count > T::POSITIONS)
    })?;
    let body = decode(seal.data, |positions| {
        let count = positions.array()?;
        let record = T::read(positions)?;
        for _ in T::POSITIONS..count {
            positions.skip()?;
        }
        Ok(record)
    });
    let signer = seal.signer;
    Ok((
        body.map(|body| Signed { body, signer }),
        longer || seal.newer,
    ))
}
