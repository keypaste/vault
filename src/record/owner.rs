//! Owner records, votes and the owners' copies of the organization's keys.
use super::{Keyring, OpeningPublic, Record, SigningPublic, open};
use crate::contract::{Hash, IdentityId, Result, need};
use crate::crypto::Key;
use crate::wire::{
    LockLabel, SignLabel, array, decode, encode, fixed, hash, list, optional, pad, unpad, unwrap,
    wrap, write_list, write_optional,
};
use keypaste_cbor::{Decoder, Encoder};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerRow {
    pub identity_record: Hash,
    pub key_copy: Hash,
}

/// The individual owners of an organization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Roster {
    pub owners: Vec<OwnerRow>,
    /// How many owners must sign a change.
    pub count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerRecord {
    pub previous: Option<Hash>,
    pub salt: [u8; 32],
    pub id: IdentityId,
    pub signing: SigningPublic,
    pub opening: OpeningPublic,
    /// `None` for a private vault.
    pub roster: Option<Roster>,
    pub receipt: Option<Hash>,
}

impl Record for OwnerRecord {
    const LABEL: SignLabel = SignLabel::Owner;
    const POSITIONS: usize = 9;

    fn read(record: &mut Decoder<'_>) -> Result<Self> {
        let previous = optional(record, hash)?;
        let salt = fixed(record)?;
        let kind = record.uint()?;
        need(kind <= 1, "owner kind")?;
        let (id, signing, opening) = (hash(record)?, fixed(record)?, fixed(record)?);
        let owners = list(record, |row| {
            array(row, 2)?;
            Ok(OwnerRow {
                identity_record: hash(row)?,
                key_copy: hash(row)?,
            })
        })?;
        let count = optional(record, |count| Ok(count.uint()?))?;
        need(
            count.is_some() == (kind == 1) && (kind == 1 || owners.is_empty()),
            "owner record",
        )?;
        Ok(Self {
            previous,
            salt,
            id,
            signing,
            opening,
            roster: count.map(|count| Roster { owners, count }),
            receipt: optional(record, hash)?,
        })
    }

    fn write(&self, record: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        write_optional(record, self.previous.as_ref().map(Hash::bytes))?;
        record.bytes(&self.salt)?;
        record.uint(self.roster.is_some().into())?;
        record.bytes(&self.id.0)?;
        record.bytes(&self.signing)?;
        record.bytes(&self.opening)?;
        let owners = self
            .roster
            .as_ref()
            .map_or(&[][..], |roster| &roster.owners);
        write_list(record, owners, |record, row| {
            record.array(2)?;
            record.bytes(&row.identity_record.0)?;
            record.bytes(&row.key_copy.0)
        })?;
        match &self.roster {
            Some(roster) => record.uint(roster.count)?,
            None => record.null()?,
        }
        write_optional(record, self.receipt.as_ref().map(Hash::bytes))
    }
}

/// An owner agrees to one owner record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vote(pub Hash);

impl Record for Vote {
    const LABEL: SignLabel = SignLabel::Vote;
    const POSITIONS: usize = 1;

    fn read(vote: &mut Decoder<'_>) -> Result<Self> {
        hash(vote).map(Self)
    }

    fn write(&self, vote: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        vote.bytes(&self.0.0)
    }
}

/// Encodes sealed votes, which the caller sorts by signing key.
pub fn encode_votes(votes: &[Vec<u8>]) -> Result<Vec<u8>> {
    encode(|list| write_list(list, votes, |list, vote| list.bytes(vote)))
}

/// The valid votes for this record by their signing key. Anything else beside it is ignored.
pub fn valid_votes(votes: &[u8], record: &Hash) -> BTreeMap<SigningPublic, Vec<u8>> {
    let votes = decode(votes, |votes| {
        list(votes, |vote| Ok(vote.bytes()?.to_vec()))
    });
    let signed = votes.unwrap_or_default().into_iter().filter_map(|vote| {
        let found = open::<Vote>(&vote).ok()?;
        (found.body.0 == *record).then_some((found.signer, vote))
    });
    signed.collect()
}

fn copy_context(organization: &IdentityId, owner: &IdentityId) -> Vec<u8> {
    [organization.0, owner.0].concat()
}

/// Locks the organization's keyring for one owner.
pub fn seal_key_copy(
    opening: &OpeningPublic,
    owner: &IdentityId,
    ring: &Keyring,
) -> Result<Vec<u8>> {
    let plain = pad(ring.encode()?.bytes())?;
    wrap(
        opening,
        LockLabel::Organization,
        &copy_context(&ring.id, owner),
        plain.bytes(),
    )
}

pub fn open_key_copy(
    seed: &Key,
    organization: &IdentityId,
    owner: &IdentityId,
    copy: &[u8],
) -> Result<Keyring> {
    let context = copy_context(organization, owner);
    let plain = unwrap(seed, LockLabel::Organization, &context, copy)?;
    Keyring::decode(unpad(plain.bytes())?)
}
