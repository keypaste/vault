//! Access lists and the locked copies of the section keys.
use super::{OpeningPublic, Record};
use crate::contract::{
    Error, Hash, IdentityId, MAX_HISTORY_LIMIT, MAX_MEMBERS, Result, VaultId, ensure, need, refusal,
};
use crate::crypto::{Key, SecretBytes};
use crate::wire::{
    LockLabel, SignLabel, array, fixed, flag, hash, list, optional, unwrap, wrap, write_list,
    write_optional,
};
use keypaste_cbor::{Decoder, Encoder};

const COPY: usize = 1_225;
const COPY_WITH_HISTORY: usize = 1_257;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Reader = 1,
    Editor = 2,
    Manager = 3,
}

impl Role {
    pub fn from_number(role: u64) -> Option<Self> {
        match role {
            1 => Some(Self::Reader),
            2 => Some(Self::Editor),
            3 => Some(Self::Manager),
            _ => None,
        }
    }

    fn read(role: &mut Decoder<'_>) -> Result<Self> {
        Self::from_number(role.uint()?).ok_or_else(|| refusal("role"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberRow {
    pub identity_record: Hash,
    pub role: Role,
    pub history: bool,
    /// The address of the locked copy.
    pub copy: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessList {
    pub vault: VaultId,
    pub owner_record: Hash,
    pub previous_list: Option<Hash>,
    pub previous_save: Option<Hash>,
    pub salt: [u8; 32],
    pub owner_copy: Vec<u8>,
    pub members: Vec<MemberRow>,
    /// A member receipt, or in home a new identity record.
    pub receipt: Option<Hash>,
    pub is_first_section: bool,
    /// The save used to go back.
    pub source: Option<Hash>,
    pub history_limit: u64,
}

impl Record for AccessList {
    const LABEL: SignLabel = SignLabel::Access;
    const POSITIONS: usize = 11;

    fn read(record: &mut Decoder<'_>) -> Result<Self> {
        let found = Self {
            vault: hash(record)?,
            owner_record: hash(record)?,
            previous_list: optional(record, hash)?,
            previous_save: optional(record, hash)?,
            salt: fixed(record)?,
            owner_copy: record.bytes()?.to_vec(),
            members: list(record, |row| {
                array(row, 4)?;
                Ok(MemberRow {
                    identity_record: hash(row)?,
                    role: Role::read(row)?,
                    history: flag(row)?,
                    copy: hash(row)?,
                })
            })?,
            receipt: optional(record, hash)?,
            is_first_section: flag(record)?,
            source: optional(record, hash)?,
            history_limit: record.uint()?,
        };
        let sees_history = |row: &MemberRow| row.role == Role::Reader || row.history;
        need(found.members.iter().all(sees_history), "role")?;
        need(found.members.len() <= MAX_MEMBERS, "people")?;
        let limit = 1..=MAX_HISTORY_LIMIT;
        need(limit.contains(&found.history_limit), "history limit")?;
        let method = found.owner_copy.first().copied().unwrap_or(0);
        ensure(method <= 1, Error::NeedsNewerApp, "wrap method")?;
        let length = found.owner_copy.len();
        need(method == 1 && length == COPY_WITH_HISTORY, "owner copy")?;
        Ok(found)
    }

    fn write(&self, record: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        record.bytes(&self.vault.0)?;
        record.bytes(&self.owner_record.0)?;
        write_optional(record, self.previous_list.as_ref().map(Hash::bytes))?;
        write_optional(record, self.previous_save.as_ref().map(Hash::bytes))?;
        record.bytes(&self.salt)?;
        record.bytes(&self.owner_copy)?;
        write_list(record, &self.members, |record, row| {
            record.array(4)?;
            record.bytes(&row.identity_record.0)?;
            record.uint(row.role as u64)?;
            record.boolean(row.history)?;
            record.bytes(&row.copy.0)
        })?;
        write_optional(record, self.receipt.as_ref().map(Hash::bytes))?;
        record.boolean(self.is_first_section)?;
        write_optional(record, self.source.as_ref().map(Hash::bytes))?;
        record.uint(self.history_limit)
    }
}

/// The keys of one access list. A holder without history has only the first.
#[derive(Clone)]
pub struct SectionKeys {
    pub current: Key,
    pub history: Option<Key>,
}

fn copy_context(vault: &VaultId, salt: &[u8; 32], holder: &IdentityId, history: bool) -> Vec<u8> {
    [&vault.0, salt.as_slice(), &holder.0, &[history.into()]].concat()
}

/// Locks the section keys for one holder.
pub fn seal_copy(
    opening: &OpeningPublic,
    vault: &VaultId,
    salt: &[u8; 32],
    holder: &IdentityId,
    keys: &SectionKeys,
) -> Result<Vec<u8>> {
    let history = keys.history.as_ref().map_or(&[][..], |key| key.bytes());
    let plain = SecretBytes::new([keys.current.bytes(), history].concat());
    let context = copy_context(vault, salt, holder, keys.history.is_some());
    wrap(opening, LockLabel::Section, &context, plain.bytes())
}

pub fn open_copy(
    seed: &Key,
    list: &AccessList,
    holder: &IdentityId,
    history: bool,
    copy: &[u8],
) -> Result<SectionKeys> {
    let length = if history { COPY_WITH_HISTORY } else { COPY };
    let newer = copy.first().is_some_and(|&method| method > 1);
    need(copy.len() == length || newer, "locked copy")?;
    let context = copy_context(&list.vault, &list.salt, holder, history);
    let plain = unwrap(seed, LockLabel::Section, &context, copy)?;
    let (current, rest) = plain
        .bytes()
        .split_at_checked(32)
        .ok_or(crate::contract::Error::DidNotOpen)?;
    Ok(SectionKeys {
        current: Key::from_slice(current)?,
        history: history.then(|| Key::from_slice(rest)).transpose()?,
    })
}
