//! Saves, and the block lists that go with a save to an ordering service.
use super::Record;
use crate::contract::{Hash, MAX_LISTED_BLOCKS, Result, SectionId, need};
use crate::wire::{SignLabel, flag, hash, list, optional, write_list, write_optional};
use keypaste_cbor::{Decoder, Encoder};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Save {
    pub section: SectionId,
    pub revision: u64,
    pub previous: Option<Hash>,
    pub list: Hash,
    pub current_top: Hash,
    pub history_top: Hash,
    /// An owner has opened everything through this save.
    pub is_check: bool,
}

impl Record for Save {
    const LABEL: SignLabel = SignLabel::Save;
    const POSITIONS: usize = 7;

    fn read(record: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            section: hash(record)?,
            revision: record.uint()?,
            previous: optional(record, hash)?,
            list: hash(record)?,
            current_top: hash(record)?,
            history_top: hash(record)?,
            is_check: {
                let check = optional(record, flag)?;
                need(check != Some(false), "check value")?;
                check.is_some()
            },
        })
    }

    fn write(&self, record: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        record.bytes(&self.section.0)?;
        record.uint(self.revision)?;
        write_optional(record, self.previous.as_ref().map(Hash::bytes))?;
        record.bytes(&self.list.0)?;
        record.bytes(&self.current_top.0)?;
        record.bytes(&self.history_top.0)?;
        if self.is_check {
            record.boolean(true)
        } else {
            record.null()
        }
    }
}

/// One part of the blocks that a save needs for the first time, or no longer needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockList {
    pub section: SectionId,
    pub save: Hash,
    /// Counts from 1.
    pub part: u64,
    pub parts: u64,
    pub added: Vec<Hash>,
    pub dropped: Vec<Hash>,
}

impl Record for BlockList {
    const LABEL: SignLabel = SignLabel::Blocks;
    const POSITIONS: usize = 6;

    fn read(record: &mut Decoder<'_>) -> Result<Self> {
        let found = Self {
            section: hash(record)?,
            save: hash(record)?,
            part: record.uint()?,
            parts: record.uint()?,
            added: list(record, hash)?,
            dropped: list(record, hash)?,
        };
        let (added, dropped) = (&found.added, &found.dropped);
        need((1..=found.parts).contains(&found.part), "block list part")?;
        need(
            [added, dropped]
                .iter()
                .all(|list| list.is_sorted_by(|a, b| a < b)),
            "block list order",
        )?;
        let count = added.len().saturating_add(dropped.len());
        need(count <= MAX_LISTED_BLOCKS, "block list length")?;
        // In one part, more added blocks can only follow if none is dropped.
        need(
            dropped.is_empty()
                || added
                    .iter()
                    .all(|address| dropped.binary_search(address).is_err()),
            "block added and dropped",
        )?;
        Ok(found)
    }

    fn write(&self, record: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
        record.bytes(&self.section.0)?;
        record.bytes(&self.save.0)?;
        record.uint(self.part)?;
        record.uint(self.parts)?;
        write_list(record, &self.added, |record, address| {
            record.bytes(&address.0)
        })?;
        write_list(record, &self.dropped, |record, address| {
            record.bytes(&address.0)
        })
    }
}
