//! Flush and check the immutable append before rotating the two publication slots.

use super::blocks::{Appender, Block, Digest, FIRST_BYTE, read_at, take};
use super::bulk::{BULK_LIMIT, MAX_UPLOADS, StagedPackets};
use super::tree;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use vault_base::{INVALID, IO, Result, STALE, UNSUPPORTED, crypto};

pub(super) type Namespace = [u8; 16];
const MAGIC: &[u8; 8] = b"VLTLOG\x01\x01";
const SLOT: usize = 8 + 8 + 8 + 32 + 32;
const MANIFEST: usize = 8 + 16 + 32 + 44 + 4 + 8 + 8 + 32;
const ALIGNMENT: u64 = FIRST_BYTE / 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pointer {
    sequence: u64,
    end: u64,
    digest: Digest,
}

impl Pointer {
    fn offset(self) -> u64 {
        if self.sequence.is_multiple_of(2) {
            ALIGNMENT
        } else {
            0
        }
    }

    fn slot(self) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(SLOT);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.end.to_be_bytes());
        bytes.extend_from_slice(&self.digest);
        bytes.extend_from_slice(&crypto::sha256(&bytes)?);
        Ok(bytes)
    }

    fn read(file: &File, offset: u64) -> Result<Option<Self>> {
        let mut slot = [0; SLOT];
        read_at(file, offset, &mut slot)?;
        let (mut fields, checksum) = slot.split_at(SLOT - 32);
        if crypto::sha256(fields)? != checksum {
            return Ok(None);
        }
        if &take::<8>(&mut fields)? != MAGIC {
            return Err(UNSUPPORTED);
        }
        let pointer = Self {
            sequence: u64::from_be_bytes(take(&mut fields)?),
            end: u64::from_be_bytes(take(&mut fields)?),
            digest: take(&mut fields)?,
        };
        if pointer.sequence == 0 || pointer.offset() != offset {
            return Err(INVALID);
        }
        Ok(Some(pointer))
    }

    fn slots(file: &File, length: u64) -> Result<(Self, Option<Self>)> {
        if length < FIRST_BYTE + MANIFEST as u64 {
            return Err(INVALID);
        }
        match (Self::read(file, 0)?, Self::read(file, ALIGNMENT)?) {
            (Some(a), Some(b)) if a.sequence > b.sequence => Ok((a, Some(b))),
            (Some(a), Some(b)) => Ok((b, Some(a))),
            (Some(active), None) | (None, Some(active)) => Ok((active, None)),
            (None, None) => Err(INVALID),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Commit {
    pointer: Pointer,
    pub(super) namespace: Namespace,
    pub(super) head: Digest,
    root: Block,
    count: u32,
    start: u64,
    previous: Option<Pointer>,
}

impl Commit {
    fn read(file: &File, pointer: Pointer) -> Result<Self> {
        let position = pointer.end.checked_sub(MANIFEST as u64).ok_or(INVALID)?;
        let mut bytes = [0; MANIFEST];
        read_at(file, position, &mut bytes)?;
        if crypto::sha256(&bytes)? != pointer.digest {
            return Err(INVALID);
        }
        let mut fields = bytes.as_slice();
        if u64::from_be_bytes(take(&mut fields)?) != pointer.sequence {
            return Err(INVALID);
        }
        let namespace = take(&mut fields)?;
        let head = take(&mut fields)?;
        let root = Block::decode(&mut fields, tree::MAX_PAGE, position)?;
        let count = u32::from_be_bytes(take(&mut fields)?);
        let start = u64::from_be_bytes(take(&mut fields)?);
        if namespace == [0; 16]
            || count == 0
            || !start.is_multiple_of(ALIGNMENT)
            || start > position
        {
            return Err(INVALID);
        }
        let end = u64::from_be_bytes(take(&mut fields)?);
        let digest = take(&mut fields)?;
        let previous = if pointer.sequence == 1 {
            if end != 0 || digest != [0; 32] || start != FIRST_BYTE || count > BULK_LIMIT as u32 {
                return Err(INVALID);
            }
            None
        } else {
            if end < FIRST_BYTE + MANIFEST as u64 || end > start {
                return Err(INVALID);
            }
            Some(Pointer {
                sequence: pointer.sequence - 1,
                end,
                digest,
            })
        };
        if position == start {
            if root.span.end()? > end {
                return Err(INVALID);
            }
        } else if root.span.offset < start || root.span.end()? != position {
            return Err(INVALID);
        }
        Ok(Self {
            pointer,
            namespace,
            head,
            root,
            count,
            start,
            previous,
        })
    }

    pub(super) fn current(file: &File, length: u64) -> Result<Self> {
        let (active, standby) = Pointer::slots(file, length)?;
        // A complete pointer names exactly one manifest. Never fall back for damaged contents.
        if active.end > length {
            return Err(INVALID);
        }
        let commit = Self::read(file, active)?;
        if standby.is_some() && commit.previous != standby {
            return Err(INVALID);
        }
        Ok(commit)
    }

    pub(super) fn standby(file: &File, length: u64) -> Result<Self> {
        let (active, standby) = Pointer::slots(file, length)?;
        let standby = standby.ok_or(INVALID)?;
        // Only the newer append may be missing. Never reinterpret the active slot as a backup.
        if standby.sequence != active.sequence - 1
            || standby.end > length
            || standby.end > active.end.checked_sub(MANIFEST as u64).ok_or(INVALID)?
        {
            return Err(INVALID);
        }
        Self::read(file, standby)
    }

    pub(super) fn follows(self, earlier: Self) -> Result<()> {
        if self.namespace != earlier.namespace
            || self.count < earlier.count
            || self.pointer.sequence < earlier.pointer.sequence
            || (earlier.pointer.sequence.checked_add(1) == Some(self.pointer.sequence)
                && self.previous != Some(earlier.pointer))
            || (self.pointer.sequence == earlier.pointer.sequence && self != earlier)
            || (self.pointer.sequence > earlier.pointer.sequence
                && self.start < earlier.pointer.end)
        {
            return Err(STALE);
        }
        Ok(())
    }

    pub(super) fn previous(self, file: &File) -> Result<Option<Self>> {
        let Some(pointer) = self.previous else {
            return Ok(None);
        };
        let previous = Self::read(file, pointer)?;
        if previous.namespace != self.namespace
            || previous.count > self.count
            || self.count - previous.count > MAX_UPLOADS as u32
            || (self.start == self.pointer.end - MANIFEST as u64 && self.root != previous.root)
        {
            return Err(INVALID);
        }
        Ok(Some(previous))
    }

    pub(super) fn get(self, file: &File, id: &Digest) -> Result<Vec<u8>> {
        tree::find(file, self.root, id)?.ok_or(IO)?.read(file, id)
    }

    pub(super) fn verify_append(self, file: &File) -> Result<Option<Self>> {
        let prior = self.previous(file)?;
        let prior_end = prior.map_or(FIRST_BYTE, |p| p.pointer.end);
        let count = prior.map_or(0, |p| p.count);
        let added = tree::check_append(
            file,
            self.root,
            prior_end,
            self.start,
            self.pointer.end - MANIFEST as u64,
        )?;
        if count.checked_add(added) != Some(self.count) {
            return Err(INVALID);
        }
        self.get(file, &self.head)?;
        if let Some(previous) = prior {
            self.get(file, &previous.head)?;
        }
        Ok(prior)
    }

    pub(super) fn inspect(self, file: &File) -> Result<()> {
        let mut cursor = Some(self);
        while let Some(commit) = cursor {
            cursor = commit.verify_append(file)?;
        }
        if tree::inspect(file, self.root)? != self.count {
            return Err(INVALID);
        }
        Ok(())
    }

    pub(super) fn append(
        file: &File,
        length: u64,
        current: Option<(&File, Self)>,
        pending: Option<&mut StagedPackets>,
        namespace: Namespace,
        head: Digest,
    ) -> Result<Self> {
        // Leave any abandoned suffix untouched, and keep new writes off the preceding block.
        let start = length
            .checked_next_multiple_of(ALIGNMENT)
            .ok_or(UNSUPPORTED)?;
        let mut out = Appender::new(file, start)?;
        let (root, added) = tree::append(&mut out, current.map(|(f, c)| (f, c.root)), pending)?;
        let previous = current.map(|(_, c)| c);
        let count = previous
            .map_or(0, |c| c.count)
            .checked_add(added)
            .ok_or(UNSUPPORTED)?;
        let prior = previous.map_or(
            Pointer {
                sequence: 0,
                end: 0,
                digest: [0; 32],
            },
            |c| c.pointer,
        );
        let sequence = prior.sequence.checked_add(1).ok_or(UNSUPPORTED)?;
        let mut manifest = Vec::with_capacity(MANIFEST);
        manifest.extend_from_slice(&sequence.to_be_bytes());
        manifest.extend_from_slice(&namespace);
        manifest.extend_from_slice(&head);
        root.encode(&mut manifest);
        manifest.extend_from_slice(&count.to_be_bytes());
        manifest.extend_from_slice(&start.to_be_bytes());
        manifest.extend_from_slice(&prior.end.to_be_bytes());
        manifest.extend_from_slice(&prior.digest);
        out.write(&manifest)?;
        let pointer = Pointer {
            sequence,
            end: out.end,
            digest: crypto::sha256(&manifest)?,
        };
        out.finish()?;
        #[cfg(test)]
        crate::interruption::hit("log append");
        file.sync_all().map_err(|_| IO)?;
        #[cfg(test)]
        crate::interruption::hit("log data sync");
        let candidate = Self::read(file, pointer)?;
        if candidate.verify_append(file)? != previous {
            return Err(STALE);
        }
        #[cfg(test)]
        crate::interruption::hit("log read back");
        Ok(candidate)
    }

    pub(super) fn publish(self, mut file: &File) -> Result<()> {
        let bytes = self.pointer.slot()?;
        file.seek(SeekFrom::Start(self.pointer.offset()))
            .map_err(|_| IO)?;
        file.write_all(&bytes).map_err(|_| IO)?;
        #[cfg(test)]
        crate::interruption::hit("log slot write");
        file.sync_all().map_err(|_| IO)?;
        #[cfg(test)]
        crate::interruption::hit("log slot sync");
        if Self::current(file, file.metadata().map_err(|_| IO)?.len())? != self {
            return Err(INVALID);
        }
        Ok(())
    }
}
