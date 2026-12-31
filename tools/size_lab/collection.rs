//! Research snapshots have one pinned writer. A complete ordered set is signed on every save.
use super::{
    index::{self, Login, MAX_RECORDS, OVERHEAD},
    keys::{ENVELOPE, Hash, Keys},
    proof,
};
use serde::{Deserialize, Serialize};
use vault::scoped::Id;
use vault_base::{INVALID, LIMIT, Result, STALE, UNSUPPORTED, crypto::sha256};

pub(super) const MAX_FILE: usize = 32 * 1024 * 1024;
const HEADER: usize = ENVELOPE + 16 + 8 + 32 + 4 + 4;
const SIGNATURE: usize = 64;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Pin {
    pub group: Id,
    pub writer: Hash,
    sequence: u64,
    digest: Hash,
}

pub(super) struct Snapshot {
    pub pin: Pin,
    pub bytes: Vec<u8>,
}

pub(super) struct Opened {
    pub rows: Vec<Login>,
    pub pin: Pin,
    aad: Vec<u8>,
    signature: [u8; SIGNATURE],
}

fn context(header: &[u8], index: &[u8]) -> Result<Vec<u8>> {
    // Receipts carry a digest of the password envelope, never the envelope itself.
    Ok([
        b"VLTLSET1".as_slice(),
        &sha256(&header[..ENVELOPE])?,
        &header[ENVELOPE..],
        &sha256(index)?,
    ]
    .concat())
}

fn leaves(keys: &Keys, rows: &[Login], count: usize) -> Result<Vec<Hash>> {
    let mut hashes = Vec::with_capacity(count);
    for row in rows {
        for (ordinal, ver) in row.versions.iter().enumerate() {
            let mut entry = [0; 68];
            entry[..4].copy_from_slice(&(hashes.len() as u32).to_be_bytes());
            entry[4..36].copy_from_slice(&keys.context(row, ordinal, ver.id)?);
            entry[36..].copy_from_slice(&sha256(&ver.sealed)?);
            hashes.push(proof::leaf(&entry)?);
        }
    }
    if hashes.len() != count {
        return Err(INVALID);
    }
    Ok(hashes)
}

fn digest(aad: &[u8], sig: &[u8; SIGNATURE]) -> Result<Hash> {
    sha256(&[aad, sig].concat())
}

fn check_count(n: usize) -> Result<()> {
    if !(1..=proof::MAX_LEAVES).contains(&n) {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

pub(super) fn save(keys: &Keys, rows: &[Login], previous: Option<Pin>) -> Result<Snapshot> {
    if !(1..=MAX_RECORDS).contains(&rows.len()) {
        return Err(UNSUPPORTED);
    }
    let count = rows.iter().map(|row| row.versions.len()).sum();
    check_count(count)?;
    let (sequence, parent) = match previous {
        Some(p) if p.group == keys.group && p.writer == keys.writer => {
            (p.sequence.checked_add(1).ok_or(UNSUPPORTED)?, p.digest)
        }
        Some(_) => return Err(STALE),
        None => (1, [0; 32]),
    };
    let index = keys.profile.frame(index::encode(rows)?)?;
    let size = index.len() + OVERHEAD;
    let total = rows
        .iter()
        .flat_map(|row| &row.versions)
        .try_fold(HEADER + SIGNATURE + size, |n, v| {
            n.checked_add(v.sealed.len())
        })
        .ok_or(UNSUPPORTED)?;
    if total > MAX_FILE {
        return Err(UNSUPPORTED);
    }
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&keys.envelope);
    bytes.extend_from_slice(keys.group.bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&parent);
    bytes.extend_from_slice(&(count as u32).to_be_bytes());
    bytes.extend_from_slice(&(size as u32).to_be_bytes());
    let sealed = keys.seal_index(&bytes, &index)?;
    let aad = context(&bytes, &sealed)?;
    let root = proof::root(&leaves(keys, rows, count)?)?;
    let signature = proof::sign_root(&root, &aad, &keys.seed)?;
    let pin = Pin {
        group: keys.group,
        writer: keys.writer,
        sequence,
        digest: digest(&aad, &signature)?,
    };
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&sealed);
    for row in rows {
        for ver in &row.versions {
            bytes.extend_from_slice(&ver.sealed);
        }
    }
    Ok(Snapshot { bytes, pin })
}

pub(super) fn unlock(bytes: &[u8], pin: Pin, password: &[u8]) -> Result<Keys> {
    if !(HEADER + SIGNATURE..=MAX_FILE).contains(&bytes.len()) {
        return Err(INVALID);
    }
    let envelope = bytes.first_chunk().ok_or(INVALID)?;
    Keys::unlock(pin.group, envelope, password)
}

fn take<'a, const N: usize>(source: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (head, tail) = source.split_first_chunk().ok_or(INVALID)?;
    *source = tail;
    Ok(head)
}

pub(super) fn open(keys: &Keys, bytes: &[u8], pin: Pin) -> Result<Opened> {
    if bytes.len() > MAX_FILE {
        return Err(UNSUPPORTED);
    }
    let (header, mut body) = bytes.split_at_checked(HEADER).ok_or(INVALID)?;
    let mut source = header;
    if take(&mut source)? != &keys.envelope
        || take(&mut source)? != keys.group.bytes()
        || pin.group != keys.group
        || pin.writer != keys.writer
    {
        return Err(STALE);
    }
    let sequence = u64::from_be_bytes(*take(&mut source)?);
    let parent = take::<32>(&mut source)?;
    if sequence == 0 || sequence != pin.sequence || (sequence == 1) != (*parent == [0; 32]) {
        return Err(STALE);
    }
    let count = u32::from_be_bytes(*take(&mut source)?) as usize;
    let size = u32::from_be_bytes(*take(&mut source)?) as usize;
    check_count(count)?;
    if !(OVERHEAD + 1..=LIMIT + OVERHEAD).contains(&size) || !source.is_empty() {
        return Err(INVALID);
    }
    let signature = *take(&mut body)?;
    let (index, payload) = body.split_at_checked(size).ok_or(INVALID)?;
    let aad = context(header, index)?;
    if digest(&aad, &signature)? != pin.digest {
        return Err(STALE);
    }
    let clear = keys.profile.expand(keys.open_index(header, index)?)?;
    let rows = index::decode(&clear, payload, count)?;
    drop(clear);
    proof::verify_root(
        &proof::root(&leaves(keys, &rows, count)?)?,
        &aad,
        &pin.writer,
        &signature,
    )?;
    Ok(Opened {
        rows,
        pin,
        aad,
        signature,
    })
}

impl Opened {
    pub fn find(&self, title: &str) -> Result<usize> {
        let mut hits = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.title.as_str() == title);
        let (i, _) = hits.next().ok_or(INVALID)?;
        if hits.next().is_some() {
            return Err(INVALID);
        }
        Ok(i)
    }

    pub fn check_all(&self, keys: &Keys) -> Result<()> {
        for row in &self.rows {
            for ordinal in 0..row.versions.len() {
                keys.password(row, ordinal)?;
            }
        }
        Ok(())
    }

    // Exercise a portable proof on demand, outside the measured read or save.
    pub fn checked_receipt(&self, keys: &Keys, record: usize) -> Result<Vec<u8>> {
        let count = self.rows.iter().map(|r| r.versions.len()).sum();
        let selected = self.rows.get(..=record).ok_or(INVALID)?;
        let position = selected.iter().map(|r| r.versions.len()).sum::<usize>() - 1;
        let hashes = leaves(keys, &self.rows, count)?;
        let receipt = proof::receipt(&hashes, position, &self.signature)?;
        proof::verify_receipt(
            &hashes[position],
            count,
            position,
            &self.aad,
            &self.pin.writer,
            &receipt,
        )?;
        Ok(receipt)
    }
}
