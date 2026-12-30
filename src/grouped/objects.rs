//! The store sees ciphertext, its size and its content address. The authorized
//! manifest determines which object belongs in each slot.

use super::{Grant, Store, store::check_id};
use crate::{INVALID, LIMIT, Result, UNSUPPORTED, buffer::Buffer, crypto};

const PREFIX: &[u8; 8] = b"VLTOBJ\x01\x01";
const HEADER: usize = PREFIX.len() + 24;
pub(super) const OVERHEAD: usize = HEADER + crypto::TAG;

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Kind {
    Manifest = 1,
    Catalog = 2,
    Record = 3,
    Files = 4,
    FilePart = 5,
    Codes = 6,
}

fn context(grant: &Grant, kind: Kind) -> Result<[u8; 73]> {
    crate::model::check_id(&grant.vault_id)?;
    crate::model::check_id(&grant.group_id)?;
    let mut aad = [0; 73];
    aad[..8].copy_from_slice(PREFIX);
    aad[8] = kind as u8;
    aad[9..41].copy_from_slice(grant.vault_id.as_bytes());
    aad[41..].copy_from_slice(grant.group_id.as_bytes());
    Ok(aad)
}

fn download(store: &dyn Store, id: &str) -> Result<Vec<u8>> {
    check_id(id, 64)?;
    let bytes = store.get(id)?;
    if !(HEADER + crypto::TAG + 1..=HEADER + crypto::TAG + LIMIT).contains(&bytes.len()) {
        return Err(UNSUPPORTED);
    }
    if !bytes.starts_with(PREFIX) || crypto::fingerprint(&bytes)? != id {
        return Err(INVALID);
    }
    Ok(bytes)
}

pub(super) fn read(store: &dyn Store, grant: &Grant, kind: Kind, id: &str) -> Result<Buffer> {
    let bytes = download(store, id)?;
    let mut clear = Buffer::new(bytes.len() - OVERHEAD)?;
    decrypt(&bytes, grant, kind, &mut clear)?;
    Ok(clear)
}

pub(super) fn read_into(
    store: &dyn Store,
    grant: &Grant,
    kind: Kind,
    id: &str,
    target: &mut [u8],
) -> Result<()> {
    let bytes = download(store, id)?;
    if bytes.len() != target.len() + OVERHEAD {
        return Err(INVALID);
    }
    decrypt(&bytes, grant, kind, target)
}

fn decrypt(bytes: &[u8], grant: &Grant, kind: Kind, target: &mut [u8]) -> Result<()> {
    let (header, cipher) = bytes.split_at(HEADER);
    crypto::open_into(
        &grant.key,
        header.last_chunk().ok_or(INVALID)?,
        &context(grant, kind)?,
        cipher,
        target,
    )
}

pub(super) fn write(
    store: &dyn Store,
    grant: &Grant,
    kind: Kind,
    clear: &[u8],
) -> Result<[u8; 32]> {
    if !(1..=LIMIT).contains(&clear.len()) {
        return Err(UNSUPPORTED);
    }
    let mut sealed = vec![0; HEADER + clear.len() + crypto::TAG];
    let (header, cipher) = sealed.split_at_mut(HEADER);
    header[..8].copy_from_slice(PREFIX);
    let nonce = header.last_chunk_mut::<24>().ok_or(INVALID)?;
    crypto::random(nonce);
    crypto::seal_into(&grant.key, nonce, &context(grant, kind)?, clear, cipher)?;
    let address = crypto::sha256(&sealed)?;
    let id = crypto::hex(&address);
    store.put(&id, &sealed)?;
    drop(sealed);
    if &*read(store, grant, kind, &id)? != clear {
        return Err(INVALID);
    }
    Ok(address)
}

// Preserve the original address, which is already committed by the authenticated file index.
pub(super) fn copy_part(
    from: &dyn Store,
    to: &dyn Store,
    grant: &Grant,
    id: &str,
) -> Result<usize> {
    let bytes = download(from, id)?;
    let mut clear = Buffer::new(bytes.len() - OVERHEAD)?;
    decrypt(&bytes, grant, Kind::FilePart, &mut clear)?;
    to.put(id, &bytes)?;
    let len = bytes.len();
    drop(bytes);
    if *read(to, grant, Kind::FilePart, id)? != *clear {
        return Err(INVALID);
    }
    Ok(len)
}
