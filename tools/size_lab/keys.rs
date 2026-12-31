//! One password envelope, one independent group and one writer for synthetic collections.
use super::{
    index::{Login, MAX_VALUE, OVERHEAD, Version},
    profile::Profile,
    sodium,
};
use vault::scoped::Id;
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED, crypto};
use zeroize::Zeroizing;

pub(super) const ENVELOPE: usize = crypto::HEADER + 64 + crypto::TAG;
pub(super) type Hash = [u8; 32];

type Key = Zeroizing<Hash>;
pub(super) struct Keys {
    pub profile: Profile,
    pub envelope: [u8; ENVELOPE],
    pub group: Id,
    pub writer: Hash,
    pub seed: Key,
    prk: Key,
}

fn seal(key: &Hash, aad: &[u8], body: &[u8]) -> Result<Box<[u8]>> {
    if !(1..=LIMIT).contains(&body.len()) {
        return Err(UNSUPPORTED);
    }
    let mut blob = vec![0; body.len() + OVERHEAD].into_boxed_slice();
    let (nonce, cipher) = blob.split_first_chunk_mut::<24>().ok_or(INVALID)?;
    crypto::random(nonce);
    crypto::seal_into(key, nonce, aad, body, cipher)?;
    Ok(blob)
}

fn open(key: &Hash, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !(OVERHEAD + 1..=LIMIT + OVERHEAD).contains(&blob.len()) {
        return Err(INVALID);
    }
    let (nonce, cipher) = blob.split_first_chunk::<24>().ok_or(INVALID)?;
    let mut clear = Zeroizing::new(vec![0; blob.len() - OVERHEAD]);
    crypto::open_into(key, nonce, aad, cipher, &mut clear)?;
    Ok(clear)
}

impl Keys {
    fn from_parts(group: Id, envelope: &[u8; ENVELOPE], clear: &[u8; 64]) -> Result<Self> {
        let mut seed = Key::new([0; 32]);
        seed.copy_from_slice(&clear[32..]);
        let writer = sodium::writer(&seed)?;
        let prk = sodium::extract(group.bytes(), &clear[..32])?;
        Ok(Self {
            group,
            writer,
            profile: Profile::read(envelope)?,
            envelope: *envelope,
            seed,
            prk,
        })
    }

    pub fn create(profile: Profile, password: &[u8]) -> Result<Self> {
        let group = Id::random()?;
        let mut clear = Zeroizing::new([0; 64]);
        crypto::random(&mut clear[..]);
        let packet = crypto::Writer::fresh(profile.magic(), password)?.seal(&clear[..])?;
        Self::from_parts(
            group,
            packet.bytes().try_into().map_err(|_| INVALID)?,
            &clear,
        )
    }

    pub fn unlock(group: Id, envelope: &[u8; ENVELOPE], password: &[u8]) -> Result<Self> {
        crypto::init()?;
        let (header, cipher) = envelope
            .split_first_chunk::<{ crypto::HEADER }>()
            .ok_or(INVALID)?;
        let clear = crypto::Reader::new(*header, Profile::read(envelope)?.magic(), password)?
            .open(cipher)?;
        Self::from_parts(group, envelope, clear[..].try_into().map_err(|_| INVALID)?)
    }

    pub fn seal_index(&self, header: &[u8], index: &[u8]) -> Result<Box<[u8]>> {
        let key = sodium::expand(&self.prk, b"VLTLIDX1")?;
        seal(&key, header, index)
    }

    pub fn open_index(&self, header: &[u8], cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = sodium::expand(&self.prk, b"VLTLIDX1")?;
        open(&key, header, cipher)
    }

    // Global tree positions change on an insertion. The version context is stable across saves.
    pub fn context(&self, row: &Login, ordinal: usize, version: Id) -> Result<Hash> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(96 + row.title.len() + row.user.len()));
        bytes.extend_from_slice(b"VLTLVER1");
        for id in [
            self.group,
            row.id,
            row.user_field,
            row.secret_field,
            version,
        ] {
            bytes.extend_from_slice(id.bytes());
        }
        bytes.extend_from_slice(
            &u32::try_from(ordinal)
                .map_err(|_| UNSUPPORTED)?
                .to_be_bytes(),
        );
        for term in [&row.title, &row.user] {
            bytes.extend_from_slice(
                &u16::try_from(term.len())
                    .map_err(|_| UNSUPPORTED)?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(term.as_bytes());
        }
        crypto::sha256(&bytes)
    }

    pub fn append(&self, row: &mut Login, id: Id, password: &[u8]) -> Result<()> {
        if !(1..=MAX_VALUE).contains(&password.len()) || row.versions.len() >= 65_536 {
            return Err(UNSUPPORTED);
        }
        let ctx = self.context(row, row.versions.len(), id)?;
        let key = sodium::expand(&self.prk, &ctx)?;
        let sealed = seal(&key, &ctx, password)?;
        row.versions.push(Version { id, sealed });
        Ok(())
    }

    pub fn password(&self, row: &Login, ordinal: usize) -> Result<Zeroizing<Vec<u8>>> {
        let version = row.versions.get(ordinal).ok_or(INVALID)?;
        let ctx = self.context(row, ordinal, version.id)?;
        let key = sodium::expand(&self.prk, &ctx)?;
        open(&key, &ctx, &version.sealed)
    }
}
