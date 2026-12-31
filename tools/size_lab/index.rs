//! A deliberately small CBOR vocabulary for login-only collection experiments.
use keypaste_cbor::{Decoder, Encoder};
use std::collections::BTreeSet;
use vault::scoped::Id;
use vault_base::{INVALID, LIMIT, Result, UNSUPPORTED};
use zeroize::Zeroizing;

pub(super) const MAX_RECORDS: usize = 4096;
pub(super) const MAX_VALUE: usize = 4096;
pub(super) const OVERHEAD: usize = 40;

pub(super) struct Version {
    pub id: Id,
    pub sealed: Box<[u8]>,
}

pub(super) struct Login {
    pub id: Id,
    pub user_field: Id,
    pub secret_field: Id,
    pub title: Zeroizing<String>,
    pub user: Zeroizing<String>,
    pub versions: Vec<Version>,
}

fn check_term(s: &str) -> Result<()> {
    if s.len() > MAX_VALUE || s.contains('\0') {
        return Err(INVALID);
    }
    Ok(())
}

impl Login {
    pub fn new(
        id: Id,
        user_field: Id,
        secret_field: Id,
        title: String,
        user: String,
    ) -> Result<Self> {
        check_term(&title)?;
        check_term(&user)?;
        Ok(Self {
            id,
            user_field,
            secret_field,
            title: Zeroizing::new(title),
            user: Zeroizing::new(user),
            versions: Vec::new(),
        })
    }
}

fn body(rows: &[Login], e: &mut Encoder<'_>) -> keypaste_cbor::Result<()> {
    e.array(rows.len())?;
    for row in rows {
        e.array(6)?;
        e.bytes(row.id.bytes())?;
        e.bytes(row.user_field.bytes())?;
        e.bytes(row.secret_field.bytes())?;
        e.text(&row.title)?;
        e.text(&row.user)?;
        e.array(row.versions.len())?;
        for version in &row.versions {
            e.array(2)?;
            e.bytes(version.id.bytes())?;
            e.uint(version.sealed.len() as u64)?;
        }
    }
    Ok(())
}

pub(super) fn encode(rows: &[Login]) -> Result<Zeroizing<Vec<u8>>> {
    let mut sizing = Encoder::sizing();
    body(rows, &mut sizing).map_err(|_| UNSUPPORTED)?;
    let len = sizing.finish().map_err(|_| UNSUPPORTED)?;
    if len > LIMIT {
        return Err(UNSUPPORTED);
    }
    let mut clear = Zeroizing::new(vec![0; len]);
    let mut e = Encoder::new(&mut clear);
    body(rows, &mut e).map_err(|_| INVALID)?;
    if e.finish() != Ok(len) {
        return Err(INVALID);
    }
    Ok(clear)
}

fn id(d: &mut Decoder<'_>, seen: &mut BTreeSet<Id>) -> Result<Id> {
    let value = Id::from_bytes(
        d.bytes()
            .map_err(|_| INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    )?;
    if !seen.insert(value) {
        return Err(INVALID);
    }
    Ok(value)
}

fn term(d: &mut Decoder<'_>) -> Result<String> {
    let s = d.text().map_err(|_| INVALID)?;
    check_term(s)?;
    Ok(s.to_owned())
}

pub(super) fn decode(clear: &[u8], mut payload: &[u8], mut remaining: usize) -> Result<Vec<Login>> {
    let mut d = Decoder::new(clear);
    let records = d.array().map_err(|_| INVALID)?;
    if !(1..=MAX_RECORDS.min(remaining)).contains(&records) {
        return Err(INVALID);
    }
    let mut rows = Vec::with_capacity(records);
    let mut seen = BTreeSet::new();
    let mut previous = None;
    for _ in 0..records {
        if d.array() != Ok(6) {
            return Err(INVALID);
        }
        let mut row = Login::new(
            id(&mut d, &mut seen)?,
            id(&mut d, &mut seen)?,
            id(&mut d, &mut seen)?,
            term(&mut d)?,
            term(&mut d)?,
        )?;
        if previous.is_some_and(|last| last >= row.id) {
            return Err(INVALID);
        }
        previous = Some(row.id);
        let n = d.array().map_err(|_| INVALID)?;
        if !(1..=remaining.min(65_536).min(payload.len() / (OVERHEAD + 1))).contains(&n) {
            return Err(INVALID);
        }
        remaining -= n;
        row.versions.reserve_exact(n);
        for _ in 0..n {
            if d.array() != Ok(2) {
                return Err(INVALID);
            }
            let version = id(&mut d, &mut seen)?;
            let len = usize::try_from(d.uint().map_err(|_| INVALID)?).map_err(|_| INVALID)?;
            if !(OVERHEAD + 1..=OVERHEAD + MAX_VALUE).contains(&len) {
                return Err(INVALID);
            }
            let (cipher, rest) = payload.split_at_checked(len).ok_or(INVALID)?;
            payload = rest;
            row.versions.push(Version {
                id: version,
                sealed: Box::from(cipher),
            });
        }
        rows.push(row);
    }
    d.finish().map_err(|_| INVALID)?;
    if !payload.is_empty() || remaining != 0 {
        return Err(INVALID);
    }
    Ok(rows)
}
