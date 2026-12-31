//! Shared CBOR values. The record and page schemas use identical search data.
use crate::scoped::{
    envelope::Bytes,
    search::{MAX_PER_LIST, MAX_TERM_BYTES, Search},
};
use keypaste_cbor::{Decoder, Encoder, Result as Encoded};
use vault_base::{INVALID, Result, UNSUPPORTED};

pub(in crate::scoped) fn fixed<const N: usize>(d: &mut Decoder<'_>) -> Result<Bytes<N>> {
    Ok(Bytes(
        d.bytes()
            .map_err(|_| INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    ))
}

pub(in crate::scoped) fn list(d: &mut Decoder<'_>, maximum: usize) -> Result<usize> {
    let n = d.array().map_err(|_| INVALID)?;
    if n > maximum {
        return Err(UNSUPPORTED);
    }
    Ok(n)
}

pub(in crate::scoped) fn search(e: &mut Encoder<'_>, search: &Search) -> Encoded<()> {
    e.array(5)?;
    e.text(&search.title)?;
    for list in [
        &search.sites,
        &search.usernames,
        &search.tags,
        &search.places,
    ] {
        e.array(list.len())?;
        for text in list {
            e.text(text)?;
        }
    }
    Ok(())
}

pub(in crate::scoped) fn term(d: &mut Decoder<'_>) -> Result<String> {
    let s = d.text().map_err(|_| INVALID)?;
    if s.len() > MAX_TERM_BYTES {
        return Err(UNSUPPORTED);
    }
    if s.contains('\0') {
        return Err(INVALID);
    }
    Ok(s.to_owned())
}

pub(in crate::scoped) fn read_search(d: &mut Decoder<'_>) -> Result<Search> {
    if d.array() != Ok(5) {
        return Err(INVALID);
    }
    let mut s = Search::new(term(d)?);
    for members in [&mut s.sites, &mut s.usernames, &mut s.tags, &mut s.places] {
        let n = list(d, MAX_PER_LIST)?;
        members.reserve_exact(n);
        for _ in 0..n {
            members.push(term(d)?);
        }
    }
    Ok(s)
}
