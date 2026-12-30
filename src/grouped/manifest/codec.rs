//! Fixed-width integers and raw IDs in network byte order. See docs/grouped.md.
use super::{Manifest, Part, Row};
use crate::{INVALID, Result, UNSUPPORTED, buffer::Buffer, crypto, model};
use std::io::Write;

const VERSION: &[u8; 4] = b"GMF\x01";
const MERGED: u16 = 1 << 15;
const PART: usize = 32 + 4 + 32;
const HEADER: usize = VERSION.len() + 8 + 32 + 2 + 3 * PART;
const ROW: usize = 16 + PART;

pub(super) fn record_id(id: &str) -> Result<[u8; 16]> {
    model::check_id(id)?;
    Ok(u128::from_str_radix(id, 16)
        .map_err(|_| INVALID)?
        .to_be_bytes())
}

fn get<const N: usize>(source: &mut &[u8]) -> Result<[u8; N]> {
    let (item, rest) = source.split_first_chunk::<N>().ok_or(INVALID)?;
    *source = rest;
    Ok(*item)
}

fn put(out: &mut &mut [u8], bytes: &[u8]) -> Result<()> {
    out.write_all(bytes).map_err(|_| INVALID)
}

impl Part {
    fn encode(&self, out: &mut &mut [u8]) -> Result<()> {
        put(out, &self.object)?;
        put(
            out,
            &u32::try_from(self.length)
                .map_err(|_| UNSUPPORTED)?
                .to_be_bytes(),
        )?;
        put(out, &self.digest)
    }

    fn decode(source: &mut &[u8]) -> Result<Self> {
        Ok(Self {
            object: get(source)?,
            length: u32::from_be_bytes(get(source)?) as usize,
            digest: get(source)?,
        })
    }
}

impl Manifest {
    pub(super) fn encode(&self) -> Result<Buffer> {
        self.validate()?;
        Buffer::fill(HEADER + self.records.len() * ROW, |out| {
            put(out, VERSION)?;
            put(out, &self.sequence.to_be_bytes())?;
            if self.sequence == 1 {
                put(out, &[0; 32])?;
            } else {
                let (high, low) = self.parent.split_at(32);
                put(out, &record_id(high)?)?;
                put(out, &record_id(low)?)?;
            }
            let count = self.records.len() as u16;
            let flags = if self.merged { MERGED } else { 0 };
            put(out, &(flags | count).to_be_bytes())?;
            self.catalog.encode(out)?;
            self.files.encode(out)?;
            self.codes.encode(out)?;
            for row in &self.records {
                put(out, &row.id)?;
                row.part.encode(out)?;
            }
            if !out.is_empty() {
                return Err(INVALID);
            }
            Ok(())
        })
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut source = bytes;
        if &get::<4>(&mut source)? != VERSION {
            return Err(UNSUPPORTED);
        }
        let sequence = u64::from_be_bytes(get(&mut source)?);
        let parent = get::<32>(&mut source)?;
        let parent = match sequence {
            0 => return Err(INVALID),
            1 if parent == [0; 32] => String::new(),
            1 => return Err(INVALID),
            _ => crypto::hex(&parent),
        };
        let field = u16::from_be_bytes(get(&mut source)?);
        let merged = field & MERGED != 0;
        let count = (field & !MERGED) as usize;
        if count > model::MAX_RECORDS {
            return Err(UNSUPPORTED);
        }
        if bytes.len() != HEADER + count * ROW {
            return Err(INVALID);
        }
        let catalog = Part::decode(&mut source)?;
        let files = Part::decode(&mut source)?;
        let codes = Part::decode(&mut source)?;
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            records.push(Row {
                id: get(&mut source)?,
                part: Part::decode(&mut source)?,
            });
        }
        let result = Self {
            merged,
            sequence,
            parent,
            catalog,
            files,
            codes,
            records,
        };
        result.validate()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A one-row manifest built by field offset, independently of the writer.
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 334];
        bytes[..4].copy_from_slice(b"GMF\x01");
        bytes[11] = 1;
        bytes[45] = 1;
        bytes[250..266].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        for (offset, value) in [(46, 1u8), (114, 3), (182, 5), (266, 7)] {
            bytes[offset..offset + 32].fill(value);
            bytes[offset + 32..offset + 36].copy_from_slice(&[0, 0, 1, value]);
            bytes[offset + 36..offset + 68].fill(value + 1);
        }
        bytes
    }

    #[test]
    fn exact_manifest_layout_preserves_full_digests_and_leading_zeros() -> Result<()> {
        let mut bytes = fixture();
        let manifest = Manifest::decode(&bytes)?;
        assert_eq!(manifest.sequence, 1);
        assert!(manifest.parent.is_empty());
        assert_eq!(manifest.catalog.length, 257);
        assert_eq!(manifest.files.object, [3; 32]);
        assert_eq!(manifest.codes.digest, [6; 32]);
        assert_eq!(
            manifest.records[0].id,
            record_id("000102030405060708090a0b0c0d0e0f")?
        );
        assert_eq!(manifest.records[0].part.digest, [8; 32]);
        assert_eq!(&*manifest.encode()?, bytes.as_slice());
        bytes[11] = 2;
        bytes[12..44].copy_from_slice(&std::array::from_fn::<_, 32, _>(|i| i as u8));
        let child = Manifest::decode(&bytes)?;
        assert_eq!(
            child.parent,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        assert_eq!(&*child.encode()?, bytes.as_slice());
        Ok(())
    }

    #[test]
    fn rejects_bad_framing_duplicate_rows_and_impossible_sizes() {
        let bytes = fixture();
        for len in [0, 3, 45, 249, 333] {
            assert!(Manifest::decode(&bytes[..len]).is_err());
        }
        for (offset, value) in [(3, 2), (11, 0), (12, 1), (44, 17), (44, 128), (45, 2)] {
            let mut bad = bytes.clone();
            bad[offset] = value;
            assert!(Manifest::decode(&bad).is_err());
        }
        for length in [0u32, 8_388_608, 8_388_609] {
            let mut bad = bytes.clone();
            bad[298..302].copy_from_slice(&length.to_be_bytes());
            assert!(Manifest::decode(&bad).is_err());
        }
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes[250..]);
        assert!(Manifest::decode(&duplicate).is_err());
        duplicate[45] = 2;
        assert!(matches!(Manifest::decode(&duplicate), Err(INVALID)));
    }
}
