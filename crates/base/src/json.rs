//! Compact JSON into a bounded, wipe-on-drop buffer. Binary fields use padded Base64.
use crate::{
    buffer::Buffer,
    contract::{INVALID, LIMIT, Result, UNSUPPORTED},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::io::{self, Write};

struct Size(usize);

impl Write for Size {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        if part.len() > LIMIT - self.0 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0 += part.len();
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Count Base64 by length during preflight and write it once, including for review evidence.
enum BinaryFormat<'a> {
    Count(&'a mut usize),
    Write(&'a mut [u8; 4096]),
}

impl serde_json::ser::Formatter for BinaryFormat<'_> {
    fn write_byte_array<W: Write + ?Sized>(
        &mut self,
        writer: &mut W,
        bytes: &[u8],
    ) -> io::Result<()> {
        writer.write_all(b"\"")?;
        match self {
            Self::Count(total) => {
                let n =
                    base64::encoded_len(bytes.len(), true).ok_or(io::ErrorKind::FileTooLarge)?;
                if n > LIMIT - **total {
                    return Err(io::ErrorKind::FileTooLarge.into());
                }
                **total += n;
            }
            Self::Write(block) => {
                // Each full chunk is a multiple of three, so only the final chunk can pad.
                for chunk in bytes.chunks(3072) {
                    let n = STANDARD
                        .encode_slice(chunk, &mut block[..])
                        .map_err(io::Error::other)?;
                    writer.write_all(&block[..n])?;
                }
            }
        }
        writer.write_all(b"\"")
    }
}

pub fn encoded_size(value: &impl Serialize) -> Result<usize> {
    let mut size = Size(0);
    let mut binary = 0;
    let mut counter =
        serde_json::Serializer::with_formatter(&mut size, BinaryFormat::Count(&mut binary));
    value.serialize(&mut counter).map_err(|_| UNSUPPORTED)?;
    (size.0 + binary <= LIMIT)
        .then_some(size.0 + binary)
        .ok_or(UNSUPPORTED)
}

pub enum EncodingSize {
    Exact(usize),
    UpperBound(usize),
}

impl EncodingSize {
    pub fn preflight(value: &impl Serialize, upper: Option<usize>) -> Result<Self> {
        match upper {
            Some(n) if n <= LIMIT => Ok(Self::UpperBound(n)),
            _ => encoded_size(value).map(Self::Exact),
        }
    }

    pub fn encode(self, value: &impl Serialize) -> Result<Buffer> {
        let capacity = match self {
            Self::Exact(n) | Self::UpperBound(n) => n,
        };
        Buffer::fill(capacity, |remaining| {
            // Opaque settings can be tiny and numerous. Clear one shared block per document.
            let mut block = zeroize::Zeroizing::new([0u8; 4096]);
            let mut serializer = serde_json::Serializer::with_formatter(
                &mut *remaining,
                BinaryFormat::Write(&mut block),
            );
            value.serialize(&mut serializer).map_err(|_| INVALID)?;
            if matches!(self, Self::Exact(_)) && !remaining.is_empty() {
                return Err(INVALID);
            }
            Ok(())
        })
    }
}

pub fn encode(value: &impl Serialize) -> Result<Buffer> {
    EncodingSize::Exact(encoded_size(value)?).encode(value)
}
