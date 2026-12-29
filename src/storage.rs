//! Bounded authenticated input and verified publication to a fresh local path.
use crate::buffer::Buffer;
use crate::crypto::{self, HEADER, RECEIPT, Reader, TAG, VAULT, Writer};
use crate::model::{Vault, validate};
use crate::operations::Receipt;
use crate::{INVALID, IO, LIMIT, Result, UNSUPPORTED};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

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

fn encoded_size(value: &impl Serialize) -> Result<usize> {
    let mut size = Size(0);
    let mut binary = 0;
    let mut counter =
        serde_json::Serializer::with_formatter(&mut size, BinaryFormat::Count(&mut binary));
    value.serialize(&mut counter).map_err(|_| UNSUPPORTED)?;
    (size.0 + binary <= LIMIT)
        .then_some(size.0 + binary)
        .ok_or(UNSUPPORTED)
}

fn encode_sized(value: &impl Serialize, len: usize) -> Result<Buffer> {
    // A fixed slice avoids leaving plaintext behind in a growing allocation.
    let mut bytes = Buffer::new(len)?;
    let mut remaining = &mut bytes[..];
    // Opaque settings can be tiny and numerous. Clear one shared block per document.
    let mut block = zeroize::Zeroizing::new([0u8; 4096]);
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut remaining, BinaryFormat::Write(&mut block));
    value.serialize(&mut serializer).map_err(|_| INVALID)?;
    if !remaining.is_empty() {
        return Err(INVALID);
    }
    Ok(bytes)
}

pub(crate) fn encode(value: &impl Serialize) -> Result<Buffer> {
    encode_sized(value, encoded_size(value)?)
}

fn regular(path: &Path) -> Result<(File, usize)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| IO)?;
    let meta = file.metadata().map_err(|_| IO)?;
    if !meta.is_file() || meta.len() > (HEADER + LIMIT + TAG) as u64 {
        return Err(IO);
    }
    Ok((file, meta.len() as usize))
}

fn read_remaining(mut file: File, length: usize) -> Result<memmap2::MmapMut> {
    // Anonymous pages release the ciphertext before the next password derivation.
    let mut bytes = memmap2::MmapMut::map_anon(length).map_err(|_| IO)?;
    file.read_exact(&mut bytes).map_err(|_| IO)?;
    if file.read(&mut [0]).map_err(|_| IO)? != 0 {
        return Err(IO);
    }
    Ok(bytes)
}

fn load<T: DeserializeOwned>(path: &Path, prefix: &[u8; 8]) -> Result<T> {
    let (mut file, size) = regular(path)?;
    if size <= HEADER + TAG {
        return Err(UNSUPPORTED);
    }
    let mut header = [0; HEADER];
    file.read_exact(&mut header).map_err(|_| IO)?;
    // Delay the payload allocation until the password work area has been released.
    let reader = Reader::new(header, prefix)?;
    let clear = reader.open(&read_remaining(file, size - HEADER)?)?;
    serde_json::from_slice(&clear).map_err(|_| INVALID)
}

pub(crate) fn open(path: &Path) -> Result<Vault> {
    let vault = load(path, VAULT)?;
    validate(&vault)?;
    Ok(vault)
}

pub(crate) fn read_receipt(path: &Path) -> Result<Receipt> {
    load(path, RECEIPT).map_err(|_| "review_again")
}

struct Pending(PathBuf);

impl Drop for Pending {
    fn drop(&mut self) {
        if fs::remove_file(&self.0).is_err() {
            eprintln!("Could not remove temporary encrypted output");
        }
    }
}

fn close(file: File) -> Result<()> {
    // SAFETY: consuming File transfers its sole descriptor to this one close call.
    if unsafe { libc::close(file.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(IO)
    }
}

fn publish(path: &Path, sealed: crypto::Sealed, body: &[u8]) -> Result<()> {
    let temp = path.with_file_name(format!(".vault-{}.pending", crypto::identifier()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|_| IO)?;
    let pending = Pending(temp);
    file.write_all(sealed.bytes()).map_err(|_| IO)?;
    file.sync_all().map_err(|_| IO)?;
    close(file)?;
    let (saved, size) = regular(&pending.0)?;
    sealed.verify(&read_remaining(saved, size)?, body)?;
    // Publishing a hard link cannot replace a destination created during verification.
    fs::hard_link(&pending.0, path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            "output_exists"
        } else {
            IO
        }
    })
}

pub(crate) fn check_destination(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err("output_exists");
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("output_exists"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(_) => return Err(IO),
    }
    Ok(())
}

fn save_new(path: &Path, value: &impl Serialize, prefix: &[u8; 8]) -> Result<()> {
    check_destination(path)?;
    let size = encoded_size(value)?;
    let writer = Writer::fresh(prefix)?;
    let body = encode_sized(value, size)?;
    publish(path, writer.seal(&body)?, &body)
}

pub(crate) fn copy(source: &Path, destination: &Path) -> Result<()> {
    // Only this unmodified snapshot can use the full validation performed by open.
    let vault = open(source)?;
    save_new(destination, &vault, VAULT)
}

pub(crate) fn save(path: &Path, vault: &Vault) -> Result<()> {
    validate(vault)?;
    save_new(path, vault, VAULT)
}

pub(crate) fn save_receipt(path: &Path, receipt: &Receipt) -> Result<()> {
    save_new(path, receipt, RECEIPT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn v1_binary_size_and_encoding_match_standard_base64_across_chunk_boundaries() {
        use crate::model::Binary;
        let bytes: Vec<u8> = (0..=255).cycle().take(6146).collect();
        let lengths = [0, 1, 2, 3, 3071, 3072, 3073, 3074, 6144, 6145, 6146, 0, 1];
        let binaries = lengths.map(|len| Binary::from(&bytes[..len]));
        let standard = lengths.map(|len| STANDARD.encode(&bytes[..len]));
        let encoded = encode(&binaries).unwrap();
        assert_eq!(&*encoded, serde_json::to_vec(&standard).unwrap());
        assert!(serde_json::from_slice::<Vec<Binary>>(&encoded).unwrap() == binaries);
    }

    #[test]
    fn encoded_limit_includes_escaped_text_and_all_padded_binary_values() {
        use crate::model::Binary;
        let binaries = [Binary::from(&[0][..]), Binary::from(&[0, 255][..])];
        let mut text = String::with_capacity(LIMIT);
        text.push_str("\"\n");
        let fixed = br#"["\"\n",["AA==","AP8="]]"#.len();
        text.extend(std::iter::repeat_n('x', LIMIT - fixed));
        assert_eq!(encoded_size(&(&text, &binaries)), Ok(LIMIT));
        text.push('x');
        assert_eq!(encoded_size(&(&text, &binaries)), Err(UNSUPPORTED));
    }

    #[test]
    fn failed_verification_and_late_collision_leave_no_pending_file() -> Result<()> {
        crypto::init()?;
        let folder = std::env::temp_dir().join(format!("vault-test-{}", crypto::identifier()));
        fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
        let output = folder.join("output.vault");
        let body = b"synthetic";
        let write = || Writer::fresh(VAULT)?.seal(body);
        assert_eq!(publish(&output, write()?, b"different"), Err(INVALID));
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::write(&output, b"existing").unwrap();
        assert_eq!(publish(&output, write()?, body), Err("output_exists"));
        assert_eq!(fs::read(&output).unwrap(), b"existing");
        fs::remove_file(output).unwrap();
        fs::remove_dir(folder).unwrap();
        Ok(())
    }
}
