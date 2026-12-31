//! Bounded authenticated input and verified publication to a fresh local path.
use crate::buffer::Buffer;
use crate::crypto::{self, HEADER, RECEIPT, Reader, TAG, VAULT, Writer};
use crate::model::{Vault, validate};
use crate::operations::Receipt;
use crate::platform;
use crate::{INVALID, IO, LIMIT, Result, UNSUPPORTED};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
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

pub(crate) fn encoded_size(value: &impl Serialize) -> Result<usize> {
    let mut size = Size(0);
    let mut binary = 0;
    let mut counter =
        serde_json::Serializer::with_formatter(&mut size, BinaryFormat::Count(&mut binary));
    value.serialize(&mut counter).map_err(|_| UNSUPPORTED)?;
    (size.0 + binary <= LIMIT)
        .then_some(size.0 + binary)
        .ok_or(UNSUPPORTED)
}

enum EncodingSize {
    Exact(usize),
    UpperBound(usize),
}

impl EncodingSize {
    fn preflight(value: &impl Serialize, upper: Option<usize>) -> Result<Self> {
        match upper {
            Some(n) if n <= LIMIT => Ok(Self::UpperBound(n)),
            _ => encoded_size(value).map(Self::Exact),
        }
    }

    fn encode(self, value: &impl Serialize) -> Result<Buffer> {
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

pub(crate) fn encode(value: &impl Serialize) -> Result<Buffer> {
    EncodingSize::Exact(encoded_size(value)?).encode(value)
}

fn regular(path: &Path) -> Result<(File, usize)> {
    let (file, size) = platform::regular(path)?;
    if size > (HEADER + LIMIT + TAG) as u64 {
        return Err(IO);
    }
    Ok((file, size as usize))
}

fn read_remaining(mut file: File, length: usize, prefix: &[u8]) -> Result<memmap2::MmapMut> {
    // Anonymous pages release the ciphertext before the next password derivation.
    let mut bytes = memmap2::MmapMut::map_anon(length).map_err(|_| IO)?;
    bytes[..prefix.len()].copy_from_slice(prefix);
    file.read_exact(&mut bytes[prefix.len()..])
        .map_err(|_| IO)?;
    if file.read(&mut [0]).map_err(|_| IO)? != 0 {
        return Err(IO);
    }
    Ok(bytes)
}

fn authenticate<I>(
    path: &Path,
    prefix: &[u8; 8],
    password: &[u8],
    identify: impl FnOnce(&[u8]) -> Result<I>,
) -> Result<(Buffer, I)> {
    let (mut file, size) = regular(path)?;
    if size <= HEADER + TAG {
        return Err(UNSUPPORTED);
    }
    let mut header = [0; HEADER];
    file.read_exact(&mut header).map_err(|_| IO)?;
    // Delay the payload allocation until the password work area has been released.
    let reader = Reader::new(header, prefix, password)?;
    let sealed = read_remaining(file, size, &header)?;
    let clear = reader.open(&sealed[HEADER..])?;
    let identity = identify(&sealed)?;
    Ok((clear, identity))
}

pub(crate) fn load<T: DeserializeOwned, I>(
    path: &Path,
    prefix: &[u8; 8],
    password: &[u8],
    identify: impl FnOnce(&[u8]) -> Result<I>,
) -> Result<(T, usize, I)> {
    let (clear, identity) = authenticate(path, prefix, password, identify)?;
    let value = serde_json::from_slice(&clear).map_err(|_| INVALID)?;
    Ok((value, clear.len(), identity))
}

#[derive(Clone, Copy)]
enum SizeHint {
    Unchanged {
        bytes: usize,
        blobs: usize,
    },
    Revised {
        bytes: usize,
        blobs: usize,
        index: usize,
    },
    Counted {
        bytes: usize,
    },
    Count,
}

pub(crate) struct Snapshot {
    pub(crate) vault: Vault,
    hint: SizeHint,
}

pub(crate) fn open<I>(
    path: &Path,
    password: &[u8],
    identify: impl FnOnce(&[u8]) -> Result<I>,
) -> Result<(Snapshot, I)> {
    let (vault, bytes, identity) = load(path, VAULT, password, identify)?;
    validate(&vault)?;
    let hint = SizeHint::Unchanged {
        bytes,
        blobs: vault.blobs.len(),
    };
    Ok((Snapshot { vault, hint }, identity))
}

pub(crate) fn read_receipt(path: &Path, password: &[u8]) -> Result<Receipt> {
    load(path, RECEIPT, password, |_| Ok(()))
        .map(|(ticket, _, _)| ticket)
        .map_err(|_| "review_again")
}

pub(crate) struct Staged {
    pub(crate) path: PathBuf,
    moved: bool,
}

impl Staged {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, moved: false }
    }

    pub(crate) fn replace(mut self, destination: &Path) -> io::Result<()> {
        platform::replace(&self.path, destination)?;
        self.moved = true;
        Ok(())
    }

    #[cfg(unix)]
    fn publish_new(self, destination: &Path) -> Result<()> {
        // The link fails if another writer took the destination during verification.
        fs::hard_link(&self.path, destination).map_err(publication_error)
    }

    #[cfg(windows)]
    fn publish_new(mut self, destination: &Path) -> Result<()> {
        platform::publish_new(&self.path, destination).map_err(publication_error)?;
        self.moved = true;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.moved && fs::remove_file(&self.path).is_err() {
            eprintln!("Could not remove staged encrypted output");
        }
    }
}

pub(crate) fn create_staged(path: &Path) -> Result<(File, Staged)> {
    let temp = path.with_file_name(format!(".vault-{}.pending", crypto::identifier()));
    if temp == path {
        return Err(IO);
    }
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| IO)?;
    Ok((file, Staged::new(temp)))
}

pub(crate) fn stage(path: &Path, bytes: &[u8]) -> Result<Staged> {
    let (mut file, pending) = create_staged(path)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("create");
    file.write_all(bytes).map_err(|_| IO)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("write");
    file.sync_all().map_err(|_| IO)?;
    #[cfg(all(test, feature = "scoped"))]
    crate::scoped::crash::hit("file sync");
    platform::close(file)?;
    Ok(pending)
}

pub(crate) fn read_ciphertext(path: &Path) -> Result<memmap2::MmapMut> {
    let (saved, size) = regular(path)?;
    read_remaining(saved, size, &[])
}

fn publication_error(error: io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::AlreadyExists {
        "output_exists"
    } else {
        IO
    }
}

fn publish(path: &Path, sealed: crypto::Sealed, body: &[u8]) -> Result<()> {
    let pending = stage(path, sealed.bytes())?;
    sealed.verify(&read_ciphertext(&pending.path)?, body)?;
    pending.publish_new(path)
}

/// Copy only bytes from a complete authenticated snapshot, without a new encryption.
pub(crate) fn copy_ciphertext(path: &Path, authenticated: &[u8]) -> Result<()> {
    let pending = stage(path, authenticated)?;
    if &*read_ciphertext(&pending.path)? != authenticated {
        return Err(INVALID);
    }
    pending.publish_new(path)
}

/// Check whether a fresh path is available. Publication repeats the check atomically.
pub(crate) fn check_destination(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("output_exists"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(_) => return Err(IO),
    }
    Ok(())
}

fn save_new<I>(
    path: &Path,
    value: &impl Serialize,
    prefix: &[u8; 8],
    password: &[u8],
    estimate: impl FnOnce() -> Option<usize>,
    identify: impl FnOnce(&[u8]) -> Result<I>,
) -> Result<I> {
    if path.as_os_str().is_empty() {
        return Err("output_exists");
    }
    #[cfg(windows)]
    let path = &platform::local_path(path)?;
    check_destination(path)?;
    let size = EncodingSize::preflight(value, estimate())?;
    let writer = Writer::fresh(prefix, password)?;
    let body = size.encode(value)?;
    let sealed = writer.seal(&body)?;
    let identity = identify(sealed.bytes())?;
    publish(path, sealed, &body)?;
    Ok(identity)
}

impl Snapshot {
    pub(crate) fn new(vault: Vault) -> Self {
        Self {
            vault,
            hint: SizeHint::Count,
        }
    }

    pub(crate) fn changed(&mut self) {
        self.hint = SizeHint::Count;
    }

    // An authenticated file can include whitespace that our compact writer omits.
    pub(crate) fn compact_size(&self) -> Result<usize> {
        match self.hint {
            SizeHint::Counted { bytes } => Ok(bytes),
            _ => encoded_size(&self.vault),
        }
    }

    pub(crate) fn counted(&mut self, bytes: usize) {
        self.hint = SizeHint::Counted { bytes };
    }

    // Only a single append-only revision can use the length of the authenticated source.
    pub(crate) fn revised(&mut self, index: usize) {
        self.hint = match self.hint {
            SizeHint::Unchanged { bytes, blobs } => SizeHint::Revised {
                bytes,
                blobs,
                index,
            },
            _ => SizeHint::Count,
        };
    }

    fn size_bound(&self) -> Option<usize> {
        let (bytes, blobs, index) = match self.hint {
            SizeHint::Count => return None,
            SizeHint::Unchanged { bytes, .. } | SizeHint::Counted { bytes } => return Some(bytes),
            SizeHint::Revised {
                bytes,
                blobs,
                index,
            } => (bytes, blobs, index),
        };
        let current = &self.vault.records.get(index)?.current;
        let mut upper = bytes
            .checked_add(encoded_size(current).ok()?)?
            .checked_add(1)?;
        for blob in self.vault.blobs.get(blobs..)? {
            upper = upper
                .checked_add(encoded_size(blob).ok()?)?
                .checked_add(1)?;
        }
        Some(upper)
    }

    pub(crate) fn save<I>(
        &self,
        path: &Path,
        password: &[u8],
        identify: impl FnOnce(&[u8]) -> Result<I>,
    ) -> Result<I> {
        if !matches!(self.hint, SizeHint::Unchanged { .. }) {
            validate(&self.vault)?;
        }
        save_new(
            path,
            &self.vault,
            VAULT,
            password,
            || self.size_bound(),
            identify,
        )
    }
}

pub(crate) fn save_receipt(path: &Path, receipt: &Receipt, password: &[u8]) -> Result<()> {
    save_new(path, receipt, RECEIPT, password, || None, |_| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upper_bound_writes_only_the_compact_document_and_falls_back_at_the_limit() {
        let value = "a\"\\\n\u{1f}🦀";
        let exact = encode(&value).unwrap();
        let reserved = EncodingSize::preflight(&value, Some(LIMIT)).unwrap();
        assert!(matches!(reserved, EncodingSize::UpperBound(LIMIT)));
        assert_eq!(&*reserved.encode(&value).unwrap(), &*exact);
        let fallback = EncodingSize::preflight(&value, Some(LIMIT + 1)).unwrap();
        assert!(matches!(fallback, EncodingSize::Exact(n) if n == exact.len()));
        assert_eq!(&*fallback.encode(&value).unwrap(), &*exact);
        assert!(
            EncodingSize::UpperBound(exact.len() - 1)
                .encode(&value)
                .is_err()
        );
    }

    #[test]
    fn batch_size_excludes_whitespace_from_the_opened_file() -> Result<()> {
        crypto::init()?;
        let vault = crate::shop::shop();
        let exact = encode(&vault)?.len();
        let mut snapshot = Snapshot {
            hint: SizeHint::Unchanged {
                bytes: exact + 3,
                blobs: vault.blobs.len(),
            },
            vault,
        };
        assert_eq!(snapshot.compact_size()?, exact);
        snapshot.revised(0);
        assert_eq!(snapshot.compact_size()?, exact);
        Ok(())
    }

    #[test]
    fn revision_bound_accounts_for_history_and_new_base64_with_no_trailing_bytes() {
        use crate::operations::{Edit, edit};
        use crate::shop::{shop, target};
        crypto::init().unwrap();
        let vault = shop();
        let mut snapshot = Snapshot {
            hint: SizeHint::Unchanged {
                bytes: encoded_size(&vault).unwrap(),
                blobs: vault.blobs.len(),
            },
            vault,
        };
        let note = snapshot.vault.records.last().unwrap();
        let target = target(&snapshot.vault, note);
        let file = note.current.attachments[0].id.clone();
        let changed = edit(&mut snapshot.vault, &target, &file, Edit::File(&[7; 3073])).unwrap();
        snapshot.revised(changed);
        let upper = snapshot.size_bound().unwrap();
        let exact = encode(&snapshot.vault).unwrap();
        assert_eq!(upper, exact.len());
        let size = EncodingSize::preflight(&snapshot.vault, Some(upper)).unwrap();
        assert_eq!(&*size.encode(&snapshot.vault).unwrap(), &*exact);
        snapshot.revised(changed);
        assert_eq!(snapshot.size_bound(), None);
    }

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
        platform::create_test_dir(&folder);
        let output = folder.join("output.vault");
        let body = b"synthetic";
        let write = || Writer::fresh(VAULT, b"synthetic password")?.seal(body);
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
