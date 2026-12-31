//! Bounded authenticated input and verified publication to a fresh local path.
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use serde::{Serialize, de::DeserializeOwned};
use vault_base::buffer::Buffer;
use vault_base::crypto::{self, HEADER, Reader, TAG, Writer};
use vault_base::json::{EncodingSize, encoded_size};
use vault_base::staging::stage;
use vault_base::{INVALID, IO, LIMIT, Result, UNSUPPORTED, platform};

use crate::model::{Receipt, Vault, validate};

const VAULT: &[u8; 8] = b"VLTEXP\x01\x01";
const RECEIPT: &[u8; 8] = b"VLTREV\x01\x01";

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

fn load<T: DeserializeOwned, I>(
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

pub(crate) fn read_ciphertext(path: &Path) -> Result<memmap2::MmapMut> {
    let (saved, size) = regular(path)?;
    read_remaining(saved, size, &[])
}

fn publish(path: &Path, sealed: crypto::Sealed, body: &[u8]) -> Result<()> {
    let pending = stage(path, sealed.bytes())?;
    sealed.verify(&read_ciphertext(pending.path())?, body)?;
    pending.publish_new(path)
}

/// Copy only bytes from a complete authenticated snapshot, without a new encryption.
pub(crate) fn copy_ciphertext(path: &Path, authenticated: &[u8]) -> Result<()> {
    let pending = stage(path, authenticated)?;
    if &*read_ciphertext(pending.path())? != authenticated {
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
    use base64::{Engine, engine::general_purpose::STANDARD};
    use vault_base::data::Binary;
    use vault_base::json::encode;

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
        crate::test_dir::create_test_dir(&folder);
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
