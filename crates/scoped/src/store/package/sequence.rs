//! The package header commits to the missing index. Each RFC 8742 item carries one packet.

use super::format::{self, Address, Fields, HEADER, Index};
use super::{Check, FileStore, Package, read_packet, stream_capacity};
use crate::store::common::{MAX_OBJECT, present, sync_directory};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use vault_base::{COMMIT_UNCERTAIN, INVALID, IO, Result, UNSUPPORTED, platform, staging};

const MAGIC: &[u8; 8] = b"VLTSEQ\x01\x01";

// Stream just the definite byte string header so the packet needs no encoded copy.
fn write_size(out: &mut impl Write, size: u32) -> Result<()> {
    let [a, b, c, d] = size.to_be_bytes();
    match size {
        1..=23 => out.write_all(&[0x40 | d]),
        24..=255 => out.write_all(&[0x58, d]),
        256..=65535 => out.write_all(&[0x59, c, d]),
        _ => out.write_all(&[0x5a, a, b, c, d]),
    }
    .map_err(|_| IO)
}

fn read_size(input: &mut impl Read) -> Result<usize> {
    let error = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => INVALID,
        _ => IO,
    };
    let mut initial = [0];
    input.read_exact(&mut initial).map_err(error)?;
    let (width, minimum) = match initial[0] {
        0x41..=0x57 => return Ok(usize::from(initial[0] - 0x40)),
        0x58 => (1, 24),
        0x59 => (2, 256),
        0x5a => (4, 65536),
        _ => return Err(INVALID),
    };
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes[4 - width..]).map_err(error)?;
    let size = u32::from_be_bytes(bytes) as usize;
    if !(minimum..=MAX_OBJECT).contains(&size) {
        return Err(INVALID);
    }
    Ok(size)
}

struct Sequence {
    header: [u8; HEADER],
    count: usize,
    input: std::io::Take<BufReader<File>>,
}

impl Sequence {
    fn open(path: &Path) -> Result<Self> {
        platform::single_file(path)?;
        let (mut file, length) = platform::regular(path)?;
        let remaining = length.checked_sub(HEADER as u64).ok_or(INVALID)?;
        let mut header = [0; HEADER];
        file.read_exact(&mut header).map_err(|_| IO)?;
        if !header.starts_with(MAGIC) {
            return Err(UNSUPPORTED);
        }
        header[..MAGIC.len()].copy_from_slice(format::MAGIC);
        let count = Fields::parse(&header)?.count;
        if !(2 * count as u64..=(MAX_OBJECT as u64 + 5) * count as u64).contains(&remaining) {
            return Err(INVALID);
        }
        let input = BufReader::with_capacity(stream_capacity(count), file).take(remaining);
        Ok(Self {
            header,
            count,
            input,
        })
    }

    fn packets(mut self, mut visit: impl FnMut(usize, Address, &[u8]) -> Result<()>) -> Result<()> {
        let mut scratch = Vec::new();
        let mut last = None;
        for i in 0..self.count {
            let size = read_size(&mut self.input)?;
            if size as u64 > self.input.limit() {
                return Err(INVALID);
            }
            let (packet, id) = read_packet(&mut self.input, size, &mut scratch)?;
            if last.is_some_and(|prior| prior >= id) {
                return Err(INVALID);
            }
            last = Some(id);
            visit(i, id, packet)?;
        }
        if self.input.limit() != 0 {
            return Err(INVALID);
        }
        Ok(())
    }

    fn verify(self, index: &Index) -> Result<()> {
        if self.header != index.header {
            return Err(INVALID);
        }
        self.packets(|i, id, packet| {
            let (expected, span) = &index.objects[i];
            if id != *expected || packet.len() != span.size as usize {
                return Err(INVALID);
            }
            Ok(())
        })
    }

    fn restore(self, out: &mut BufWriter<File>) -> Result<()> {
        // Leave room for the index, then fill it from the hashes of the streamed packets.
        let size = format::directory_size(self.count);
        let mut directory = Vec::with_capacity(size);
        directory.extend_from_slice(&self.header);
        out.seek(SeekFrom::Start(size as u64)).map_err(|_| IO)?;
        self.packets(|_, id, packet| {
            format::push_row(&mut directory, &id, packet.len() as u32);
            out.write_all(packet).map_err(|_| IO)
        })?;
        format::check_digest(&directory)?;
        out.rewind().map_err(|_| IO)?;
        out.write_all(&directory).map_err(|_| IO)
    }
}

fn publish(
    destination: &Path,
    count: usize,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<()>,
    verify: impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    let (path, directory) = FileStore::location(destination)?;
    if present(&path)? {
        return Err("output_exists");
    }
    let (file, staged) = staging::create_staged(&path)?;
    let mut out = BufWriter::with_capacity(stream_capacity(count), file);
    write(&mut out)?;
    let file = out.into_inner().map_err(|_| IO)?;
    file.sync_all().map_err(|_| IO)?;
    platform::close(file)?;
    verify(staged.path())?;

    let lock = directory.lock()?;
    staged.publish_new(&path)?;
    #[cfg(unix)]
    platform::single_file(&path).map_err(|_| COMMIT_UNCERTAIN)?;
    #[cfg(windows)]
    verify(&path).map_err(|_| COMMIT_UNCERTAIN)?;
    sync_directory(&lock).map_err(|_| COMMIT_UNCERTAIN)
}

impl FileStore {
    /// Back up one committed package to a new private file. This includes all earlier
    /// generations and unreferenced objects. Unpublished drafts stay on this handle.
    /// Keep the trusted checkpoint and credentials separately.
    pub fn export_sequence(&self, destination: &Path) -> Result<()> {
        let package = self.state()?.current(&self.path, Check::Index)?.ok_or(IO)?;
        let index = &package.index;
        publish(
            destination,
            index.objects.len(),
            |out| {
                out.write_all(MAGIC).map_err(|_| IO)?;
                out.write_all(&index.header[MAGIC.len()..])
                    .map_err(|_| IO)?;
                let mut input = package.payloads()?;
                let mut scratch = Vec::new();
                for (id, span) in &index.objects {
                    let packet = span.checked(&mut input, id, &mut scratch)?;
                    write_size(out, span.size)?;
                    out.write_all(packet).map_err(|_| IO)?;
                }
                Ok(())
            },
            |path| Sequence::open(path)?.verify(index),
        )
    }

    /// Rebuild the original package at an absent path in a trusted private directory.
    /// This checks transport integrity. Reopen against a separately trusted checkpoint
    /// and verify the contents before accepting this version.
    pub fn restore_sequence(source: &Path, destination: &Path) -> Result<()> {
        let (source, _) = Self::location(source)?;
        let sequence = Sequence::open(&source)?;
        let header = sequence.header;
        publish(
            destination,
            sequence.count,
            |out| sequence.restore(out),
            |path| {
                let package = Package::open(path, None)?;
                if package.index.header != header {
                    return Err(INVALID);
                }
                package.verify()
            },
        )
    }
}
