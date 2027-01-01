//! Private packet staging. Large first publications spill sorted runs of addresses and extents.

use super::blocks::{Block, Digest, Span, take};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, btree_map};
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;
use vault_base::staging::{self, Staged};
use vault_base::{INVALID, IO, Result, UNSUPPORTED, crypto};

pub(super) const MAX_UPLOADS: usize = 262_144;
const MAX_RUNS: usize = 128;
pub(super) const BULK_LIMIT: usize = MAX_RUNS * MAX_UPLOADS;
const ROW: usize = 32 + 8 + 4;
const BLOCK_ROWS: usize = 256;

pub(super) struct StagedPackets {
    file: BufWriter<File>,
    _staged: Staged,
    pub(super) objects: BTreeMap<Digest, Span>,
    end: u64,
    at_end: bool,
    index: Option<BulkIndex>,
}

impl StagedPackets {
    pub(super) fn new(path: &Path, run_size: Option<usize>) -> Result<Self> {
        let (file, staged) = staging::create_staged(path)?;
        Ok(Self {
            file: BufWriter::with_capacity(64 * 1024, file),
            _staged: staged,
            objects: BTreeMap::new(),
            end: 0,
            at_end: true,
            index: run_size
                .map(|size| BulkIndex::new(path, size))
                .transpose()?,
        })
    }

    pub(super) fn reader(&mut self) -> Result<&File> {
        self.at_end = false;
        self.file.flush().map_err(|_| IO)?;
        Ok(self.file.get_ref())
    }

    pub(super) fn len(&self) -> usize {
        self.objects.len() + self.index.as_ref().map_or(0, BulkIndex::len)
    }

    pub(super) fn has_runs(&self) -> bool {
        self.index
            .as_ref()
            .is_some_and(|index| !index.runs.is_empty())
    }

    pub(super) fn merged(&mut self) -> Result<(&File, MergedRows<'_>)> {
        self.reader()?;
        let index = self.index.as_ref().ok_or(INVALID)?;
        Ok((
            self.file.get_ref(),
            MergedRows::new(index, &self.objects, self.end)?,
        ))
    }

    pub(super) fn span(&self, id: &Digest) -> Result<Option<Span>> {
        if let Some(&span) = self.objects.get(id) {
            return Ok(Some(span));
        }
        if let Some(index) = &self.index {
            for run in &index.runs {
                if let Some(span) = run.find(&index.file, id, self.end)? {
                    return Ok(Some(span));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn get(&mut self, id: &Digest) -> Result<Option<Vec<u8>>> {
        let Some(span) = self.span(id)? else {
            return Ok(None);
        };
        let bytes = span.read(self.reader()?, id)?;
        self.at_end = span.end()? == self.end;
        Ok(Some(bytes))
    }

    pub(super) fn put(&mut self, id: Digest, bytes: &[u8]) -> Result<()> {
        if let Some(known) = self.get(&id)? {
            return if known == bytes { Ok(()) } else { Err(INVALID) };
        }
        if self.objects.len() == self.index.as_ref().map_or(MAX_UPLOADS, |i| i.run_size) {
            self.index
                .as_mut()
                .ok_or(UNSUPPORTED)?
                .spill(&self.objects)?;
            self.objects.clear();
        }
        let span = Span {
            offset: self.end,
            size: bytes.len() as u32,
        };
        // A read or a failed write can leave the staging cursor away from the next packet.
        if !self.at_end {
            self.file.seek(SeekFrom::Start(self.end)).map_err(|_| IO)?;
        }
        self.at_end = false;
        self.file.write_all(bytes).map_err(|_| IO)?;
        self.at_end = true;
        self.end = span.end()?;
        self.objects.insert(id, span);
        #[cfg(test)]
        crate::interruption::hit("log object staged");
        Ok(())
    }
}

struct BulkIndex {
    file: File,
    _staged: Staged,
    run_size: usize,
    runs: Vec<SortedRun>,
}

impl BulkIndex {
    fn new(path: &Path, run_size: usize) -> Result<Self> {
        if !(1..=MAX_UPLOADS).contains(&run_size) {
            return Err(UNSUPPORTED);
        }
        let (file, staged) = staging::create_staged(path)?;
        Ok(Self {
            file,
            _staged: staged,
            run_size,
            runs: Vec::new(),
        })
    }

    fn len(&self) -> usize {
        self.run_size * self.runs.len()
    }

    fn spill(&mut self, objects: &BTreeMap<Digest, Span>) -> Result<()> {
        // The last run stays in memory for new uploads and publication retries.
        if self.runs.len() + 1 >= MAX_RUNS {
            return Err(UNSUPPORTED);
        }
        let offset = self.len() as u64 * ROW as u64;
        self.file.seek(SeekFrom::Start(offset)).map_err(|_| IO)?;
        let run = SortedRun::write(&mut self.file, offset, objects)?;
        self.runs.push(run);
        Ok(())
    }
}

// The filter only rules out absent addresses. A possible match always checks the whole digest.
fn probes(id: &Digest, words: usize) -> impl Iterator<Item = (usize, u64)> {
    id.as_chunks::<4>().0.iter().map(move |&part| {
        let value = u32::from_be_bytes(part) as usize;
        ((value >> 6) % words, 1u64 << (value & 63))
    })
}

struct SortedRun {
    first: Digest,
    filter: Vec<u64>,
    blocks: Vec<(Digest, Block)>,
}

impl SortedRun {
    fn write(file: &mut File, mut offset: u64, objects: &BTreeMap<Digest, Span>) -> Result<Self> {
        let mut filter = vec![0; objects.len().div_ceil(4)];
        let mut blocks = Vec::with_capacity(objects.len().div_ceil(BLOCK_ROWS));
        let mut bytes = Vec::with_capacity(BLOCK_ROWS * ROW);
        for (i, (&id, &span)) in objects.iter().enumerate() {
            for (word, bit) in probes(&id, filter.len()) {
                filter[word] |= bit;
            }
            bytes.extend_from_slice(&id);
            span.encode(&mut bytes);
            if bytes.len() == BLOCK_ROWS * ROW || i + 1 == objects.len() {
                let span = Span {
                    offset,
                    size: bytes.len() as u32,
                };
                let digest = crypto::sha256(&bytes)?;
                file.write_all(&bytes).map_err(|_| IO)?;
                blocks.push((id, Block { span, digest }));
                offset = span.end()?;
                bytes.clear();
            }
        }
        Ok(Self {
            first: *objects.first_key_value().ok_or(INVALID)?.0,
            filter,
            blocks,
        })
    }

    fn find(&self, file: &File, id: &Digest, end: u64) -> Result<Option<Span>> {
        if id < &self.first
            || id > &self.blocks.last().ok_or(INVALID)?.0
            || probes(id, self.filter.len()).any(|(word, bit)| self.filter[word] & bit == 0)
        {
            return Ok(None);
        }
        let index = self.blocks.partition_point(|(last, _)| last < id);
        let (_, block) = self.blocks.get(index).ok_or(INVALID)?;
        let bytes = block.span.read(file, &block.digest)?;
        let rows = bytes.as_chunks::<ROW>().0;
        let Ok(i) = rows.binary_search_by(|row| row[..32].cmp(id)) else {
            return Ok(None);
        };
        Span::staged(&mut &rows[i][32..], end).map(Some)
    }
}

struct RunCursor<'a> {
    blocks: std::slice::Iter<'a, (Digest, Block)>,
    bytes: Vec<u8>,
    offset: usize,
}

impl RunCursor<'_> {
    fn next(&mut self, file: &File, end: u64) -> Result<Option<(Digest, Span)>> {
        if self.offset == self.bytes.len() {
            let Some((_, block)) = self.blocks.next() else {
                return Ok(None);
            };
            self.bytes = block.span.read(file, &block.digest)?;
            self.offset = 0;
        }
        let mut row = &self.bytes[self.offset..];
        self.offset += ROW;
        Ok(Some((take(&mut row)?, Span::staged(&mut row, end)?)))
    }
}

// Merge one checked block per on-disk run with the still-editable in-memory tail.
pub(super) struct MergedRows<'a> {
    file: &'a File,
    end: u64,
    tail: btree_map::Iter<'a, Digest, Span>,
    cursors: Vec<RunCursor<'a>>,
    queue: BinaryHeap<Reverse<(Digest, usize, Span)>>,
    previous: Option<Digest>,
}

impl<'a> MergedRows<'a> {
    fn new(index: &'a BulkIndex, objects: &'a BTreeMap<Digest, Span>, end: u64) -> Result<Self> {
        let mut rows = Self {
            file: &index.file,
            end,
            tail: objects.iter(),
            cursors: index
                .runs
                .iter()
                .map(|run| RunCursor {
                    blocks: run.blocks.iter(),
                    bytes: Vec::new(),
                    offset: 0,
                })
                .collect(),
            queue: BinaryHeap::new(),
            previous: None,
        };
        for i in 0..=rows.cursors.len() {
            rows.advance(i)?;
        }
        Ok(rows)
    }

    fn advance(&mut self, i: usize) -> Result<()> {
        let next = if i == self.cursors.len() {
            self.tail.next().map(|(&id, &span)| (id, span))
        } else {
            self.cursors[i].next(self.file, self.end)?
        };
        if let Some((id, span)) = next {
            self.queue.push(Reverse((id, i, span)));
        }
        Ok(())
    }

    pub(super) fn next(&mut self) -> Result<Option<(Digest, Span)>> {
        let Some(Reverse((id, i, span))) = self.queue.pop() else {
            return Ok(None);
        };
        if self.previous >= Some(id) {
            return Err(INVALID);
        }
        self.previous = Some(id);
        self.advance(i)?;
        Ok(Some((id, span)))
    }
}
