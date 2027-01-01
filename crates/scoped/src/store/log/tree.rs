//! A persistent radix tree on raw object digests. A batch rewrites each affected page once.

use super::blocks::{Appender, Block, Digest, Span, take};
use super::bulk::{MergedRows, StagedPackets};
use crate::store::common::MAX_OBJECT;
use std::collections::VecDeque;
use std::fs::File;
use vault_base::{INVALID, IO, Result, UNSUPPORTED, crypto};

const LEAF: u8 = 0;
const BRANCH: u8 = 1;
const CAPACITY: usize = 64;
pub(super) const MAX_PAGE: usize = 1 + CAPACITY * (32 + 12);

#[derive(Default, Clone, Copy)]
struct Prefix {
    bytes: Digest,
    depth: usize,
}

impl Prefix {
    fn matches(&self, id: &Digest) -> bool {
        let n = self.depth / 2;
        id[..n] == self.bytes[..n]
            && (self.depth.is_multiple_of(2) || id[n] >> 4 == self.bytes[n] >> 4)
    }

    fn digit(&self, id: &Digest) -> u8 {
        let pair = id[self.depth / 2];
        if self.depth.is_multiple_of(2) {
            pair >> 4
        } else {
            pair & 15
        }
    }

    fn child(mut self, digit: u8) -> Self {
        self.bytes[self.depth / 2] |= if self.depth.is_multiple_of(2) {
            digit << 4
        } else {
            digit
        };
        self.depth += 1;
        self
    }

    fn can_branch(&self) -> bool {
        self.depth < self.bytes.len() * 2
    }
}

#[derive(Clone, Copy)]
struct Packet {
    id: Digest,
    span: Span,
    staged: bool,
}

enum Page {
    Leaf(Vec<Packet>),
    Branch(Vec<(u8, Block)>),
}

impl Page {
    fn read(file: &File, block: Block, prefix: Prefix) -> Result<Self> {
        let bytes = block.span.read(file, &block.digest)?;
        let mut input = bytes.as_slice();
        let [kind] = take(&mut input)?;
        if input.is_empty() {
            return Err(INVALID);
        }
        match kind {
            LEAF => {
                let mut packets = Vec::with_capacity(input.len() / 44);
                let mut previous = None;
                while !input.is_empty() {
                    let id = take(&mut input)?;
                    if !prefix.matches(&id) || previous >= Some(id) {
                        return Err(INVALID);
                    }
                    let span = Span::decode(&mut input, MAX_OBJECT, block.span.offset)?;
                    packets.push(Packet {
                        id,
                        span,
                        staged: false,
                    });
                    previous = Some(id);
                }
                Ok(Self::Leaf(packets))
            }
            BRANCH if prefix.can_branch() => {
                let mut children = Vec::with_capacity(input.len() / 45);
                let mut previous = None;
                while !input.is_empty() {
                    let [digit] = take(&mut input)?;
                    if digit > 15 || previous >= Some(digit) {
                        return Err(INVALID);
                    }
                    let child = Block::decode(&mut input, MAX_PAGE, block.span.offset)?;
                    children.push((digit, child));
                    previous = Some(digit);
                }
                Ok(Self::Branch(children))
            }
            _ => Err(INVALID),
        }
    }
}

pub(super) fn find(file: &File, mut block: Block, id: &Digest) -> Result<Option<Span>> {
    let mut prefix = Prefix::default();
    loop {
        match Page::read(file, block, prefix)? {
            Page::Leaf(packets) => {
                return Ok(packets
                    .binary_search_by_key(id, |p| p.id)
                    .ok()
                    .map(|i| packets[i].span));
            }
            Page::Branch(children) => {
                let digit = prefix.digit(id);
                let Some((_, child)) = children.into_iter().find(|&(d, _)| d == digit) else {
                    return Ok(None);
                };
                prefix = prefix.child(digit);
                block = child;
            }
        }
    }
}

struct Writer<'a, 'b> {
    out: &'a mut Appender<'b>,
    saved: Option<&'a File>,
    pending: &'a File,
    added: u32,
}

impl Writer<'_, '_> {
    fn saved(&self) -> Result<&File> {
        self.saved.ok_or(INVALID)
    }

    fn page(&mut self, bytes: &[u8]) -> Result<Block> {
        Ok(Block {
            span: self.out.write(bytes)?,
            digest: crypto::sha256(bytes)?,
        })
    }

    fn leaf(&mut self, packets: &[Packet]) -> Result<Block> {
        let mut bytes = Vec::with_capacity(1 + packets.len() * 44);
        bytes.push(LEAF);
        for packet in packets {
            bytes.extend_from_slice(&packet.id);
            let span = if packet.staged {
                let checked = packet.span.read(self.pending, &packet.id)?;
                self.added = self.added.checked_add(1).ok_or(UNSUPPORTED)?;
                self.out.write(&checked)?
            } else {
                packet.span
            };
            span.encode(&mut bytes);
        }
        self.page(&bytes)
    }

    fn branch(
        &mut self,
        prefix: Prefix,
        children: Vec<(u8, Block)>,
        mut packets: &[Packet],
    ) -> Result<Block> {
        if !prefix.can_branch() {
            return Err(INVALID);
        }
        let mut bytes = vec![BRANCH];
        let mut existing = children.into_iter().peekable();
        for digit in 0..16 {
            let old = existing
                .next_if(|&(d, _)| d == digit)
                .map(|(_, block)| block);
            let count = packets.partition_point(|p| prefix.digit(&p.id) == digit);
            let (updates, rest) = packets.split_at(count);
            packets = rest;
            let child = if updates.is_empty() {
                let Some(child) = old else { continue };
                child
            } else {
                self.rewrite(prefix.child(digit), old, updates)?
            };
            bytes.push(digit);
            child.encode(&mut bytes);
        }
        self.page(&bytes)
    }

    // One packet beyond leaf capacity decides whether this prefix must split.
    fn build(
        &mut self,
        prefix: Prefix,
        rows: &mut MergedRows<'_>,
        window: &mut VecDeque<Packet>,
    ) -> Result<Block> {
        while window.len() <= CAPACITY {
            let Some((id, span)) = rows.next()? else {
                break;
            };
            window.push_back(Packet {
                id,
                span,
                staged: true,
            });
        }
        let count = window.partition_point(|p| prefix.matches(&p.id));
        if count == 0 {
            return Err(INVALID);
        }
        if count <= CAPACITY {
            let block = self.leaf(&window.make_contiguous()[..count])?;
            window.drain(..count);
            return Ok(block);
        }
        if !prefix.can_branch() {
            return Err(INVALID);
        }
        let mut bytes = vec![BRANCH];
        while let Some(packet) = window.front()
            && prefix.matches(&packet.id)
        {
            let digit = prefix.digit(&packet.id);
            let child = self.build(prefix.child(digit), rows, window)?;
            bytes.push(digit);
            child.encode(&mut bytes);
        }
        self.page(&bytes)
    }

    fn rewrite(&mut self, prefix: Prefix, old: Option<Block>, updates: &[Packet]) -> Result<Block> {
        let mut combined;
        let packets = if let Some(block) = old {
            match Page::read(self.saved()?, block, prefix)? {
                Page::Branch(children) => return self.branch(prefix, children, updates),
                Page::Leaf(saved) => {
                    combined = Vec::with_capacity(saved.len() + updates.len());
                    let mut prior = saved.into_iter().peekable();
                    for upload in updates {
                        while let Some(packet) = prior.next_if(|p| p.id < upload.id) {
                            combined.push(packet);
                        }
                        if let Some(existing) = prior.next_if(|p| p.id == upload.id) {
                            let staged = upload.span.read(self.pending, &upload.id)?;
                            if existing.span.read(self.saved()?, &existing.id)? != staged {
                                return Err(INVALID);
                            }
                            combined.push(existing);
                        } else {
                            combined.push(*upload);
                        }
                    }
                    combined.extend(prior);
                    &combined
                }
            }
        } else {
            updates
        };
        if packets.len() <= CAPACITY {
            self.leaf(packets)
        } else {
            self.branch(prefix, Vec::new(), packets)
        }
    }
}

pub(super) fn append(
    out: &mut Appender<'_>,
    current: Option<(&File, Block)>,
    pending: Option<&mut StagedPackets>,
) -> Result<(Block, u32)> {
    let Some(pending) = pending.filter(|p| p.len() != 0) else {
        return Ok((current.ok_or(IO)?.1, 0));
    };
    if pending.has_runs() {
        if current.is_some() {
            return Err(INVALID);
        }
        let count = pending.len();
        let (file, mut rows) = pending.merged()?;
        let mut writer = Writer {
            out,
            saved: None,
            pending: file,
            added: 0,
        };
        let root = writer.build(
            Prefix::default(),
            &mut rows,
            &mut VecDeque::with_capacity(CAPACITY + 1),
        )?;
        if writer.added as usize != count {
            return Err(INVALID);
        }
        return Ok((root, writer.added));
    }
    let uploads: Vec<_> = pending
        .objects
        .iter()
        .map(|(&id, &span)| Packet {
            id,
            span,
            staged: true,
        })
        .collect();
    let mut writer = Writer {
        out,
        saved: current.map(|(file, _)| file),
        pending: pending.reader()?,
        added: 0,
    };
    let root = writer.rewrite(Prefix::default(), current.map(|(_, root)| root), &uploads)?;
    Ok((root, writer.added))
}

struct Inspection {
    before: u64,
    cursor: Option<u64>,
    count: u32,
}

impl Inspection {
    fn advance(&mut self, span: Span) -> Result<()> {
        if let Some(cursor) = &mut self.cursor {
            if *cursor != span.offset {
                return Err(INVALID);
            }
            *cursor = span.end()?;
        }
        Ok(())
    }

    fn visit(&mut self, file: &File, block: Block, prefix: Prefix) -> Result<()> {
        if block.span.end()? <= self.before {
            return Ok(());
        }
        match Page::read(file, block, prefix)? {
            Page::Leaf(packets) => {
                for packet in packets {
                    if packet.span.end()? <= self.before {
                        continue;
                    }
                    self.advance(packet.span)?;
                    packet.span.read(file, &packet.id)?;
                    self.count = self.count.checked_add(1).ok_or(INVALID)?;
                }
            }
            Page::Branch(children) => {
                for (digit, child) in children {
                    self.visit(file, child, prefix.child(digit))?;
                }
            }
        }
        self.advance(block.span)
    }
}

// The writer emits each changed subtree before its parent, in ascending digit order.
pub(super) fn check_append(
    file: &File,
    root: Block,
    prior_end: u64,
    start: u64,
    end: u64,
) -> Result<u32> {
    let mut check = Inspection {
        before: prior_end,
        cursor: Some(start),
        count: 0,
    };
    check.visit(file, root, Prefix::default())?;
    if check.cursor != Some(end) {
        return Err(INVALID);
    }
    Ok(check.count)
}

pub(super) fn inspect(file: &File, root: Block) -> Result<u32> {
    let mut check = Inspection {
        before: 0,
        cursor: None,
        count: 0,
    };
    check.visit(file, root, Prefix::default())?;
    Ok(check.count)
}
