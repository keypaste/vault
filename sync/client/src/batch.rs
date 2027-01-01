//! One request-proof identity and an isolated batch for one group generation.
use super::{Receipt, http::Transport, journal::validate};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, collections::BTreeMap};
use vault::{
    INVALID, Result, UNSUPPORTED,
    scoped::{Checkpoint, Id, Scope, Store},
};
use vault_base::{LIMIT, crypto};

const MAX_PACKET: usize = LIMIT + 128;

#[derive(Serialize)]
struct Frame<'a> {
    scope: String,
    generation: String,
    writer: String,
    batch: String,
    message: Message<'a>,
}
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Message<'a> {
    Head,
    Stage {
        items: Vec<Upload<'a>>,
    },
    Read {
        published: bool,
        ids: &'a [String],
    },
    Put {
        id: &'a str,
        data: String,
    },
    Get {
        id: &'a str,
        published: bool,
    },
    Commit {
        expected: Option<&'a str>,
        next: &'a str,
        rotate: bool,
    },
    Abort,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    head: Option<String>,
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    writer: Option<String>,
    sequence: u64,
}
#[derive(Serialize)]
struct Upload<'a> {
    id: &'a str,
    data: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packets {
    items: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    data: String,
}

// Per-verification, ciphertext only. Never let a staged read substitute for a published one.
#[derive(Default)]
struct Cache {
    bytes: usize,
    packets: BTreeMap<([u8; 32], bool), Vec<u8>>,
}

pub(crate) struct Batch<'a> {
    transport: &'a Transport<'a>,
    scope: Scope,
    writer: [u8; 32],
    pub(crate) id: Id,
    cache: RefCell<Cache>,
}
impl<'a> Batch<'a> {
    pub(crate) fn new(
        transport: &'a Transport<'a>,
        scope: Scope,
        writer: [u8; 32],
        id: Id,
    ) -> Result<Self> {
        validate(scope)?;
        if writer == [0; 32] || writer == transport.proof.public_key() {
            return Err(INVALID);
        }
        Ok(Self {
            transport,
            scope,
            writer,
            id,
            cache: Default::default(),
        })
    }
    fn call(&self, message: Message<'_>) -> Result<Vec<u8>> {
        let commit = matches!(message, Message::Commit { .. });
        let scope = self.scope;
        let frame = Frame {
            scope: format!(
                "{}/{}/{}",
                scope.owner.hex(),
                scope.vault.hex(),
                scope.group.hex()
            ),
            generation: scope.generation.to_string(),
            writer: crypto::hex(&self.writer),
            batch: self.id.hex(),
            message,
        };
        self.transport
            .post(&serde_json::to_vec(&frame).map_err(|_| INVALID)?, commit)
    }
    pub(crate) fn observe(&self) -> Result<Option<Receipt>> {
        let bytes = self.call(Message::Head)?;
        let head: Head = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        match (head.head, head.writer, head.sequence) {
            (None, None, 0) => Ok(None),
            (Some(head), Some(writer), sequence) => {
                let pin = Checkpoint::from_parts(crypto::unhex(&head)?, crypto::unhex(&writer)?);
                let receipt = Receipt {
                    scope: self.scope,
                    pin,
                    sequence,
                };
                receipt.valid()?;
                Ok(Some(receipt))
            }
            _ => Err(INVALID),
        }
    }
    fn fetch(&self, id: &str, published: bool) -> Result<Vec<u8>> {
        let expected = crypto::unhex::<32>(id)?;
        let key = (expected, published);
        if let Some(bytes) = self.cache.borrow().packets.get(&key) {
            return Ok(bytes.clone());
        }
        let result = self.call(Message::Get { id, published })?;
        let packet: Packet = serde_json::from_slice(&result).map_err(|_| INVALID)?;
        self.decode(key, &packet.data)
    }
    fn decode(&self, key: ([u8; 32], bool), encoded: &str) -> Result<Vec<u8>> {
        if encoded.len() > MAX_PACKET.div_ceil(3) * 4 {
            return Err(UNSUPPORTED);
        }
        let data = STANDARD.decode(encoded).map_err(|_| INVALID)?;
        if !(1..=MAX_PACKET).contains(&data.len()) || crypto::sha256(&data)? != key.0 {
            return Err(INVALID);
        }
        let mut count = self.transport.traffic.get();
        count.downloaded_packets += 1;
        count.downloaded_bytes += data.len() as u64;
        self.transport.traffic.set(count);
        let mut cache = self.cache.borrow_mut();
        if cache.bytes + data.len() <= 1024 * 1024 && cache.packets.len() < 256 {
            cache.bytes += data.len();
            cache.packets.insert(key, data.clone());
        }
        Ok(data)
    }
    pub(crate) fn read_many(&self, ids: &[String], published: bool) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        if ids.len() > ITEMS {
            return Err(UNSUPPORTED);
        }
        let result = self.call(Message::Read { published, ids })?;
        if result.len() > 1_400_000 {
            return Err(UNSUPPORTED);
        }
        let packets: Packets = serde_json::from_slice(&result).map_err(|_| INVALID)?;
        if packets.items.len() != ids.len() {
            return Err(INVALID);
        }
        let mut total = 0;
        for (id, item) in ids.iter().zip(packets.items) {
            total += self.decode((crypto::unhex(id)?, published), &item)?.len();
            if total > BYTES {
                return Err(UNSUPPORTED);
            }
        }
        Ok(())
    }

    fn stage_many(&self, data: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        let items = data
            .iter()
            .map(|(id, bytes)| Upload {
                id,
                data: STANDARD.encode(bytes),
            })
            .collect();
        if self.call(Message::Stage { items })? != b"{}" {
            return Err(INVALID);
        }
        let mut count = self.transport.traffic.get();
        count.uploaded_packets += data.len() as u64;
        count.uploaded_bytes += data.values().map(|v| v.len() as u64).sum::<u64>();
        self.transport.traffic.set(count);
        self.read_many(&data.keys().cloned().collect::<Vec<_>>(), false)
    }

    pub(crate) fn commit(&self, old: Option<Receipt>, next: Receipt) -> Result<()> {
        if next.pin.writer() != self.writer {
            return Err(INVALID);
        }
        let expected = old.map(|r| r.pin.address());
        self.call(Message::Commit {
            expected: expected.as_deref(),
            next: &next.pin.address(),
            rotate: next.scope != self.scope,
        })?;
        Ok(())
    }
    pub(crate) fn abort(&self) -> Result<()> {
        if self.call(Message::Abort)? != b"{}" {
            return Err(INVALID);
        }
        Ok(())
    }
}

impl Store for Batch<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.fetch(id, false)
    }
    fn get_published(&self, id: &str) -> Result<Vec<u8>> {
        self.fetch(id, true)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        if group != self.scope.group.hex() {
            return Err(INVALID);
        }
        Ok(self.observe()?.map(|r| r.pin.address()))
    }
    fn put(&self, id: &str, data: &[u8]) -> Result<()> {
        if !(1..=MAX_PACKET).contains(&data.len()) || crypto::fingerprint(data)? != id {
            return Err(INVALID);
        }
        let reply = self.call(Message::Put {
            id,
            data: STANDARD.encode(data),
        })?;
        if reply != b"{}" {
            return Err(INVALID);
        }
        let mut count = self.transport.traffic.get();
        count.uploaded_packets += 1;
        count.uploaded_bytes += data.len() as u64;
        self.transport.traffic.set(count);
        Ok(())
    }
    // Only the client can publish after its independent journal has been flushed.
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(INVALID)
    }
}
// Bound one round trip and keep oversized packets on the single-packet transport.
const ITEMS: usize = 64;
const BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct Buffer {
    bytes: usize,
    packets: BTreeMap<String, Vec<u8>>,
}

/// This buffer is local staging only. finish() uploads and reads every buffered packet
/// through the server before journal preparation, approval or publication.
pub(crate) struct Outbox<'a> {
    batch: &'a Batch<'a>,
    buffer: RefCell<Buffer>,
}

impl<'a> Outbox<'a> {
    pub(crate) fn new(batch: &'a Batch<'a>) -> Self {
        Self {
            batch,
            buffer: Default::default(),
        }
    }
    pub(crate) fn finish(self) -> Result<Vec<String>> {
        let packets = self.buffer.into_inner().packets;
        if packets.is_empty() {
            return Ok(Vec::new());
        }
        self.batch.stage_many(&packets)?;
        // Hint only. The published check verifies every address with fresh reads.
        Ok(packets.into_keys().collect())
    }
}

impl Store for Outbox<'_> {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        if let Some(data) = self.buffer.borrow().packets.get(id) {
            return Ok(data.clone());
        }
        self.batch.get(id)
    }
    fn get_published(&self, id: &str) -> Result<Vec<u8>> {
        self.batch.get_published(id)
    }
    fn head(&self, group: &str) -> Result<Option<String>> {
        self.batch.head(group)
    }
    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() > BYTES {
            return self.batch.put(id, bytes);
        }
        if bytes.is_empty() || crypto::fingerprint(bytes)? != id {
            return Err(INVALID);
        }
        let mut buffer = self.buffer.borrow_mut();
        if let Some(known) = buffer.packets.get(id) {
            return if known == bytes { Ok(()) } else { Err(INVALID) };
        }
        if buffer.packets.len() == ITEMS || buffer.bytes + bytes.len() > BYTES {
            self.batch.stage_many(&buffer.packets)?;
            buffer.packets.clear();
            buffer.bytes = 0;
        }
        buffer.packets.insert(id.to_owned(), bytes.to_vec());
        buffer.bytes += bytes.len();
        Ok(())
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err(INVALID)
    }
}
