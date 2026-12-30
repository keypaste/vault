//! The head is the publication point. Every referenced object is immutable.
use super::{
    CodeBook, Files, Grant, Group, Keyring, Store,
    objects::{self, Kind},
    store::check_id,
};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED, Vault,
    buffer::Buffer,
    crypto, model,
    recovery::{COMMIT_UNCERTAIN, STALE},
    storage,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

const MAX_ADVANCE: u64 = 256;
const MISSING: &str = "missing_group";

/// Objects uploaded by one commit. Parts uploaded by attach_external and the
/// 64-byte head pointer are separate. A clean draft writes zero objects.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Commit {
    pub version: String,
    pub changed_records: usize,
    pub written_objects: usize,
    pub written_bytes: usize,
}

mod codec;
use codec::record_id;

#[derive(Clone, PartialEq, Eq, zeroize::ZeroizeOnDrop)]
struct Part {
    object: [u8; 32],
    length: usize,
    digest: [u8; 32],
}

#[derive(PartialEq, Eq)]
struct Row {
    id: [u8; 16],
    part: Part,
}

struct Manifest {
    merged: bool,
    sequence: u64,
    parent: String,
    catalog: Part,
    records: Vec<Row>,
    files: Part,
    codes: Part,
}

// Reconstruct the v1 document without copying its project settings or binary values.
#[derive(serde::Serialize)]
struct Catalog<'a> {
    id: &'a str,
    required: &'a [String],
    records: &'a [model::Record],
    projects: &'a [model::Project],
    blobs: &'a [model::Blob],
    extras: &'a [model::Extra],
}

fn catalog(doc: &model::Vault) -> Result<Buffer> {
    storage::encode(&Catalog {
        id: &doc.id,
        required: &doc.required,
        records: &[],
        projects: &doc.projects,
        blobs: &doc.blobs,
        extras: &doc.extras,
    })
}

impl Part {
    fn validate(&self) -> Result<()> {
        if !(1..=LIMIT).contains(&self.length) {
            return Err(UNSUPPORTED);
        }
        Ok(())
    }

    fn matches(&self, clear: &[u8]) -> Result<bool> {
        Ok(self.length == clear.len() && self.digest == crypto::sha256(clear)?)
    }

    fn record(
        &self,
        store: &dyn Store,
        grant: &Grant,
        scratch: &mut Option<Buffer>,
    ) -> Result<model::Record> {
        if scratch.as_ref().is_none_or(|buf| buf.len() < self.length) {
            // Each authenticated length is bounded by LIMIT. Release the old pages before growing.
            drop(scratch.take());
            *scratch = Some(Buffer::new(self.length.next_power_of_two())?);
        }
        let bytes = &mut scratch.as_deref_mut().ok_or(INVALID)?[..self.length];
        objects::read_into(
            store,
            grant,
            Kind::Record,
            &crypto::hex(&self.object),
            bytes,
        )?;
        if !self.matches(bytes)? {
            return Err(INVALID);
        }
        let record = json(bytes);
        crypto::wipe(bytes);
        record
    }

    fn read<T>(
        &self,
        store: &dyn Store,
        grant: &Grant,
        kind: Kind,
        cached: Option<Buffer>,
        decode: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        if let Some(bytes) = cached.as_deref()
            && self.matches(bytes)?
        {
            return decode(bytes);
        }
        drop(cached);
        let bytes = objects::read(store, grant, kind, &crypto::hex(&self.object))?;
        if !self.matches(&bytes)? {
            return Err(INVALID);
        }
        decode(&bytes)
    }
}

fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| INVALID)
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        match self.sequence {
            0 => return Err(INVALID),
            1 if self.parent.is_empty() && !self.merged => (),
            1 => return Err(INVALID),
            _ => check_id(&self.parent, 64)?,
        }
        if self.records.len() > model::MAX_RECORDS {
            return Err(UNSUPPORTED);
        }
        self.catalog.validate()?;
        self.files.validate()?;
        self.codes.validate()?;
        let mut size = self.catalog.length + self.records.len().saturating_sub(1);
        let mut ids = HashSet::with_capacity(self.records.len());
        for row in &self.records {
            if !ids.insert(&row.id) {
                return Err(INVALID);
            }
            row.part.validate()?;
            size += row.part.length;
            if size > LIMIT {
                return Err(UNSUPPORTED);
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Base {
    pub(super) head: String,
    manifest: Arc<Manifest>,
}

impl Base {
    pub(super) fn read(store: &dyn Store, grant: &Grant, head: &str) -> Result<Self> {
        let clear = objects::read(store, grant, Kind::Manifest, head)?;
        let manifest = Manifest::decode(&clear)?;
        Ok(Self {
            head: head.to_owned(),
            manifest: Arc::new(manifest),
        })
    }

    pub(super) fn descends_from(
        &self,
        store: &dyn Store,
        grant: &Grant,
        older: &Self,
    ) -> Result<bool> {
        match self.branch_after(store, grant, older, false) {
            Ok(_) => Ok(true),
            Err(STALE) => Ok(false),
            Err(error) => Err(error),
        }
    }

    // None is the shared version itself. Equal children mean a later base exists.
    pub(super) fn branch_after(
        &self,
        store: &dyn Store,
        grant: &Grant,
        older: &Self,
        require_shared_merge: bool,
    ) -> Result<Option<String>> {
        if self.head == older.head {
            return Ok(None);
        }
        let target = older.manifest.sequence;
        if self.manifest.sequence <= target {
            return Err(STALE);
        }
        if self.manifest.sequence - target > MAX_ADVANCE {
            return Err(UNSUPPORTED);
        }
        let mut current = self.clone();
        loop {
            // Reusing a pre-merge base could bring back a file deleted since the merge.
            if require_shared_merge && current.manifest.merged {
                return Err(STALE);
            }
            if current.manifest.sequence - target == 1 {
                break;
            }
            let parent = Self::read(store, grant, &current.manifest.parent)?;
            if parent.manifest.sequence != current.manifest.sequence - 1 {
                return Err(INVALID);
            }
            current = parent;
        }
        if current.manifest.parent != older.head {
            return Err(STALE);
        }
        Ok(Some(current.head))
    }
}

impl Group {
    /// Open the current published group. Use open_pinned when the host has an
    /// independently approved version. The store controls freshness here.
    pub fn open(keys: &Keyring, id: &str, store: &dyn Store) -> Result<Self> {
        let grant = keys.grant(id)?;
        let head = store.head(id)?.ok_or(MISSING)?;
        Self::read_version(store, grant, &head)
    }

    /// Open only if the current head equals the supplied trusted version.
    pub fn open_pinned(
        keys: &Keyring,
        id: &str,
        store: &dyn Store,
        expected: &str,
    ) -> Result<Self> {
        let grant = keys.grant(id)?;
        check_id(expected, 64)?;
        if store.head(id)?.as_deref() != Some(expected) {
            return Err(STALE);
        }
        Self::read_version(store, grant, expected)
    }

    /// Inspect an exact historical version without relying on the current head.
    /// Suspend every available backup code since later usage may be unknown.
    pub fn open_revision(
        keys: &Keyring,
        id: &str,
        store: &dyn Store,
        version: &str,
    ) -> Result<Self> {
        let grant = keys.grant(id)?;
        let mut group = Self::read_version(store, grant, version)?;
        group.codes_mut().mark_all_unknown();
        Ok(group)
    }

    fn read_version(store: &dyn Store, grant: &Grant, head: &str) -> Result<Self> {
        Self::materialize(store, grant, Base::read(store, grant, head)?, None)
    }

    pub(super) fn load(&self, store: &dyn Store, base: Base) -> Result<Self> {
        Self::materialize(store, &self.grant, base, Some(self))
    }

    fn materialize(
        store: &dyn Store,
        grant: &Grant,
        base: Base,
        cached: Option<&Self>,
    ) -> Result<Self> {
        let manifest = &base.manifest;
        let old = cached.map(|g| &g.vault.snapshot.vault);
        let mut doc: model::Vault = manifest.catalog.read(
            store,
            grant,
            Kind::Catalog,
            old.map(catalog).transpose()?,
            json,
        )?;
        if doc.id != grant.group_id || !doc.records.is_empty() {
            return Err(INVALID);
        }
        let mut by_id = HashMap::new();
        if let Some(group) = cached {
            let confirmed = &group.base.as_ref().ok_or(INVALID)?.manifest;
            for (index, record) in group.vault.snapshot.vault.records.iter().enumerate() {
                let id = record_id(&record.id)?;
                let source = confirmed
                    .records
                    .get(index)
                    .filter(|r| r.id == id && !group.modified(&record.id))
                    .map(|r| &r.part);
                by_id.insert(id, (record, source));
            }
        }
        let mut scratch = None;
        doc.records.reserve(manifest.records.len());
        for row in &manifest.records {
            let local = by_id.get(&row.id).copied();
            let record: model::Record = match local {
                Some((record, Some(part))) if part == &row.part => record.clone(),
                Some((record, None)) if row.part.matches(&storage::encode(record)?)? => {
                    record.clone()
                }
                _ => row.part.record(store, grant, &mut scratch)?,
            };
            if record_id(&record.id)? != row.id {
                return Err(INVALID);
            }
            doc.records.push(record);
        }
        drop(scratch);
        drop(by_id);
        let files = manifest.files.read(
            store,
            grant,
            Kind::Files,
            cached.map(|g| g.files.encode()).transpose()?,
            Files::decode,
        )?;
        let codes = manifest.codes.read(
            store,
            grant,
            Kind::Codes,
            cached.map(|g| g.codes.encode()).transpose()?,
            CodeBook::decode,
        )?;
        let mut group = Self {
            grant: Box::new(grant.clone()),
            vault: Vault::from_document(doc),
            files,
            codes,
            base: Some(base),
            pending: None,
            edits: None,
            merging: false,
        };
        let size = group.validate()?;
        group.vault.snapshot.counted(size);
        Ok(group)
    }

    fn modified(&self, id: &str) -> bool {
        self.edits.as_ref().is_some_and(|set| set.contains(id))
    }

    pub(super) fn validate(&self) -> Result<usize> {
        if self.vault.id() != self.id() {
            return Err(INVALID);
        }
        model::validate(&self.vault.snapshot.vault)?;
        self.files.validate(&self.vault)?;
        self.codes.validate(&self.vault)?;
        self.vault.snapshot.compact_size()
    }
}

struct Publisher<'a> {
    grant: &'a Grant,
    source: Option<&'a dyn Store>,
    store: &'a dyn Store,
    report: Commit,
}

impl Publisher<'_> {
    fn upload(&mut self, kind: Kind, bytes: &[u8]) -> Result<[u8; 32]> {
        let id = objects::write(self.store, self.grant, kind, bytes)?;
        self.report.written_objects += 1;
        self.report.written_bytes += bytes.len() + objects::OVERHEAD;
        Ok(id)
    }

    fn stage(&mut self, kind: Kind, previous: Option<&Part>, clear: &[u8]) -> Result<Part> {
        let digest = crypto::sha256(clear)?;
        if let Some(old) = previous
            && old.length == clear.len()
            && old.digest == digest
        {
            return Ok(old.clone());
        }
        if matches!(kind, Kind::Record) {
            self.report.changed_records += 1;
        }
        let object = self.upload(kind, clear)?;
        Ok(Part {
            object,
            length: clear.len(),
            digest,
        })
    }

    // A draft can have staged its attachment at a different provider.
    fn verify_new_parts(&mut self, files: &Files, previous: Option<&Part>) -> Result<()> {
        let old = match previous {
            Some(part) => part.read(self.store, self.grant, Kind::Files, None, Files::decode)?,
            None => Files::default(),
        };
        let known: HashSet<_> = old.parts().collect();
        for id in files.parts().filter(|id| !known.contains(id)) {
            match objects::read(self.store, self.grant, Kind::FilePart, id) {
                Ok(_) => continue,
                Err(crate::IO) => {
                    let source = self.source.ok_or(crate::IO)?;
                    self.report.written_bytes +=
                        objects::copy_part(source, self.store, self.grant, id)?;
                    self.report.written_objects += 1;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn stage_group(&mut self, group: &Group) -> Result<Manifest> {
        let doc = &group.vault.snapshot.vault;
        let old = group.base.as_ref().map(|b| b.manifest.as_ref());
        let sequence = old
            .map_or(0, |m| m.sequence)
            .checked_add(1)
            .ok_or(UNSUPPORTED)?;
        let parent = group.version().unwrap_or_default().to_owned();
        let catalog = self.stage(Kind::Catalog, old.map(|m| &m.catalog), &catalog(doc)?)?;
        let parts: HashMap<_, _> = old
            .into_iter()
            .flat_map(|m| &m.records)
            .map(|row| (row.id, &row.part))
            .collect();
        let mut records = Vec::with_capacity(doc.records.len());
        for record in &doc.records {
            let id = record_id(&record.id)?;
            let previous = parts.get(&id).copied();
            let part = match previous {
                Some(part) if !group.modified(&record.id) => part.clone(),
                _ => self.stage(Kind::Record, previous, &storage::encode(record)?)?,
            };
            records.push(Row { id, part });
        }
        drop(parts);
        let previous = old.map(|m| &m.files);
        let files = self.stage(Kind::Files, previous, &group.files.encode()?)?;
        if previous != Some(&files) {
            self.verify_new_parts(&group.files, previous)?;
        }
        let codes = self.stage(Kind::Codes, old.map(|m| &m.codes), &group.codes.encode()?)?;
        Ok(Manifest {
            merged: group.merging,
            sequence,
            parent,
            catalog,
            records,
            files,
            codes,
        })
    }
}

impl Group {
    /// Publish all group edits with a single conditional head change.
    /// A stale writer must refresh and review conflicts. An uncertain reply
    /// must be resolved before retrying. Staged ciphertext can remain on failure.
    pub fn commit(&mut self, store: &dyn Store) -> Result<Commit> {
        self.publish(store, None)
    }

    /// Publish to the target after an explicit saved-copy merge. Copy only external
    /// parts new to the target from the source, verifying each before publication.
    /// The commit totals include those transfers. The source remains unchanged.
    pub fn commit_from(&mut self, source: &dyn Store, target: &dyn Store) -> Result<Commit> {
        self.publish(target, Some(source))
    }

    fn publish(&mut self, store: &dyn Store, source: Option<&dyn Store>) -> Result<Commit> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        if store.head(self.id())?.as_deref() != self.version() {
            return Err(STALE);
        }
        if self.edits.is_none()
            && let Some(base) = &self.base
        {
            return Ok(Commit {
                version: base.head.clone(),
                ..Commit::default()
            });
        }
        let size = self.validate()?;
        let mut writer = Publisher {
            source,
            store,
            grant: &self.grant,
            report: Commit::default(),
        };
        let manifest = writer.stage_group(self)?;
        if let Some(old) = &self.base
            && !self.merging
            && writer.report.written_objects == 0
            && old.manifest.records == manifest.records
        {
            self.edits = None;
            self.vault.snapshot.counted(size);
            writer.report.version.clone_from(&old.head);
            return Ok(writer.report);
        }
        let head = crypto::hex(&writer.upload(Kind::Manifest, &manifest.encode()?)?);
        writer.report.version.clone_from(&head);
        let next = Base {
            head,
            manifest: Arc::new(manifest),
        };
        match store.compare_exchange(self.id(), self.version(), &next.head) {
            Ok(()) => {
                self.base = Some(next);
                self.merging = false;
                self.edits = None;
                self.vault.snapshot.counted(size);
                Ok(writer.report)
            }
            Err(COMMIT_UNCERTAIN) => {
                self.pending = Some(next);
                Err(COMMIT_UNCERTAIN)
            }
            Err(error) => Err(error),
        }
    }

    /// Candidate version after an indeterminate publication result.
    pub fn pending_version(&self) -> Option<&str> {
        self.pending.as_ref().map(|b| b.head.as_str())
    }

    /// After the provider has finished processing the request, report whether
    /// the candidate was published. Later draft edits survive either answer.
    /// An unrelated or unavailable head leaves the pending state intact.
    pub fn resolve_commit(&mut self, store: &dyn Store) -> Result<bool> {
        let pending = self.pending.as_ref().ok_or("no_pending_commit")?;
        let current = store.head(self.id())?;
        if current.as_deref() == self.version() {
            self.pending = None;
            return Ok(false);
        }
        let current = Base::read(store, &self.grant, &current.ok_or(COMMIT_UNCERTAIN)?)?;
        let published = current.descends_from(store, &self.grant, pending)?;
        if published {
            self.base = self.pending.take();
            self.merging = false;
        } else if let Some(base) = &self.base
            && current.descends_from(store, &self.grant, base)?
        {
            self.pending = None;
        } else {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(published)
    }
}
