//! One signed, encrypted publication per group. Previous heads are content addresses.
use super::{
    GroupKey, Id, ObjectKind, Record, Scope, Search, SigningKey, Store, Ticket, envelope::Bytes,
    version,
};
use crate::{
    INVALID, Result, UNSUPPORTED, crypto,
    model::{bounded, object},
    recovery::{COMMIT_UNCERTAIN, STALE},
    storage,
};
use std::collections::HashSet;

pub(super) const MAX_ROWS: usize = 16_384;
pub(super) const HISTORY: usize = 256;
// Bound accumulated draft metadata before allocating the finished packet.
const ROW_BYTES: usize = crate::LIMIT - 1024;
const WRONG_WRITER: &str = "writer_not_trusted";

/// Trusted inputs from the host. A group secret confers no signing authority.
#[derive(Clone)]
pub struct Writers {
    keys: Vec<[u8; 32]>,
    stamp: Bytes<32>,
}

impl Writers {
    /// Change the authority revision whenever the trusted enrollment changes.
    pub fn new(revision: u64, mut keys: Vec<[u8; 32]>) -> Result<Self> {
        if revision == 0 || keys.is_empty() || keys.len() > 4096 {
            return Err(INVALID);
        }
        keys.sort_unstable();
        if keys[0] == [0; 32] || keys.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(INVALID);
        }
        let mut input = Vec::with_capacity(8 + 32 * keys.len());
        input.extend_from_slice(&revision.to_be_bytes());
        for key in &keys {
            input.extend_from_slice(key);
        }
        crypto::init()?;
        Ok(Self {
            keys,
            stamp: Bytes(crypto::sha256(&input)?),
        })
    }

    pub(super) fn check(&self, key: &[u8; 32]) -> Result<()> {
        self.keys
            .binary_search(key)
            .map(|_| ())
            .map_err(|_| WRONG_WRITER)
    }
}

object! {
    #[fields(pub(self))]
    /// Retain the accepted version and signer independently of the object store.
    #[derive(Copy, Debug)]
    pub struct Checkpoint {
        head: Bytes<32>,
        writer: Bytes<32>,
    }
}

impl Checkpoint {
    /// Construct a checkpoint from independently supplied bytes. Authenticate it on open.
    pub fn from_parts(head: [u8; 32], writer: [u8; 32]) -> Self {
        Self {
            head: Bytes(head),
            writer: Bytes(writer),
        }
    }

    pub fn digest(self) -> [u8; 32] {
        self.head.0
    }

    pub fn address(self) -> String {
        self.head.hex()
    }
    pub fn writer(self) -> [u8; 32] {
        self.writer.0
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct Entry {
    pub(super) current: Ticket,
    pub(super) search: Search,
    // Existing full indexes must fit the same byte budget on re-encoding.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) trashed: bool,
    pub(super) history: Vec<Ticket>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) alternatives: Vec<Ticket>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) depths: Vec<u16>,
}

impl Entry {
    pub(super) fn tips(&self) -> impl Iterator<Item = &Ticket> {
        std::iter::once(&self.current).chain(&self.alternatives)
    }
    pub(super) fn versions(&self) -> impl Iterator<Item = &Ticket> {
        self.history.iter().chain(self.tips())
    }
    fn single(&self) -> Result<&Ticket> {
        if self.alternatives.is_empty() {
            Ok(&self.current)
        } else {
            Err(super::CONFLICT)
        }
    }
}

impl<'de> serde::Deserialize<'de> for Entry {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Row {
            current: Ticket,
            search: Search,
            #[serde(default)]
            trashed: bool,
            #[serde(deserialize_with = "bounded::<HISTORY, _, _>")]
            history: Vec<Ticket>,
            #[serde(default, deserialize_with = "bounded::<HISTORY, _, _>")]
            alternatives: Vec<Ticket>,
            #[serde(default, deserialize_with = "bounded::<{HISTORY+1}, _, _>")]
            depths: Vec<u16>,
        }
        let Row {
            current,
            search,
            trashed,
            history,
            alternatives,
            depths,
        } = crate::model::object_members(de)?;
        Ok(Self {
            current,
            search,
            trashed,
            history,
            alternatives,
            depths,
        })
    }
}

object! {
    pub(super) struct Index {
        previous: Option<Checkpoint>,
        merged: Option<Checkpoint>,
        operation:Id,
        authority:Bytes<32>,
        #[serde(deserialize_with = "bounded::<MAX_ROWS, _, _>")]
        rows:Vec<Entry>,
    }
}

fn row_cost(row: &Entry) -> Result<usize> {
    Ok(storage::encoded_size(row)? + 1)
}

pub(super) fn check_rows(rows: &[Entry]) -> Result<usize> {
    if rows.len() > MAX_ROWS {
        return Err(UNSUPPORTED);
    }
    let mut bytes = 0;
    let mut previous = None;
    let mut versions = HashSet::new();
    for entry in rows {
        let id = entry.current.id();
        if previous.is_some_and(|last| last >= id) {
            return Err(INVALID);
        }
        previous = Some(id);
        super::merge::order::check_depths(entry)?;
        entry.search.validate()?;
        for ticket in entry.versions() {
            ticket.check()?;
            if ticket.kind() != ObjectKind::Record
                || ticket.id() != id
                || !versions.insert(ticket.version())
            {
                return Err(INVALID);
            }
        }
        bytes += row_cost(entry)?;
        if bytes > ROW_BYTES {
            return Err(UNSUPPORTED);
        }
    }
    Ok(bytes)
}

/// The unlocked group keeps search terms and encrypted references. Records load on demand.
pub struct Group {
    pub(super) key: GroupKey,
    pub(super) writers: Writers,
    pub(super) rows: Vec<Entry>,
    bytes: usize,
    staged: HashSet<Bytes<32>>,
    accepted: Option<Checkpoint>,
    pending: Option<Checkpoint>,
    merge_parent: Option<Checkpoint>,
    generation_start: bool,
    dirty: bool,
}

impl Group {
    /// A fresh draft. A pre-existing head will be refused even on the first save.
    pub fn new(key: GroupKey, writers: Writers) -> Self {
        Self {
            key,
            writers,
            rows: Vec::new(),
            bytes: 0,
            accepted: None,
            staged: HashSet::new(),
            pending: None,
            merge_parent: None,
            generation_start: false,
            dirty: true,
        }
    }
    pub(super) fn successor(&self, key: GroupKey, writers: Writers) -> Result<Self> {
        if self.is_dirty() || self.pending.is_some() {
            return Err(STALE);
        }
        let mut group = Self::new(key, writers);
        group.accepted = Some(self.accepted.ok_or(STALE)?);
        group.generation_start = true;
        Ok(group)
    }

    pub fn scope(&self) -> Scope {
        self.key.scope
    }
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.accepted
    }
    pub fn pending(&self) -> Option<Checkpoint> {
        self.pending
    }
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Open exactly the version approved by the host. A replayed store cannot choose the pin.
    pub fn open(
        store: &dyn Store,
        key: GroupKey,
        writers: Writers,
        expected: Checkpoint,
    ) -> Result<Self> {
        writers.check(&expected.writer.0)?;
        let head = expected.address();
        if store.head(&key.scope.group.hex())?.as_deref() != Some(head.as_str()) {
            return Err(STALE);
        }
        let packet = store.get(&head)?;
        let (index, bytes) = Self::verified_index(&key, &writers, expected, &packet)?;
        let group = Self {
            key,
            writers,
            rows: index.rows,
            bytes,
            accepted: Some(expected),
            staged: HashSet::new(),
            pending: None,
            merge_parent: None,
            generation_start: false,
            dirty: false,
        };
        group.ensure_current(store)?;
        Ok(group)
    }

    pub(super) fn verified_index(
        key: &GroupKey,
        writers: &Writers,
        expected: Checkpoint,
        packet: &[u8],
    ) -> Result<(Index, usize)> {
        writers.check(&expected.writer())?;
        if packet.len() > crate::LIMIT || crypto::sha256(packet)? != expected.head.0 {
            return Err(INVALID);
        }
        let body = key.open_update(&expected.writer.0, packet)?;
        let index: Index = serde_json::from_slice(&body).map_err(|_| INVALID)?;
        if index.authority != writers.stamp {
            return Err(WRONG_WRITER);
        }
        if index.merged.is_some() && (index.previous.is_none() || index.previous == index.merged) {
            return Err(INVALID);
        }
        let bytes = check_rows(&index.rows)?;
        Ok((index, bytes))
    }

    pub(super) fn install_generation(
        &mut self,
        rows: Vec<Entry>,
        staged: HashSet<Bytes<32>>,
    ) -> Result<()> {
        if !self.generation_start {
            return Err(INVALID);
        }
        self.bytes = check_rows(&rows)?;
        self.rows = rows;
        self.staged = staged;
        Ok(())
    }

    // A conflict temporarily removes the search terms. Budget for the largest
    // reviewed choice and one new ticket per conflict before accepting the join.
    pub(super) fn check_resolution_space(&self, store: &dyn Store) -> Result<()> {
        let mut total = self.bytes;
        for entry in self.rows.iter().filter(|e| !e.alternatives.is_empty()) {
            let (history, depths) = super::merge::order::advance(entry)?;
            let mut preview = Entry {
                current: Ticket::record_layout(entry.current.id(), crate::LIMIT)?,
                search: Search::new(""),
                trashed: false,
                history,
                alternatives: vec![],
                depths,
            };
            let mut largest = row_cost(entry)?;
            for tip in entry.tips() {
                let row = self.read_version(store, tip.id(), tip.version())?;
                preview.search = row.search().clone();
                preview.trashed = row.metadata().trash.is_some();
                largest = largest.max(row_cost(&preview)?);
            }
            total += largest - row_cost(entry)?;
            if total > ROW_BYTES {
                return Err(UNSUPPORTED);
            }
        }
        Ok(())
    }

    pub(super) fn finish_staging(&mut self, staged: HashSet<Bytes<32>>) {
        self.staged = staged;
    }

    pub(super) fn install_merge(&mut self, rows: Vec<Entry>, incoming: Checkpoint) -> Result<()> {
        let bytes = check_rows(&rows)?;
        self.rows = rows;
        self.bytes = bytes;
        self.merge_parent = Some(incoming);
        self.dirty = true;
        Ok(())
    }

    pub(super) fn ensure_current(&self, store: &dyn Store) -> Result<()> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        if store.head(&self.scope().group.hex())? != self.accepted.map(Checkpoint::address) {
            return Err(STALE);
        }
        Ok(())
    }

    /// Return IDs for every exact match. Let the host disambiguate before reading.
    pub fn search(&self, store: &dyn Store, term: &str) -> Result<Vec<Id>> {
        self.ensure_current(store)?;
        Ok(self
            .rows
            .iter()
            .filter(|r| r.alternatives.is_empty() && !r.trashed && r.search.matches(term))
            .map(|r| r.current.id())
            .collect())
    }

    /// Include folders and project metadata. Pass true to enumerate only Trash.
    /// Conflicts have their own listing regardless of either version's Trash status.
    pub fn records(&self, store: &dyn Store, trashed: bool) -> Result<Vec<Id>> {
        self.ensure_current(store)?;
        Ok(self
            .rows
            .iter()
            .filter(|e| e.alternatives.is_empty() && e.trashed == trashed)
            .map(|e| e.current.id())
            .collect())
    }

    pub(super) fn entry(&self, id: Id) -> Result<&Entry> {
        self.rows
            .binary_search_by_key(&id, |e| e.current.id())
            .map(|i| &self.rows[i])
            .map_err(|_| "missing_record")
    }

    /// Return the current revision from the index without opening a record.
    pub fn current(&self, store: &dyn Store, id: Id) -> Result<Id> {
        self.ensure_current(store)?;
        Ok(self.entry(id)?.single()?.version())
    }

    pub fn read(&self, store: &dyn Store, id: Id) -> Result<Record> {
        self.read_version(store, id, self.entry(id)?.single()?.version())
    }

    pub(super) fn ensure_editable(&self, record: &Record) -> Result<()> {
        let present = self
            .rows
            .binary_search_by_key(&record.id(), |entry| entry.current.id())
            .ok()
            .map(|i| self.rows[i].single().map(Ticket::version))
            .transpose()?;
        if record.revision() == present {
            Ok(())
        } else {
            Err(STALE)
        }
    }

    /// Stage a revision against its original ID. Publication is deferred until save.
    pub fn put(&mut self, store: &dyn Store, signer: &SigningKey, record: &Record) -> Result<Id> {
        self.ensure_editable(record)?;
        self.append(store, signer, record)
    }

    // Conflict resolution also appends, after checking its exact set of reviewed revisions.
    pub(super) fn append(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        record: &Record,
    ) -> Result<Id> {
        self.writers.check(&signer.writer())?;
        self.ensure_current(store)?;
        let id = record.id();
        let index = self.rows.binary_search_by_key(&id, |e| e.current.id());
        let old = index.ok().map(|i| &self.rows[i]);
        if record.revision() != old.map(|entry| entry.current.version()) {
            return Err(STALE);
        }
        if old.is_none() && self.rows.len() >= MAX_ROWS {
            return Err(UNSUPPORTED);
        }
        let bytes = record.encode()?;
        for file in record.files() {
            // A newly signed revision vouches for every included file ticket.
            self.writers.check(&file.ticket.writer())?;
            self.key.version_key(&file.ticket)?;
        }
        let mut cost = self.bytes;
        let (history, depths) = if let Some(old) = old {
            cost -= row_cost(old)?;
            super::merge::order::advance(old)?
        } else {
            (vec![], vec![])
        };
        let mut row = Entry {
            current: Ticket::record_layout(id, bytes.len())?,
            search: record.search().clone(),
            trashed: record.metadata().trash.is_some(),
            history,
            alternatives: vec![],
            depths,
        };
        cost += row_cost(&row)?;
        if cost > ROW_BYTES {
            return Err(UNSUPPORTED);
        }
        row.current = self
            .key
            .stage_version(store, signer, ObjectKind::Record, id, &bytes)?;
        let version = row.current.version();
        self.staged.extend(row.current.parts());
        for file in record
            .files()
            .iter()
            .filter(|f| record.uploaded(f.ticket.version()))
        {
            self.staged.extend(file.ticket.parts());
        }
        match index {
            Ok(i) => self.rows[i] = row,
            Err(i) => self.rows.insert(i, row),
        }
        self.bytes = cost;
        self.dirty = true;
        Ok(version)
    }

    // The local multi-group publisher must prepare every replacement before switching any head.
    pub(super) fn prepare_update(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
    ) -> Result<Checkpoint> {
        self.ensure_current(store)?;
        self.writers.check(&signer.writer())?;
        if !self.dirty {
            return self.accepted.ok_or(INVALID);
        }
        // A writer may have staged the draft through a different provider.
        for address in &self.staged {
            let bytes = store.get(&address.hex())?;
            if crypto::sha256(&bytes)? != address.0 {
                return Err(INVALID);
            }
        }
        self.bytes = check_rows(&self.rows)?;
        let index = Index {
            previous: if self.generation_start {
                None
            } else {
                self.accepted
            },
            merged: self.merge_parent,
            operation: Id::random()?,
            authority: self.writers.stamp,
            rows: std::mem::take(&mut self.rows),
        };
        let encoded = storage::encode(&index);
        self.rows = index.rows;
        let encoded = encoded?;
        let packet = self.key.seal_update(signer, &encoded)?;
        let head = version::stage(store, &packet)?;
        if self.key.open_update(&signer.writer(), &packet)?.as_slice() != &*encoded {
            return Err(INVALID);
        }
        Ok(Checkpoint::from_parts(head.0, signer.writer()))
    }

    pub(super) fn mark_saved(&mut self, checkpoint: Checkpoint) {
        self.accepted = Some(checkpoint);
        self.merge_parent = None;
        self.generation_start = false;
        self.pending = None;
        self.staged.clear();
        self.dirty = false;
    }

    /// Read back the signed update before replacing the single group head.
    pub fn save(&mut self, store: &dyn Store, signer: &SigningKey) -> Result<Checkpoint> {
        self.save_with(store, signer, |_| Ok(()))
    }

    /// Durably retain both possible checkpoints before publishing a direct group change.
    pub fn save_with(
        &mut self,
        store: &dyn Store,
        signer: &SigningKey,
        retain: impl FnOnce(super::Prepared) -> Result<()>,
    ) -> Result<Checkpoint> {
        let candidate = self.prepare_update(store, signer)?;
        if !self.dirty {
            return Ok(candidate);
        }
        retain(super::Prepared {
            namespace: self.scope().group,
            base: self.accepted,
            candidate,
        })?;
        self.publish_candidate(store, candidate)
    }

    pub(super) fn publish_candidate(
        &mut self,
        store: &dyn Store,
        candidate: Checkpoint,
    ) -> Result<Checkpoint> {
        let expected = self.accepted.map(Checkpoint::address);
        match store.compare_exchange(
            &self.scope().group.hex(),
            expected.as_deref(),
            &candidate.address(),
        ) {
            Ok(()) => {
                self.mark_saved(candidate);
                Ok(candidate)
            }
            Err(COMMIT_UNCERTAIN) => {
                self.pending = Some(candidate);
                Err(COMMIT_UNCERTAIN)
            }
            Err(e) => Err(e),
        }
    }

    /// After the store finishes its request, recognize only the candidate or the unchanged base.
    pub fn resolve(&mut self, store: &dyn Store) -> Result<bool> {
        let pending = self.pending.ok_or(INVALID)?;
        let observed = store.confirmed_head(&self.scope().group.hex())?;
        if observed == Some(pending.address()) {
            let bytes = store.get(&pending.address())?;
            if crypto::sha256(&bytes)? != pending.head.0 {
                return Err(INVALID);
            }
            self.mark_saved(pending);
            Ok(true)
        } else if observed == self.accepted.map(Checkpoint::address) {
            self.pending = None;
            Ok(false)
        } else {
            Err(COMMIT_UNCERTAIN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::testing::{Memory, keys};

    #[test]
    fn checkpoint_json_requires_named_members() {
        let array = serde_json::to_vec(&(Bytes([1; 32]), Bytes([2; 32]))).unwrap();
        assert!(serde_json::from_slice::<Checkpoint>(&array).is_err());
    }

    // A record ticket with a three-digit length, empty search, row framing and the per-row byte.
    const TICKET_BYTES: usize = 608;
    const EMPTY_ROW_COST: usize = TICKET_BYTES + 60 + 35 + 1;

    #[test]
    fn row_budget_counts_escaped_text_and_explicit_depths() -> Result<()> {
        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key, writers);
        let store = Memory::default();
        let record = Record::new(Search::new("東🦀\"\\/\u{8}\t\n\u{c}\r\u{1}\u{1f}"))?;
        group.put(&store, &signer, &record)?;
        let encoded = storage::encode(group.entry(record.id())?)?;
        let suffix = concat!(
            r#","search":{"title":"東🦀\"\\/\b\t\n\f\r\u0001\u001f","#,
            r#""sites":[],"usernames":[],"tags":[],"places":[]},"history":[]}"#
        );
        assert!(encoded.ends_with(suffix.as_bytes()));
        // UTF-8, quote/backslash/slash, five short escapes and two six-byte escapes.
        let cost = EMPTY_ROW_COST + 7 + 5 + 10 + 12;
        assert_eq!(check_rows(&group.rows)?, cost);

        let mut next = group.read(&store, record.id())?;
        next.set_search(Search::new("e\u{301}"))?;
        group.put(&store, &signer, &next)?;
        let edited_cost = EMPTY_ROW_COST + 3 + TICKET_BYTES;
        assert_eq!(group.bytes, edited_cost);
        group.rows[0].depths = vec![0, 1];
        let explicit = storage::encode(&group.rows[0])?;
        assert!(explicit.ends_with(br#","depths":[0,1]}"#));
        assert_eq!(check_rows(&group.rows)?, edited_cost + 15);
        Ok(())
    }

    #[test]
    fn an_index_over_budget_never_stages_the_new_record() -> Result<()> {
        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key, writers);
        let store = Memory::default();
        // Leave an exact fit for the composed title. Its decomposed spelling needs one more byte.
        group.bytes = 8_387_584 - (EMPTY_ROW_COST + 2);
        let mut row = Record::new(Search::new("e\u{301}"))?;
        assert_eq!(group.put(&store, &signer, &row), Err(UNSUPPORTED));
        assert!(store.objects.borrow().is_empty());
        assert!(group.is_empty());
        row.set_search(Search::new("é"))?;
        group.put(&store, &signer, &row)?;
        assert_eq!(group.bytes, 8_387_584);
        Ok(())
    }
}
