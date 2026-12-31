//! The plan retains IDs and structure. Both passes read the same authenticated revisions.
use super::report::{MAX_DEPTH, MAX_FILES, MAX_NODES, MAX_XML, Report};
use crate::{
    contract::Store,
    scoped::{
        envelope::Id,
        group::Group,
        metadata::{FieldType, ItemKind, Metadata},
        record::Record,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike, SecondsFormat};
use std::{collections::BTreeMap, io::Write};
use vault_base::STALE;
use vault_base::{IO, Result, UNSUPPORTED};
use zeroize::Zeroizing;

const TREE: &str = "invalid_folder_tree";
const TEXT: &str = "unsupported_xml_text";

/// A reviewed, saved group. XML contains plaintext, including protected fields and history.
#[must_use]
pub struct Export<'a> {
    group: &'a Group,
    store: &'a dyn Store,
    report: Report,
    items: BTreeMap<Id, Item>,
    root: Id,
    trash: Option<Id>,
}

struct Item {
    kind: ItemKind,
    parent: Option<Id>,
    deleted: bool,
    children: Vec<Id>,
    // Current first, then oldest to newest. Only generated folders have no revision.
    revisions: Vec<Revision>,
}

struct Revision {
    id: Id,
    first_binary: Option<usize>,
}

fn folder(kind: ItemKind) -> bool {
    matches!(kind, ItemKind::Folder | ItemKind::TrashFolder)
}

#[derive(Default)]
struct Plan {
    report: Report,
    items: BTreeMap<Id, Item>,
    files: usize,
    bytes: usize,
}

impl Plan {
    fn revision(&mut self, record: &Record) -> Result<Revision> {
        differences(&mut self.report, record)?;
        let first = self.files;
        for (_, _, _, size) in record.attachments() {
            self.files += 1;
            self.bytes += size;
            if self.files > MAX_FILES || self.bytes > MAX_XML {
                return Err(UNSUPPORTED);
            }
        }
        Ok(Revision {
            id: record.revision().ok_or(STALE)?,
            first_binary: (self.files != first).then_some(first),
        })
    }

    fn collect(&mut self, group: &Group, store: &dyn Store) -> Result<()> {
        let mut versions = std::collections::HashSet::new();
        for row in &group.rows {
            let id = row.current.id();
            let current = group.read(store, id)?;
            let meta = current.metadata();
            let mut item = Item {
                kind: meta.kind,
                parent: meta.folder,
                deleted: meta.trash.is_some(),
                children: Vec::new(),
                revisions: vec![self.revision(&current)?],
            };
            drop(current);
            let row = row.checked_versions(&group.key, store, &mut versions)?;
            if folder(item.kind) && !row.history.is_empty() {
                return Err("unsupported_folder_history");
            }
            for version in &row.history {
                let old = group.read_ticket(store, &row, version)?;
                if folder(old.metadata().kind) {
                    return Err("unsupported_folder_history");
                }
                if old.metadata().folder != item.parent
                    || old.metadata().trash.is_some() != item.deleted
                {
                    self.report.note(
                        Some(id),
                        "History follows the current entry's location and Trash status.",
                    );
                }
                item.revisions.push(self.revision(&old)?);
            }
            self.items.insert(id, item);
        }
        Ok(())
    }

    fn synthetic(&mut self, kind: ItemKind) -> Result<Id> {
        let id = Id::random()?;
        if self.items.contains_key(&id) {
            return Err(TREE);
        }
        self.items.insert(
            id,
            Item {
                kind,
                parent: None,
                deleted: false,
                children: Vec::new(),
                revisions: Vec::new(),
            },
        );
        Ok(id)
    }

    fn arrange(&mut self) -> Result<(Id, Option<Id>)> {
        let mut trash = None;
        let mut top = Vec::new();
        for (&id, item) in &self.items {
            if item.kind == ItemKind::TrashFolder {
                if item.deleted || trash.replace(id).is_some() {
                    return Err(TREE);
                }
            } else if item.parent.is_none() && !item.deleted {
                top.push(id);
            }
        }
        let root = match top.as_slice() {
            [id] if self.items[id].kind == ItemKind::Folder => *id,
            _ => {
                self.report
                    .note(None, "A new root folder contains the top-level items.");
                self.synthetic(ItemKind::Folder)?
            }
        };
        if trash.is_none() && self.items.values().any(|item| item.deleted) {
            self.report
                .note(None, "A new recycle bin contains deleted items.");
            trash = Some(self.synthetic(ItemKind::TrashFolder)?);
        }
        for id in self.items.keys().copied().collect::<Vec<_>>() {
            if id == root {
                continue;
            }
            let item = &self.items[&id];
            let mut parent = item.parent.unwrap_or(root);
            let container = self.items.get(&parent).ok_or(TREE)?;
            if !folder(container.kind) {
                return Err(TREE);
            }
            if container.deleted || Some(parent) == trash {
                if !item.deleted {
                    return Err(TREE);
                }
            } else if item.deleted {
                self.report
                    .note(Some(id), "The deleted item moves into the recycle bin.");
                parent = trash.ok_or(TREE)?;
            }
            self.items.get_mut(&parent).ok_or(TREE)?.children.push(id);
        }
        Ok((root, trash))
    }
}

impl<'a> Export<'a> {
    /// Validate the full tree, every revision and file, and the exact encoded size before writing.
    pub fn preview(group: &'a Group, store: &'a dyn Store) -> Result<Self> {
        group.ensure_current(store)?;
        if group.is_dirty() || group.checkpoint().is_none() {
            return Err(STALE);
        }
        let mut plan = Plan::default();
        plan.report.note(None, "XML exposes protected values, attachments, Trash and history. Set new protection on the destination.");
        plan.report.note(None, "Device signatures and field, attachment and revision IDs are omitted. KeePassXC may reorder fields and tags.");
        plan.report.note(None, "References remain text in XML. KeePassXC may resolve reference syntax when using an entry.");
        plan.collect(group, store)?;
        let (root, trash) = plan.arrange()?;
        let export = Self {
            group,
            store,
            root,
            trash,
            items: plan.items,
            report: plan.report,
        };
        export.render(&mut std::io::sink())?;
        Ok(export)
    }

    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Stream plaintext to a private destination. Discard partial output on any error.
    pub fn write(self, output: &mut dyn Write) -> Result<()> {
        self.render(output)
    }

    fn render(&self, output: &mut dyn Write) -> Result<()> {
        self.group.ensure_current(self.store)?;
        let mut xml = Xml {
            output,
            bytes: MAX_XML,
            nodes: MAX_NODES - 1,
        };
        xml.raw(br#"<?xml version="1.0" encoding="UTF-8"?>"#)?;
        xml.open("KeePassFile")?;
        xml.open("Meta")?;
        if let Some(id) = self.trash {
            xml.tag("RecycleBinEnabled", "True")?;
            xml.tag("RecycleBinUUID", &STANDARD.encode(id.bytes()))?;
        } else {
            xml.tag("RecycleBinEnabled", "False")?;
        }
        xml.open("Binaries")?;
        for (&id, item) in &self.items {
            if !item.revisions.iter().any(|r| r.first_binary.is_some()) {
                continue;
            }
            let row = self
                .group
                .entry(id)?
                .expanded(&self.group.key, self.store)?;
            if item.revisions.len() != row.history.len() + 1 {
                return Err(STALE);
            }
            for (revision, ticket) in item
                .revisions
                .iter()
                .zip(std::iter::once(&row.current).chain(&row.history))
            {
                if let Some(first) = revision.first_binary {
                    if ticket.version() != revision.id {
                        return Err(STALE);
                    }
                    let record = self.group.read_ticket(self.store, &row, ticket)?;
                    for (index, (file, _, _, _)) in record.attachments().enumerate() {
                        let contents = self.group.read_file(self.store, &record, file)?;
                        xml.binary(first + index, &contents)?;
                    }
                }
            }
        }
        xml.close("Binaries")?;
        xml.close("Meta")?;
        xml.open("Root")?;
        // Each non-root item has one parent. A cycle makes an entire component unreachable.
        if self.write_folder(&mut xml, self.root, 1)? != self.items.len() {
            return Err(TREE);
        }
        xml.close("Root")?;
        xml.close("KeePassFile")?;
        self.group.ensure_current(self.store)
    }

    fn write_folder(&self, xml: &mut Xml<'_>, id: Id, depth: usize) -> Result<usize> {
        if depth > MAX_DEPTH {
            return Err(UNSUPPORTED);
        }
        let item = &self.items[&id];
        xml.open("Group")?;
        xml.tag("UUID", &STANDARD.encode(id.bytes()))?;
        if let Some(revision) = item.revisions.first() {
            let record = self.group.read_version(self.store, id, revision.id)?;
            xml.folder(&record)?;
        } else {
            xml.tag("Name", if id == self.root { "Vault" } else { "Trash" })?;
        }
        let mut count = 1;
        for &child in &item.children {
            let member = &self.items[&child];
            if folder(member.kind) {
                count += self.write_folder(xml, child, depth + 1)?;
            } else {
                self.write_entry(xml, child, &member.revisions)?;
                count += 1;
            }
        }
        xml.close("Group")?;
        Ok(count)
    }

    fn write_entry(&self, xml: &mut Xml<'_>, id: Id, revisions: &[Revision]) -> Result<()> {
        let (current, history) = revisions.split_first().ok_or(TREE)?;
        xml.entry(
            &self.group.read_version(self.store, id, current.id)?,
            current.first_binary,
        )?;
        if !history.is_empty() {
            let row = self
                .group
                .entry(id)?
                .expanded(&self.group.key, self.store)?;
            if history.len() != row.history.len() {
                return Err(STALE);
            }
            xml.open("History")?;
            for (prior, ticket) in history.iter().zip(&row.history) {
                if ticket.version() != prior.id {
                    return Err(STALE);
                }
                xml.entry(
                    &self.group.read_ticket(self.store, &row, ticket)?,
                    prior.first_binary,
                )?;
                xml.close("Entry")?;
            }
            xml.close("History")?;
        }
        xml.close("Entry")
    }
}

fn differences(report: &mut Report, record: &Record) -> Result<()> {
    let id = Some(record.id());
    let meta = record.metadata();
    if !folder(meta.kind) && meta.kind != ItemKind::Unclassified {
        report.note(
            id,
            "Item type is omitted. The item becomes a KeePass entry.",
        );
    }
    if meta.creator.is_some() || record.has_former_names() {
        report.note(
            id,
            "Item creation claims and prior field names are omitted.",
        );
    }
    if meta.project.is_some() {
        report.note(id, "The project link is omitted.");
    }
    if !meta.former_names.is_empty() || !meta.retired_ids.is_empty() || meta.external_id.is_some() {
        report.note(
            id,
            "Former names, external item IDs and retired IDs are omitted.",
        );
    }
    if meta.trash.is_some() {
        report.note(id, "KeePassXC may discard the previous folder or change the recorded move time for a deleted item.");
    }
    let search = record.search();
    if !search.sites.is_empty() || !search.usernames.is_empty() || !search.places.is_empty() {
        report.note(id, "Search-only sites, usernames and places are omitted.");
    }
    if meta.created_at.is_none() || meta.modified_at.is_none() {
        report.note(
            id,
            "KeePassXC can fill missing creation and modification times.",
        );
    }
    for (field, _) in record.fields() {
        let info = record.field_info(field)?;
        if info.kind != FieldType::Text || info.inferred {
            report.note(
                id,
                "Field types and inference flags are omitted. Values remain text.",
            );
        }
        if info.reference.is_some() {
            report.note(id, "Structured reference targets are omitted.");
        }
        if info.origin.is_some() || info.external_id.is_some() {
            report.note(id, "Field provenance and external field IDs are omitted.");
        }
    }
    Ok(())
}

struct Xml<'a> {
    output: &'a mut dyn Write,
    bytes: usize,
    nodes: u32,
}

impl Xml<'_> {
    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.bytes = self.bytes.checked_sub(bytes.len()).ok_or(UNSUPPORTED)?;
        self.output.write_all(bytes).map_err(|_| IO)
    }

    fn node(&mut self) -> Result<()> {
        self.nodes = self.nodes.checked_sub(1).ok_or(UNSUPPORTED)?;
        Ok(())
    }

    fn open(&mut self, name: &str) -> Result<()> {
        self.node()?;
        self.raw(format!("<{name}>").as_bytes())
    }

    fn close(&mut self, name: &str) -> Result<()> {
        self.raw(format!("</{name}>").as_bytes())
    }

    fn tag(&mut self, name: &str, value: &str) -> Result<()> {
        self.open(name)?;
        self.text(value)?;
        self.close(name)
    }

    fn text(&mut self, text: &str) -> Result<()> {
        if !text.is_empty() {
            self.node()?;
        }
        let mut start = 0;
        for (offset, ch) in text.char_indices() {
            let escaped = match ch {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                // Literal CR and CRLF are normalized by XML parsers.
                '\r' => "&#13;",
                '\t' | '\n' => continue,
                '\0'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}' => return Err(TEXT),
                _ => continue,
            };
            self.raw(&text.as_bytes()[start..offset])?;
            self.raw(escaped.as_bytes())?;
            start = offset + ch.len_utf8();
        }
        self.raw(&text.as_bytes()[start..])
    }

    fn binary(&mut self, id: usize, bytes: &[u8]) -> Result<()> {
        self.open(&format!(r#"Binary ID="{id}" Compressed="False""#))?;
        if !bytes.is_empty() {
            self.node()?;
        }
        let mut encoded = Zeroizing::new([0; 4096]);
        for part in bytes.chunks(3072) {
            let n = STANDARD
                .encode_slice(part, encoded.as_mut_slice())
                .map_err(|_| UNSUPPORTED)?;
            self.raw(&encoded[..n])?;
        }
        self.close("Binary")
    }

    fn metadata(&mut self, meta: &Metadata) -> Result<()> {
        self.open("Times")?;
        for (name, seconds) in [
            ("CreationTime", meta.created_at),
            ("LastModificationTime", meta.modified_at),
            ("ExpiryTime", meta.expires_at),
            ("LocationChanged", meta.trash.and_then(|t| t.deleted_at)),
        ] {
            if let Some(seconds) = seconds {
                let date = DateTime::from_timestamp(seconds, 0)
                    .filter(|t| (1..=9999).contains(&t.year()))
                    .ok_or("unsupported_xml_time")?;
                self.tag(name, &date.to_rfc3339_opts(SecondsFormat::Secs, true))?;
            }
        }
        self.tag(
            "Expires",
            if meta.expires_at.is_some() {
                "True"
            } else {
                "False"
            },
        )?;
        self.close("Times")?;
        if let Some(previous) = meta.trash.and_then(|t| t.original_folder) {
            self.tag("PreviousParentGroup", &STANDARD.encode(previous.bytes()))?;
        }
        Ok(())
    }

    fn folder(&mut self, record: &Record) -> Result<()> {
        if record.attachments().next().is_some() || !record.search().tags.is_empty() {
            return Err("unsupported_folder_data");
        }
        self.tag("Name", &record.search().title)?;
        for (id, label) in record.fields() {
            if label != "Notes" || record.field_info(id)?.protected {
                return Err("unsupported_folder_data");
            }
            self.tag(
                "Notes",
                std::str::from_utf8(record.value(id)?).map_err(|_| TEXT)?,
            )?;
        }
        self.metadata(record.metadata())
    }

    fn string(&mut self, name: &str, value: &str, protected: bool) -> Result<()> {
        self.open("String")?;
        self.tag("Key", name)?;
        self.open(if protected {
            r#"Value ProtectInMemory="True""#
        } else {
            "Value"
        })?;
        self.text(value)?;
        self.close("Value")?;
        self.close("String")
    }

    fn entry(&mut self, record: &Record, first: Option<usize>) -> Result<()> {
        let search = record.search();
        self.open("Entry")?;
        self.tag("UUID", &STANDARD.encode(record.id().bytes()))?;
        if search
            .tags
            .iter()
            .any(|s| s.is_empty() || s.trim() != s || s.contains([',', ';']))
        {
            return Err("unsupported_xml_tag");
        }
        self.tag("Tags", &Zeroizing::new(search.tags.join(",")))?;
        self.metadata(record.metadata())?;
        if let Some((id, _)) = record.fields().find(|(_, name)| *name == "Title") {
            if !search.title.is_empty() || !record.field_info(id)?.protected {
                return Err("ambiguous_title");
            }
        } else {
            self.string("Title", &search.title, false)?;
        }
        for (id, name) in record.fields() {
            let value = std::str::from_utf8(record.value(id)?).map_err(|_| TEXT)?;
            self.string(name, value, record.field_info(id)?.protected)?;
        }
        for (index, (_, _, name, _)) in record.attachments().enumerate() {
            let reference = first.ok_or("missing_binary")? + index;
            self.open("Binary")?;
            self.tag("Key", name)?;
            self.open(&format!(r#"Value Ref="{reference}"/"#))?;
            self.close("Binary")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::{
        Search,
        testing::{Memory, keys},
    };

    #[test]
    fn preview_checks_old_values_even_after_replacement() -> Result<()> {
        let store = Memory::default();
        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key, writers);
        let mut row = Record::new(Search::new("Entry"))?;
        let field = row.add_field("Old", b"\xff")?;
        group.put(&store, &signer, &row)?;
        let mut fixed = group.read(&store, row.id())?;
        fixed.set_value(field, b"valid")?;
        group.put(&store, &signer, &fixed)?;
        group.save(&store, &signer)?;
        assert_eq!(Export::preview(&group, &store).err(), Some(TEXT));
        Ok(())
    }

    #[test]
    fn a_disconnected_cycle_cannot_disappear_from_the_export() -> Result<()> {
        let store = Memory::default();
        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key, writers);
        let mut first = Record::new(Search::new("A"))?;
        let mut second = Record::new(Search::new("B"))?;
        let mut meta = Metadata::new(ItemKind::Folder);
        meta.folder = Some(second.id());
        first.set_metadata(meta.clone())?;
        meta.folder = Some(first.id());
        second.set_metadata(meta)?;
        group.put(&store, &signer, &first)?;
        group.put(&store, &signer, &second)?;
        group.save(&store, &signer)?;
        assert_eq!(Export::preview(&group, &store).err(), Some(TREE));
        Ok(())
    }

    #[test]
    fn xml_preserves_crlf_and_escapes_markup_in_names_and_values() -> Result<()> {
        let mut bytes = Vec::new();
        let mut xml = Xml {
            output: &mut bytes,
            bytes: MAX_XML,
            nodes: MAX_NODES,
        };
        xml.string("a&b", "<é>\r\n", true)?;
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            "<String><Key>a&amp;b</Key><Value ProtectInMemory=\"True\">&lt;é&gt;&#13;\n</Value></String>"
        );
        Ok(())
    }
}
