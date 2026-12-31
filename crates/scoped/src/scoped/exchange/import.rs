use super::{
    export::Export,
    report::{MAX_DEPTH, MAX_FILES, MAX_NODES, MAX_XML, Report},
};
use crate::{
    contract::Store,
    scoped::{
        authority::Writers,
        envelope::{GroupKey, Id},
        group::Group,
        metadata::{FieldInfo, FieldType, ItemKind, Metadata, Trash},
        record::Record,
        search::Search,
        sign::SigningKey,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::DateTime;
use roxmltree::{Document, Node, ParsingOptions};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
};
use vault_base::{INVALID, Result, UNSUPPORTED};
use zeroize::Zeroizing;

/// Approval applies to exactly the borrowed XML bytes. Preview never touches the destination.
#[must_use]
pub struct Import<'a> {
    xml: &'a str,
    report: Report,
}

impl<'a> Import<'a> {
    /// For pre-screened synthetic XML. Use [`Self::screened`] for mixed sources.
    pub fn preview(xml: &'a str) -> Result<Self> {
        Self::screened(xml, |_| Ok(()))
    }

    /// Give the host one proposed record at a time, including folders and history.
    /// An error stops the import before a destination can be selected.
    pub fn screened(xml: &'a str, mut inspect: impl FnMut(&Record) -> Result<()>) -> Result<Self> {
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let signer = SigningKey::generate()?;
        let writers = Writers::new(1, vec![signer.writer()])?;
        let mut group = Group::new(key, writers);
        let scratch = Scratch::default();
        let report = visit(xml, &mut group, &scratch, &signer, &mut inspect)?;
        group.save(&scratch, &signer)?;
        // Count the outgoing XML too. A small compressed input can expand beyond the exit limit.
        drop(Export::preview(&group, &scratch)?);
        Ok(Self { xml, report })
    }

    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Create a fresh, unpublished draft after review. The caller signs and saves it.
    pub fn stage(
        self,
        store: &dyn Store,
        key: GroupKey,
        writers: Writers,
        signer: &SigningKey,
    ) -> Result<Group> {
        let mut group = Group::new(key, writers);
        group.ensure_current(store)?;
        let result = visit(self.xml, &mut group, store, signer, &mut |_| Ok(()))?;
        if result != self.report {
            return Err(INVALID);
        }
        Ok(group)
    }
}

// Scalar elements cannot silently lose nested markup, mixed content or duplicate values.
fn child<'a, 'b>(parent: Node<'a, 'b>, name: &str) -> Result<Option<Node<'a, 'b>>> {
    let mut matches = parent.children().filter(|n| n.has_tag_name(name));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(INVALID);
    }
    Ok(first)
}

fn required<'a, 'b>(parent: Node<'a, 'b>, name: &str) -> Result<Node<'a, 'b>> {
    child(parent, name)?.ok_or(INVALID)
}

fn text<'a>(node: Node<'a, '_>) -> Result<&'a str> {
    if node.children().any(|n| !n.is_text()) || node.children().count() > 1 {
        return Err(INVALID);
    }
    Ok(node.text().unwrap_or_default())
}

fn value<'a>(node: Node<'a, '_>, name: &str) -> Result<Option<&'a str>> {
    child(node, name)?.map(text).transpose()
}

fn flag(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("False" | "false") => Ok(false),
        Some("True" | "true") => Ok(true),
        _ => Err(INVALID),
    }
}

// KeePass uses an all-zero UUID for absent folder references.
fn uuid(s: &str) -> Result<Option<Id>> {
    let mut bytes = [0; 16];
    if STANDARD.decode_slice(s, &mut bytes).map_err(|_| INVALID)? != 16 {
        return Err(INVALID);
    }
    (bytes != [0; 16])
        .then(|| Id::from_bytes(bytes))
        .transpose()
}

fn identity(node: Node<'_, '_>) -> Result<Id> {
    uuid(text(required(node, "UUID")?)?)?.ok_or(INVALID)
}

fn timestamp(node: Node<'_, '_>, name: &str) -> Result<Option<i64>> {
    value(node, name)?
        .map(|s| {
            let date = DateTime::parse_from_rfc3339(s).map_err(|_| INVALID)?;
            if date.timestamp_subsec_nanos() != 0 {
                return Err(UNSUPPORTED);
            }
            Ok(date.timestamp())
        })
        .transpose()
}

fn metadata(
    node: Node<'_, '_>,
    kind: ItemKind,
    folder: Option<Id>,
    trash: bool,
    moved_to_bin: bool,
) -> Result<Metadata> {
    let mut meta = Metadata::new(kind);
    meta.folder = folder;
    let mut changed = None;
    if let Some(times) = child(node, "Times")? {
        meta.created_at = timestamp(times, "CreationTime")?;
        meta.modified_at = timestamp(times, "LastModificationTime")?;
        if flag(value(times, "Expires")?)? {
            meta.expires_at = Some(timestamp(times, "ExpiryTime")?.ok_or(INVALID)?);
        }
        changed = timestamp(times, "LocationChanged")?;
    }
    if trash {
        let original_folder = value(node, "PreviousParentGroup")?
            .map(uuid)
            .transpose()?
            .flatten();
        meta.trash = Some(Trash {
            deleted_at: changed.filter(|_| moved_to_bin),
            original_folder: original_folder.filter(|_| moved_to_bin),
        });
    }
    Ok(meta)
}

fn binary(node: Node<'_, '_>, remaining: usize) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = text(node)?;
    let mut raw = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    let n = STANDARD
        .decode_slice(encoded, &mut raw)
        .map_err(|_| INVALID)?;
    raw.truncate(n);
    if !flag(node.attribute("Compressed"))? {
        if n > remaining {
            return Err(UNSUPPORTED);
        }
        return Ok(raw);
    }
    let mut gz = flate2::bufread::GzDecoder::new(raw.as_slice());
    let mut out = Zeroizing::new(Vec::new());
    let mut block = Zeroizing::new([0; 16384]);
    loop {
        let count = gz.read(block.as_mut_slice()).map_err(|_| INVALID)?;
        if count == 0 {
            break;
        }
        if count > remaining - out.len() {
            return Err(UNSUPPORTED);
        }
        if out.capacity() - out.len() < count {
            let mut next = Zeroizing::new(Vec::with_capacity(
                (out.len() + count).next_power_of_two().min(remaining),
            ));
            next.extend_from_slice(&out);
            out = next;
        }
        out.extend_from_slice(&block[..count]);
    }
    if !gz.into_inner().is_empty() {
        return Err(INVALID);
    }
    Ok(out)
}

struct Walk<'a, 'doc, 'input> {
    group: &'a mut Group,
    store: &'a dyn Store,
    signer: &'a SigningKey,
    inspect: &'a mut dyn FnMut(&Record) -> Result<()>,
    report: Report,
    ids: HashSet<Id>,
    recycle: Option<Id>,
    binaries: HashMap<&'doc str, Node<'doc, 'input>>,
    used: HashSet<&'doc str>,
    remaining: usize,
    files: usize,
}

// A single ephemeral group. Keep only ciphertext, bounded independently of source XML.
#[derive(Default)]
struct Scratch {
    objects: std::cell::RefCell<HashMap<String, Vec<u8>>>,
    bytes: std::cell::Cell<usize>,
    head: std::cell::RefCell<Option<String>>,
}

impl Store for Scratch {
    fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.objects.borrow().get(id).cloned().ok_or(INVALID)
    }
    fn put(&self, id: &str, data: &[u8]) -> Result<()> {
        let bytes = self
            .bytes
            .get()
            .checked_add(data.len())
            .ok_or(UNSUPPORTED)?;
        if bytes > 4 * MAX_XML {
            return Err(UNSUPPORTED);
        }
        self.bytes.set(bytes);
        self.objects
            .borrow_mut()
            .insert(id.to_owned(), data.to_vec());
        Ok(())
    }
    fn head(&self, _: &str) -> Result<Option<String>> {
        Ok(self.head.borrow().clone())
    }
    fn compare_exchange(&self, _: &str, prior: Option<&str>, next: &str) -> Result<()> {
        if prior.is_some() || self.head.borrow().is_some() {
            return Err(INVALID);
        }
        self.head.replace(Some(next.to_owned()));
        Ok(())
    }
}

fn visit(
    xml: &str,
    group: &mut Group,
    store: &dyn Store,
    signer: &SigningKey,
    inspect: &mut dyn FnMut(&Record) -> Result<()>,
) -> Result<Report> {
    if xml.len() > MAX_XML {
        return Err(UNSUPPORTED);
    }
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_NODES,
        },
    )
    .map_err(|_| INVALID)?;
    let root = doc.root_element();
    if !root.has_tag_name("KeePassFile")
        || doc
            .descendants()
            .any(|n| n.is_element() && n.tag_name().namespace().is_some())
    {
        return Err(INVALID);
    }
    let meta = required(root, "Meta")?;
    let body = required(root, "Root")?;
    let mut report = Report::default();
    report.note(
        None,
        "Use new unlock credentials, writer identities and group protection for the destination.",
    );
    report.note(None,"Field, attachment and revision IDs are new. Field order can change in KeePassXC. Textual references stay literal.");
    report.note(None,"The importing device signs the imported versions. This does not identify the original editors.");
    report.note(None,"Items start unclassified. Entry strings are imported as text with basic type hints. A current folder also supplies the location of older revisions.");
    report.note(None,"Database name, description, default user, preferences, custom data and navigation state are omitted.");
    report.note(None,"Folder and entry order may change. Active move times, last access, counters and disabled expiry dates are omitted.");
    report.note(None,"Only items moved directly to Trash use their recorded move time and previous folder. Other deletion details stay unknown.");
    report.note(None,"Review all entry strings for application-private data. Only unprotected titles, folder names and tags enter search.");
    if child(body, "DeletedObjects")?.is_some_and(|n| n.children().any(|e| e.is_element())) {
        report.note(
            None,
            "Deleted-object markers used for KeePass synchronization are omitted.",
        );
    }
    let recycle = if flag(value(meta, "RecycleBinEnabled")?)? {
        value(meta, "RecycleBinUUID")?
            .map(uuid)
            .transpose()?
            .flatten()
    } else {
        None
    };
    let mut binaries = HashMap::new();
    if let Some(table) = child(meta, "Binaries")? {
        for node in table.children().filter(|e| e.is_element()) {
            if node
                .attributes()
                .any(|a| !matches!(a.name(), "ID" | "Compressed"))
            {
                return Err("unsupported_binary_encoding");
            }
            if !node.has_tag_name("Binary")
                || !node.attribute("ID").is_some_and(|s| !s.is_empty())
                || binaries
                    .insert(node.attribute("ID").ok_or(INVALID)?, node)
                    .is_some()
            {
                return Err(INVALID);
            }
            if binaries.len() > MAX_FILES {
                return Err(UNSUPPORTED);
            }
        }
    }
    for (parent, allowed) in [
        (root, ["Meta", "Root"]),
        (body, ["Group", "DeletedObjects"]),
    ] {
        for node in parent.children().filter(|e| e.is_element()) {
            if !allowed.contains(&node.tag_name().name()) {
                return Err(UNSUPPORTED);
            }
        }
    }
    let mut walk = Walk {
        group,
        store,
        signer,
        inspect,
        report,
        ids: HashSet::new(),
        recycle,
        binaries,
        used: HashSet::new(),
        remaining: MAX_XML,
        files: 0,
    };
    walk.folder(required(body, "Group")?, None, false, 1)?;
    if recycle.is_some_and(|id| !walk.ids.contains(&id)) {
        return Err(INVALID);
    }
    if walk.used.len() != walk.binaries.len() {
        walk.report
            .note(None, "Unreferenced binary objects are omitted.");
    }
    Ok(walk.report)
}

impl<'doc, 'input> Walk<'_, 'doc, 'input> {
    fn folder(
        &mut self,
        node: Node<'doc, 'input>,
        parent: Option<Id>,
        inside_trash: bool,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(UNSUPPORTED);
        }
        let id = identity(node)?;
        if !self.ids.insert(id) {
            return Err(INVALID);
        }
        let bin = self.recycle == Some(id);
        if bin && parent.is_none() {
            return Err(INVALID);
        }
        let kind = if bin {
            ItemKind::TrashFolder
        } else {
            ItemKind::Folder
        };
        let mut row = Record::imported(id, None, Search::new(text(required(node, "Name")?)?))?;
        row.set_metadata(metadata(
            node,
            kind,
            parent,
            inside_trash,
            parent == self.recycle,
        )?)?;
        if let Some(notes) = value(node, "Notes")?.filter(|v| !v.is_empty()) {
            let field = row.add_field("Notes", notes.as_bytes())?;
            row.set_field_info(field, FieldInfo::new(FieldType::Note))?;
        }
        (self.inspect)(&row)?;
        self.group.put(self.store, self.signer, &row)?;
        drop(row);
        let deleted = inside_trash || bin;
        for sub in node.children().filter(|e| e.is_element()) {
            match sub.tag_name().name() {
                "Group" => self.folder(sub, Some(id), deleted, depth + 1)?,
                "Entry" => self.entry(sub, id, deleted)?,
                "UUID" | "Name" | "Notes" | "Times" => {}
                "IconID"
                | "CustomIconUUID"
                | "IsExpanded"
                | "DefaultAutoTypeSequence"
                | "EnableSearching"
                | "EnableAutoType"
                | "LastTopVisibleEntry"
                | "CustomData"
                | "PreviousParentGroup"
                | "Tags" => {
                    let message = "Folder styling, tags, automation, search settings, active move details and custom data are omitted.";
                    self.report.note(Some(id), message);
                }
                _ => return Err("unsupported_folder_element"),
            }
        }
        Ok(())
    }

    fn entry(&mut self, node: Node<'doc, 'input>, folder: Id, deleted: bool) -> Result<()> {
        let id = identity(node)?;
        if self.recycle == Some(id) || !self.ids.insert(id) {
            return Err(INVALID);
        }
        let mut prior = None;
        if let Some(history) = child(node, "History")? {
            for previous in history.children().filter(|c| c.is_element()) {
                if !previous.has_tag_name("Entry")
                    || identity(previous)? != id
                    || child(previous, "History")?
                        .is_some_and(|h| h.children().any(|c| c.is_element()))
                {
                    return Err(INVALID);
                }
                prior = Some(self.revision(previous, folder, deleted, id, prior)?);
            }
        }
        self.revision(node, folder, deleted, id, prior)?;
        Ok(())
    }

    fn revision(
        &mut self,
        node: Node<'doc, 'input>,
        folder: Id,
        deleted: bool,
        id: Id,
        base: Option<Id>,
    ) -> Result<Id> {
        let moved_to_bin = Some(folder) == self.recycle
            && node
                .parent_element()
                .is_some_and(|n| n.has_tag_name("Group"));
        let meta = metadata(
            node,
            ItemKind::Unclassified,
            Some(folder),
            deleted,
            moved_to_bin,
        )?;
        let mut search = Search::new("");
        if let Some(tags) = value(node, "Tags")? {
            for tag in tags.split([',', ';']).filter(|tag| !tag.is_empty()) {
                if tag.trim() != tag {
                    return Err("unsupported_xml_tag");
                }
                if tag.len() > 4096 || search.tags.len() >= 256 {
                    return Err(UNSUPPORTED);
                }
                search.tags.push(tag.to_owned());
            }
        }
        let mut row = Record::imported(id, base, Search::new(""))?;
        let mut title = false;
        for item in node.children().filter(|e| e.is_element()) {
            match item.tag_name().name() {
                "UUID" | "Tags" | "History" | "Times" => {}
                "String" | "Binary" => {
                    if item.children().filter(|n| n.is_element()).count() != 2 {
                        return Err(INVALID);
                    }
                    let name = text(required(item, "Key")?)?;
                    let content = required(item, "Value")?;
                    if item.has_tag_name("Binary") {
                        self.attachment(&mut row, name, content)?;
                        continue;
                    }
                    if content.attributes().any(|a| a.name() != "ProtectInMemory") {
                        return Err("unsupported_string_encoding");
                    }
                    let protected = flag(content.attribute("ProtectInMemory"))?;
                    let data = text(content)?;
                    if name == "Title" {
                        if title {
                            return Err(INVALID);
                        }
                        title = true;
                        if !protected {
                            search.title = data.to_owned();
                            continue;
                        }
                    }
                    let kind = match name {
                        "Password" => FieldType::Secret,
                        "Notes" => FieldType::Note,
                        "URL" => FieldType::Url,
                        _ if protected => FieldType::Secret,
                        _ => FieldType::Text,
                    };
                    let field = row.add_field(name, data.as_bytes())?;
                    let mut info = FieldInfo::new(kind);
                    info.protected = protected;
                    info.inferred = true;
                    row.set_field_info(field, info)?;
                }
                "AutoType"
                | "OverrideURL"
                | "QualityCheck"
                | "IconID"
                | "CustomIconUUID"
                | "ForegroundColor"
                | "BackgroundColor"
                | "CustomData"
                | "PreviousParentGroup" => {
                    let message = "Icons, colors, auto-type, URL overrides, quality flags, previous active location and application custom data are omitted.";
                    self.report.note(Some(id), message);
                }
                _ => return Err("unsupported_entry_element"),
            }
        }
        if !title {
            self.report
                .note(Some(id), "An absent title becomes an empty title.");
        }
        row.set_search(search)?;
        row.set_metadata(meta)?;
        (self.inspect)(&row)?;
        self.group.put(self.store, self.signer, &row)
    }

    fn attachment(
        &mut self,
        row: &mut Record,
        name: &str,
        content: Node<'doc, 'input>,
    ) -> Result<()> {
        if self.files >= MAX_FILES {
            return Err(UNSUPPORTED);
        }
        if content.attributes().len() != 1 || !text(content)?.is_empty() {
            return Err("unsupported_binary_encoding");
        }
        let index = content.attribute("Ref").ok_or(INVALID)?;
        let source = self.binaries.get(index).ok_or(INVALID)?;
        let data = binary(*source, self.remaining)?;
        self.group
            .attach(self.store, self.signer, row, name, &data)?;
        self.remaining -= data.len();
        self.files += 1;
        self.used.insert(index);
        Ok(())
    }
}
