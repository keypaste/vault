//! Items, their files and their history.
use crate::contract::{
    Error, Hash, Id, MAX_EARLIER, MAX_ERASED, MAX_FILE, MAX_LIST, MAX_SUMMARY, MAX_TEXT, PIECE,
    Place, Result, SectionId, VaultId, VersionId, ensure, need,
};
use crate::crypto::{SecretBytes, SecretText, random, sha256};
use crate::tree::{
    CurrentRow, HistoryRow, ObjectKind, OpenNode, Pointer, SealNode, Version, read_id,
    read_version_id,
};
use crate::wire::{
    array, decode, encode_secret, flag, hash, list, optional, write_list, write_optional,
};
use keypaste_cbor::{Decoder, Encoder};
use std::cmp::Reverse;
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

const DAMAGED: Error = Error::Damaged(Place::Input);

/// Optional data of a later app, encoded. A writer keeps it.
pub type Other = Vec<(u64, SecretBytes)>;

macro_rules! numbered {
    ($(#[$note:meta])* $name:ident { $($value:ident = $number:literal),* $(,)? }) => {
        $(#[$note])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($value = $number),* }

        impl $name {
            pub fn from_number(number: u64) -> Option<Self> {
                match number {
                    $($number => Some(Self::$value),)*
                    _ => None,
                }
            }

            fn read(decoder: &mut Decoder<'_>) -> Result<Self> {
                let known = Self::from_number(decoder.uint()?);
                ensure(known.is_some(), Error::NeedsNewerApp, "newer number")?;
                known.ok_or(Error::NeedsNewerApp)
            }
        }
    };
}

numbered!(ItemKind {
    Blank = 0,
    Login = 1,
    ApiKey = 2,
    Database = 3,
    Server = 4,
    Note = 5,
    Card = 6,
    Identity = 7,
    SshKey = 8,
    WiFi = 9,
    Folder = 10,
    Project = 11,
    Environment = 12,
    Bookmark = 13,
});

numbered!(FieldType {
    Text = 0,
    Secret = 1,
    WebAddress = 2,
    Email = 3,
    Date = 4,
    Note = 5,
    OneTimeCode = 6,
    Checkbox = 7,
    Passkey = 8,
    PrivateKey = 9,
    Certificate = 10,
    Link = 11,
});

/// A map with each value still encoded.
struct Entries<'a>(Vec<(u64, &'a [u8])>);

impl<'a> Entries<'a> {
    fn read(map: &mut Decoder<'a>) -> Result<Self> {
        let count = map.map()?;
        let entries = (0..count)
            .map(|_| Ok((map.uint()?, map.skip()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(entries))
    }

    fn has(&self, key: u64) -> bool {
        self.0.iter().any(|(found, _)| *found == key)
    }

    /// Takes one value out. What stays is unknown.
    fn take<T>(
        &mut self,
        key: u64,
        read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
    ) -> Result<Option<T>> {
        let Some(at) = self.0.iter().position(|(found, _)| *found == key) else {
            return Ok(None);
        };
        decode(self.0.remove(at).1, read).map(Some)
    }

    fn necessary<T>(
        &mut self,
        key: u64,
        read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
    ) -> Result<T> {
        self.take(key, read)?.ok_or(DAMAGED)
    }

    /// Requires that the content belongs to this version of this item.
    fn identity(&mut self, item: &Id, version: &VersionId) -> Result<()> {
        let found = (self.take(1, read_id), self.take(2, read_version_id));
        need(
            found == (Ok(Some(*item)), Ok(Some(*version))),
            "version identity",
        )
    }

    fn value(&self, key: u64) -> Option<&'a [u8]> {
        self.0
            .iter()
            .find(|(found, _)| *found == key)
            .map(|(_, value)| *value)
    }

    fn newer_kind(&self) -> bool {
        let kind = self.value(3).map(|kind| decode(kind, read_number));
        matches!(kind, Some(Ok(kind)) if kind > LAST_ITEM_KIND)
    }

    /// Looks for a later field type, also in a list with other faults.
    fn newer_type(&self, key: u64, field_type: impl Fn(&[u8]) -> Result<u64>) -> bool {
        let elements = self
            .value(key)
            .map(|rows| decode(rows, |rows| list(rows, |row| Ok(row.skip()?))));
        let Some(Ok(elements)) = elements else {
            return false;
        };
        let is_newer =
            |element: &&[u8]| matches!(field_type(element), Ok(number) if number > LAST_FIELD_TYPE);
        elements.iter().any(is_newer)
    }

    /// Everything that is left must have a later key.
    fn rest(self, last: u64) -> Result<Other> {
        need(self.0.iter().all(|(key, _)| *key > last), "item content")?;
        let keep = |(key, value): (u64, &[u8])| (key, SecretBytes::new(value.to_vec()));
        Ok(self.0.into_iter().map(keep).collect())
    }
}

type Written = keypaste_cbor::Result<()>;

/// Writes the entries of a map, or only counts them.
enum MapWriter<'a, 'b> {
    Count(usize),
    Write(&'a mut Encoder<'b>),
}

impl MapWriter<'_, '_> {
    fn entry(&mut self, key: u64, write: impl FnOnce(&mut Encoder<'_>) -> Written) -> Written {
        match self {
            Self::Count(count) => *count = count.saturating_add(1),
            Self::Write(encoder) => {
                encoder.uint(key)?;
                write(encoder)?;
            }
        }
        Ok(())
    }

    fn optional<T>(
        &mut self,
        key: u64,
        value: Option<T>,
        write: impl FnOnce(&mut Encoder<'_>, T) -> Written,
    ) -> Written {
        value.map_or(Ok(()), |value| {
            self.entry(key, |encoder| write(encoder, value))
        })
    }

    fn text(&mut self, key: u64, text: Option<&str>) -> Written {
        self.optional(key, text, |encoder, text| encoder.text(text))
    }

    fn number(&mut self, key: u64, number: Option<u64>) -> Written {
        self.optional(key, number, |encoder, number| encoder.uint(number))
    }

    fn id(&mut self, key: u64, id: Option<Id>) -> Written {
        self.optional(key, id, |encoder, id| encoder.bytes(id.bytes()))
    }

    fn truth(&mut self, key: u64, holds: bool) -> Written {
        self.optional(key, holds.then_some(true), |encoder, holds| {
            encoder.boolean(holds)
        })
    }

    fn rows<T>(
        &mut self,
        key: u64,
        rows: &[T],
        write: impl FnMut(&mut Encoder<'_>, &T) -> Written,
    ) -> Written {
        self.optional(key, some(rows), |encoder, rows| {
            write_list(encoder, rows, write)
        })
    }

    fn texts(&mut self, key: u64, texts: &[String]) -> Written {
        self.optional(key, some(texts), write_texts)
    }

    fn other(&mut self, other: &Other) -> Written {
        other
            .iter()
            .try_for_each(|(key, value)| self.entry(*key, |encoder| encoder.raw(value.bytes())))
    }
}

/// Writes a map. The entries are counted first, because the count comes first.
fn write_entries(
    encoder: &mut Encoder<'_>,
    write: impl Fn(&mut MapWriter<'_, '_>) -> Written,
) -> Written {
    let mut counter = MapWriter::Count(0);
    write(&mut counter)?;
    if let MapWriter::Count(count) = counter {
        encoder.map(count)?;
    }
    write(&mut MapWriter::Write(encoder))
}

fn write_map(write: impl Fn(&mut MapWriter<'_, '_>) -> Written) -> Result<SecretBytes> {
    encode_secret(|encoder| write_entries(encoder, &write))
}

/// An empty array is absent.
fn some<T>(values: &[T]) -> Option<&[T]> {
    (!values.is_empty()).then_some(values)
}

fn read_text(decoder: &mut Decoder<'_>) -> Result<String> {
    let text = decoder.text()?;
    need(text.len() <= MAX_TEXT, "item content")?;
    Ok(text.to_owned())
}

fn read_list<'a, T>(
    decoder: &mut Decoder<'a>,
    read: impl FnMut(&mut Decoder<'a>) -> Result<T>,
) -> Result<Vec<T>> {
    let values = list(decoder, read)?;
    need((1..=MAX_LIST).contains(&values.len()), "item content")?;
    Ok(values)
}

fn read_texts(decoder: &mut Decoder<'_>) -> Result<Vec<String>> {
    read_list(decoder, read_text)
}

fn write_texts(encoder: &mut Encoder<'_>, texts: &[String]) -> Written {
    write_list(encoder, texts, |encoder, text| encoder.text(text))
}

fn read_true(decoder: &mut Decoder<'_>) -> Result<()> {
    need(flag(decoder)?, "item content")
}

fn read_number(decoder: &mut Decoder<'_>) -> Result<u64> {
    Ok(decoder.uint()?)
}

fn distinct(ids: impl IntoIterator<Item = Id>) -> Result<()> {
    let mut found = BTreeSet::new();
    let once = ids.into_iter().all(|id| found.insert(id));
    need(once, "item content")
}

/// What a list shows of a field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldName {
    pub id: Id,
    pub name: String,
    pub kind: FieldType,
}

/// What a list shows of an item. It holds no secret.
pub struct Summary {
    pub item: Id,
    pub version: VersionId,
    pub kind: ItemKind,
    pub title: Option<String>,
    pub sites: Vec<String>,
    pub usernames: Vec<String>,
    pub tags: Vec<String>,
    pub folder: Option<Id>,
    pub fields: Vec<FieldName>,
    pub has_files: bool,
    pub created: Option<u64>,
    pub changed: Option<u64>,
    pub expires: Option<u64>,
    pub trashed: Option<u64>,
    /// The place in the order of a person. Items without one come last.
    pub position: Option<u64>,
    pub project: Option<Id>,
    /// IDs of this item in other systems.
    pub other_ids: Vec<String>,
    pub other: Other,
}

pub enum FieldValue {
    Text(SecretText),
    Bytes(SecretBytes),
    /// To another item, or to one of its fields.
    Link {
        section: SectionId,
        item: Id,
        field: Option<Id>,
    },
}

pub struct Field {
    pub id: Id,
    pub name: String,
    pub kind: FieldType,
    pub value: FieldValue,
    pub hidden: bool,
    pub issuer: Option<String>,
    /// The ID of this value in another system.
    pub other_id: Option<String>,
    pub other: Other,
}

pub struct FileName {
    pub id: Id,
    pub name: String,
    pub file: Pointer,
}

/// A value of another app without a place of its own.
pub enum Imported {
    Text(SecretText),
    Bytes(SecretBytes),
    Number(u64),
}

/// The secret part of an item.
pub struct Details {
    pub item: Id,
    pub version: VersionId,
    pub fields: Vec<Field>,
    pub files: Vec<FileName>,
    pub notes: Option<SecretText>,
    pub former_names: Vec<(Id, Vec<String>)>,
    /// The app that wrote this version.
    pub app: Option<String>,
    pub imported: Vec<(u64, Imported)>,
    pub previous_folder: Option<Id>,
    pub other: Other,
}

const LAST_KEY: u64 = 17;
const LAST_FIELD_KEY: u64 = 8;
const LAST_ITEM_KIND: u64 = ItemKind::Bookmark as u64;
const LAST_FIELD_TYPE: u64 = FieldType::Link as u64;

fn type_in_summary(row: &[u8]) -> Result<u64> {
    decode(row, |row| {
        array(row, 3)?;
        row.skip()?;
        row.skip()?;
        read_number(row)
    })
}

fn type_in_details(field: &[u8]) -> Result<u64> {
    decode(field, Entries::read)?.necessary(3, read_number)
}

impl FieldName {
    fn read(row: &mut Decoder<'_>) -> Result<Self> {
        array(row, 3)?;
        Ok(Self {
            id: read_id(row)?,
            name: read_text(row)?,
            kind: FieldType::read(row)?,
        })
    }

    fn write(&self, row: &mut Encoder<'_>) -> Written {
        row.array(3)?;
        row.bytes(self.id.bytes())?;
        row.text(&self.name)?;
        row.uint(self.kind as u64)
    }
}

impl Summary {
    /// Reads the summary that a row names.
    pub fn decode(bytes: &[u8], item: &Id, version: &VersionId) -> Result<Self> {
        let mut map = decode(bytes, Entries::read)?;
        map.identity(item, version)?;
        let newer = map.newer_kind() || map.newer_type(9, type_in_summary);
        ensure(!newer, Error::NeedsNewerApp, "newer item")?;
        Self::from_entries(map, bytes.len(), item, version)
    }

    fn from_entries(
        mut map: Entries<'_>,
        size: usize,
        item: &Id,
        version: &VersionId,
    ) -> Result<Self> {
        need(size <= MAX_SUMMARY, "item content")?;
        let fields = map.take(9, |rows| read_list(rows, FieldName::read))?;
        let fields = fields.unwrap_or_default();
        distinct(fields.iter().map(|field| field.id))?;
        Ok(Self {
            item: *item,
            version: *version,
            kind: map.necessary(3, ItemKind::read)?,
            title: map.take(4, read_text)?,
            sites: map.take(5, read_texts)?.unwrap_or_default(),
            usernames: map.take(6, read_texts)?.unwrap_or_default(),
            tags: map.take(7, read_texts)?.unwrap_or_default(),
            folder: map.take(8, read_id)?,
            fields,
            has_files: map.take(10, read_true)?.is_some(),
            created: map.take(11, read_number)?,
            changed: map.take(12, read_number)?,
            expires: map.take(13, read_number)?,
            trashed: map.take(14, read_number)?,
            position: map.take(15, read_number)?,
            project: map.take(16, read_id)?,
            other_ids: map.take(17, read_texts)?.unwrap_or_default(),
            other: map.rest(LAST_KEY)?,
        })
    }

    fn encode(&self) -> Result<SecretBytes> {
        write_map(|map| {
            map.entry(1, |value| value.bytes(self.item.bytes()))?;
            map.entry(2, |value| value.bytes(self.version.bytes()))?;
            map.entry(3, |value| value.uint(self.kind as u64))?;
            map.text(4, self.title.as_deref())?;
            map.texts(5, &self.sites)?;
            map.texts(6, &self.usernames)?;
            map.texts(7, &self.tags)?;
            map.id(8, self.folder)?;
            map.rows(9, &self.fields, |rows, field| field.write(rows))?;
            map.truth(10, self.has_files)?;
            map.number(11, self.created)?;
            map.number(12, self.changed)?;
            map.number(13, self.expires)?;
            map.number(14, self.trashed)?;
            map.number(15, self.position)?;
            map.id(16, self.project)?;
            map.texts(17, &self.other_ids)?;
            map.other(&self.other)
        })
    }
}

impl Field {
    fn read(field: &mut Decoder<'_>) -> Result<Self> {
        let mut map = Entries::read(field)?;
        let kind = map.necessary(3, FieldType::read)?;
        need(map.has(6) == (kind == FieldType::Link), "item content")?;
        let value = if kind == FieldType::Link {
            map.necessary(6, |link| {
                array(link, 3)?;
                Ok(FieldValue::Link {
                    section: hash(link)?,
                    item: read_id(link)?,
                    field: optional(link, read_id)?,
                })
            })?
        } else {
            map.necessary(4, |value| {
                Ok(match read_text_or_bytes(value)? {
                    Ok(text) => FieldValue::Text(text),
                    Err(bytes) => FieldValue::Bytes(bytes),
                })
            })?
        };
        Ok(Self {
            id: map.necessary(1, read_id)?,
            name: map.necessary(2, read_text)?,
            kind,
            value,
            hidden: map.take(5, read_true)?.is_some(),
            issuer: map.take(7, read_text)?,
            other_id: map.take(8, read_text)?,
            other: map.rest(LAST_FIELD_KEY)?,
        })
    }

    fn write(&self, encoder: &mut Encoder<'_>) -> Written {
        write_entries(encoder, |map| {
            map.entry(1, |value| value.bytes(self.id.bytes()))?;
            map.text(2, Some(&self.name))?;
            map.entry(3, |value| value.uint(self.kind as u64))?;
            match &self.value {
                FieldValue::Text(text) => map.text(4, Some(text.text()))?,
                FieldValue::Bytes(bytes) => map.entry(4, |value| value.bytes(bytes.bytes()))?,
                FieldValue::Link { .. } => {}
            }
            map.truth(5, self.hidden)?;
            if let FieldValue::Link {
                section,
                item,
                field,
            } = &self.value
            {
                map.entry(6, |link| {
                    link.array(3)?;
                    link.bytes(&section.0)?;
                    link.bytes(item.bytes())?;
                    write_optional(link, field.as_ref().map(|id| id.bytes().as_slice()))
                })?;
            }
            map.text(7, self.issuer.as_deref())?;
            map.text(8, self.other_id.as_deref())?;
            map.other(&self.other)
        })
    }
}

fn read_text_or_bytes(
    value: &mut Decoder<'_>,
) -> Result<std::result::Result<SecretText, SecretBytes>> {
    if let Ok(text) = value.text() {
        return Ok(Ok(SecretText::new(text.to_owned())));
    }
    Ok(Err(SecretBytes::new(value.bytes()?.to_vec())))
}

impl Imported {
    fn read(value: &mut Decoder<'_>) -> Result<Self> {
        if let Ok(number) = value.uint() {
            return Ok(Self::Number(number));
        }
        Ok(match read_text_or_bytes(value)? {
            Ok(text) => Self::Text(text),
            Err(bytes) => Self::Bytes(bytes),
        })
    }

    fn write(&self, value: &mut Encoder<'_>) -> Written {
        match self {
            Self::Text(text) => value.text(text.text()),
            Self::Bytes(bytes) => value.bytes(bytes.bytes()),
            Self::Number(number) => value.uint(*number),
        }
    }

    fn hash(&self) -> Option<Hash> {
        match self {
            Self::Bytes(bytes) => bytes.bytes().try_into().ok().map(Hash),
            _ => None,
        }
    }
}

impl Details {
    fn from_entries(mut map: Entries<'_>, item: &Id, version: &VersionId) -> Result<Self> {
        let fields = map.take(3, |rows| read_list(rows, Field::read))?;
        let files = map.take(4, |rows| {
            read_list(rows, |row| {
                array(row, 3)?;
                Ok(FileName {
                    id: read_id(row)?,
                    name: read_text(row)?,
                    file: Pointer::read(row)?,
                })
            })
        })?;
        let former_names = map.take(6, |rows| {
            read_list(rows, |row| {
                array(row, 2)?;
                Ok((read_id(row)?, read_texts(row)?))
            })
        })?;
        let imported = map.take(8, |values| {
            let count = values.map()?;
            (0..count)
                .map(|_| Ok((values.uint()?, Imported::read(values)?)))
                .collect::<Result<Vec<_>>>()
        })?;
        let has_first_key =
            |values: &Vec<(u64, _)>| values.first().is_some_and(|(key, _)| *key > 0);
        need(imported.as_ref().is_none_or(has_first_key), "item content")?;
        let found = Self {
            item: *item,
            version: *version,
            fields: fields.unwrap_or_default(),
            files: files.unwrap_or_default(),
            notes: map.take(5, |notes| Ok(SecretText::new(notes.text()?.to_owned())))?,
            former_names: former_names.unwrap_or_default(),
            app: map.take(7, read_text)?,
            imported: imported.unwrap_or_default(),
            previous_folder: map.take(9, read_id)?,
            other: map.rest(LAST_KEY)?,
        };
        distinct(found.fields.iter().map(|field| field.id))?;
        distinct(found.files.iter().map(|file| file.id))?;
        distinct(found.former_names.iter().map(|(id, _)| *id))?;
        Ok(found)
    }

    fn encode(&self) -> Result<SecretBytes> {
        write_map(|map| {
            map.entry(1, |value| value.bytes(self.item.bytes()))?;
            map.entry(2, |value| value.bytes(self.version.bytes()))?;
            map.rows(3, &self.fields, |rows, field| field.write(rows))?;
            map.rows(4, &self.files, |rows, file| {
                rows.array(3)?;
                rows.bytes(file.id.bytes())?;
                rows.text(&file.name)?;
                file.file.write(rows)
            })?;
            map.text(5, self.notes.as_ref().map(SecretText::text))?;
            map.rows(6, &self.former_names, |rows, (id, names)| {
                rows.array(2)?;
                rows.bytes(id.bytes())?;
                write_texts(rows, names)
            })?;
            map.text(7, self.app.as_deref())?;
            map.optional(8, some(&self.imported), |values, imported| {
                values.map(imported.len())?;
                imported.iter().try_for_each(|(key, value)| {
                    values.uint(*key)?;
                    value.write(values)
                })
            })?;
            map.id(9, self.previous_folder)?;
            map.other(&self.other)
        })
    }
}

/// One version of an item.
pub struct Item {
    pub summary: Summary,
    pub details: Details,
}

impl Item {
    /// An item with a new ID and no content. A save gives it its version.
    pub fn new(kind: ItemKind) -> Result<Self> {
        let item = Id::new(random())?;
        let version = VersionId::new([1; 24])?;
        Ok(Self {
            summary: Summary {
                item,
                version,
                kind,
                title: None,
                sites: Vec::new(),
                usernames: Vec::new(),
                tags: Vec::new(),
                folder: None,
                fields: Vec::new(),
                has_files: false,
                created: None,
                changed: None,
                expires: None,
                trashed: None,
                position: None,
                project: None,
                other_ids: Vec::new(),
                other: Vec::new(),
            },
            details: Details {
                item,
                version,
                fields: Vec::new(),
                files: Vec::new(),
                notes: None,
                former_names: Vec::new(),
                app: None,
                imported: Vec::new(),
                previous_folder: None,
                other: Vec::new(),
            },
        })
    }

    /// Names a new version. The summary then shows exactly the fields and files of the details.
    pub(crate) fn set_version(&mut self, item: Id, version: VersionId) {
        (self.summary.item, self.summary.version) = (item, version);
        (self.details.item, self.details.version) = (item, version);
        let fields = self.details.fields.iter().map(|field| FieldName {
            id: field.id,
            name: field.name.clone(),
            kind: field.kind,
        });
        self.summary.fields = fields.collect();
        self.summary.has_files = !self.details.files.is_empty();
    }

    /// Reads the two objects of the version that a row names.
    pub fn decode(summary: &[u8], details: &[u8], item: &Id, version: &VersionId) -> Result<Self> {
        let size = summary.len();
        let mut summary = decode(summary, Entries::read)?;
        let mut details = decode(details, Entries::read)?;
        summary.identity(item, version)?;
        details.identity(item, version)?;
        let newer = summary.newer_kind()
            || summary.newer_type(9, type_in_summary)
            || details.newer_type(3, type_in_details);
        ensure(!newer, Error::NeedsNewerApp, "newer item")?;
        let found = Self {
            summary: Summary::from_entries(summary, size, item, version)?,
            details: Details::from_entries(details, item, version)?,
        };
        let names = found
            .details
            .fields
            .iter()
            .map(|field| (field.id, &field.name, field.kind));
        let shown = found
            .summary
            .fields
            .iter()
            .map(|field| (field.id, &field.name, field.kind));
        need(shown.eq(names), "item content")?;
        let has_files = !found.details.files.is_empty();
        need(found.summary.has_files == has_files, "item content")?;
        let is_bookmark = found.summary.kind == ItemKind::Bookmark;
        need(!is_bookmark || found.bookmark().is_some(), "item content")?;
        Ok(found)
    }

    /// Encodes the summary and the details. Refuses content that a reader would refuse.
    pub fn encode(&self) -> Result<(SecretBytes, SecretBytes)> {
        let (summary, details) = (self.summary.encode()?, self.details.encode()?);
        let (item, version) = (&self.summary.item, &self.summary.version);
        Self::decode(summary.bytes(), details.bytes(), item, version)
            .map_err(|_| Error::InvalidInput)?;
        Ok((summary, details))
    }

    /// What a bookmark says about its section.
    pub fn bookmark(&self) -> Option<Bookmark> {
        let [
            (1, vault),
            (2, section),
            (3, Imported::Number(revision)),
            (4, save),
        ] = self.details.imported.as_slice()
        else {
            return None;
        };
        let found = Bookmark {
            vault: vault.hash()?,
            section: section.hash()?,
            revision: *revision,
            save: save.hash()?,
        };
        let is_valid = self.summary.kind == ItemKind::Bookmark
            && found.revision > 0
            && self.summary.item.bytes() == &bookmark_id(&found.section);
        is_valid.then_some(found)
    }
}

/// A section that home expects, with the least save that it must have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bookmark {
    pub vault: VaultId,
    pub section: SectionId,
    pub revision: u64,
    pub save: Hash,
}

impl Bookmark {
    /// The values of the item that holds it.
    pub(crate) fn values(&self) -> Vec<(u64, Imported)> {
        let bytes = |hash: &Hash| Imported::Bytes(SecretBytes::new(hash.0.to_vec()));
        vec![
            (1, bytes(&self.vault)),
            (2, bytes(&self.section)),
            (3, Imported::Number(self.revision)),
            (4, bytes(&self.save)),
        ]
    }

    pub(crate) fn item(section: &SectionId) -> Result<Id> {
        Id::new(bookmark_id(section))
    }
}

/// The item ID of the bookmark of a section.
pub fn bookmark_id(section: &SectionId) -> [u8; 16] {
    let [id @ .., _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] =
        sha256(&[b"KPV2 bookmark", &section.0]).0;
    id
}

/// An attachment. Its pieces have a fixed size, and the last one has the remainder.
pub struct FileRecord {
    pub id: Id,
    pub size: u64,
    pub pieces: Vec<Pointer>,
}

impl FileRecord {
    pub fn decode(bytes: &[u8], id: &Id) -> Result<Self> {
        let found = decode(bytes, |file| {
            array(file, 3)?;
            Ok(Self {
                id: read_id(file)?,
                size: file.uint()?,
                pieces: list(file, Pointer::read)?,
            })
        })?;
        need(found.id == *id, "file")?;
        let count = found.size.div_ceil(PIECE as u64);
        need(
            found.size <= MAX_FILE && found.pieces.len() as u64 == count,
            "file size",
        )?;
        let mut addresses = BTreeSet::new();
        let once = found
            .pieces
            .iter()
            .all(|piece| addresses.insert(piece.address));
        need(once, "repeated piece")?;
        Ok(found)
    }

    pub fn encode(&self) -> Result<SecretBytes> {
        encode_secret(|file| {
            file.array(3)?;
            file.bytes(self.id.bytes())?;
            file.uint(self.size)?;
            write_list(file, &self.pieces, |file, piece| piece.write(file))
        })
    }

    /// Counts the next piece before it is stored.
    pub fn grow(&mut self, length: usize) -> Result<()> {
        let size = self.size.checked_add(length as u64);
        let size = size.filter(|size| *size <= MAX_FILE);
        self.size = size.ok_or(Error::TooLarge)?;
        Ok(())
    }

    /// Each piece with its exact length.
    pub fn lengths(&self) -> impl Iterator<Item = (&Pointer, u64)> {
        let mut left = self.size;
        self.pieces.iter().map(move |piece| {
            let length = left.min(PIECE as u64);
            left = left.saturating_sub(length);
            (piece, length)
        })
    }
}

/// One page of the history of an item.
pub struct HistoryPage {
    pub item: Id,
    /// In decreasing order. Only the first page has any.
    pub earlier: Vec<Version>,
    /// In decreasing order, across all pages.
    pub erased: Vec<VersionId>,
    pub next: Option<Pointer>,
}

impl HistoryPage {
    pub fn decode(bytes: &[u8], item: &Id) -> Result<Self> {
        let mut map = decode(bytes, Entries::read)?;
        let page = Self {
            item: map.necessary(1, read_id)?,
            earlier: map.necessary(2, |rows| list(rows, Version::read))?,
            erased: map.necessary(3, |ids| list(ids, read_version_id))?,
            next: map.take(4, Pointer::read)?,
        };
        let is_known = map.0.is_empty() && page.item == *item;
        let fits = page.earlier.len() <= MAX_EARLIER && page.erased.len() <= MAX_ERASED;
        need(is_known && fits, "history")?;
        Ok(page)
    }

    pub fn encode(&self) -> Result<SecretBytes> {
        write_map(|map| {
            map.entry(1, |value| value.bytes(self.item.bytes()))?;
            map.entry(2, |rows| {
                write_list(rows, &self.earlier, |rows, version| version.write(rows))
            })?;
            map.entry(3, |ids| {
                write_list(ids, &self.erased, |ids, id| ids.bytes(id.bytes()))
            })?;
            map.optional(4, self.next.as_ref(), |value, next| next.write(value))
        })
    }
}

/// The history of one item, from all its pages.
#[derive(Default)]
pub struct History {
    /// In decreasing order.
    pub earlier: Vec<Version>,
    /// In decreasing order.
    pub erased: Vec<VersionId>,
}

impl History {
    /// The history after a change. `replaced` are the versions that were current until now. They
    /// stay for one more change, also above the limit.
    pub fn after(self, replaced: &[Version], limit: u64) -> Self {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let stays = |id: &VersionId| replaced.iter().any(|version| version.id == *id);
        let mut versions: Vec<_> = self.earlier;
        versions.extend_from_slice(replaced);
        versions.sort_by_key(|version| Reverse(version.id));
        let ids = versions.iter().map(|version| version.id);
        let all: BTreeSet<_> = ids.chain(self.erased).map(Reverse).collect();
        let beyond: BTreeSet<_> = all.iter().skip(limit).map(|id| id.0).collect();
        versions.retain(|version| !beyond.contains(&version.id) || stays(&version.id));
        let kept: BTreeSet<_> = versions.iter().map(|version| version.id).collect();
        Self {
            earlier: versions,
            erased: all
                .into_iter()
                .map(|id| id.0)
                .filter(|id| !kept.contains(id))
                .collect(),
        }
    }

    /// Stores the pages, the last one first, and returns the row that names them.
    pub fn write(&self, item: Id, seal: &SealNode<'_>) -> Result<HistoryRow> {
        let mut parts = self.erased.chunks(MAX_ERASED).rev().peekable();
        let mut next = None;
        loop {
            let erased = parts.next().unwrap_or_default();
            let is_first = parts.peek().is_none();
            let page = HistoryPage {
                item,
                earlier: self.earlier.iter().filter(|_| is_first).cloned().collect(),
                erased: erased.to_vec(),
                next,
            };
            let pointer = seal(ObjectKind::HistoryPage, page.encode()?.bytes())?;
            if is_first {
                return Ok(HistoryRow {
                    item,
                    first_page: pointer,
                });
            }
            next = Some(pointer);
        }
    }

    /// Reads all pages. The item must be in the current list and share no version ID.
    pub fn read(
        item: &Id,
        first: &Pointer,
        current: Option<&CurrentRow>,
        open: &OpenNode<'_>,
    ) -> Result<Self> {
        let at_first = |error: Error| error.at(Place::Block(first.address));
        need(current.is_some(), "orphan history").map_err(at_first)?;
        let (mut found, mut pages) = (Self::default(), BTreeSet::new());
        let mut next = Some(first.clone());
        while let Some(pointer) = next {
            need(pages.insert(pointer.address), "history cycle")
                .map_err(|error| error.at(Place::Block(pointer.address)))?;
            let bytes = open(ObjectKind::HistoryPage, &pointer)?;
            next = HistoryPage::decode(bytes.bytes(), item)
                .and_then(|page| found.add(page, pages.len() == 1))
                .map_err(|error| error.at(Place::Block(pointer.address)))?;
        }
        found.check_ids(current).map_err(at_first)?;
        Ok(found)
    }

    /// Returns the pointer to the next page.
    fn add(&mut self, page: HistoryPage, is_first: bool) -> Result<Option<Pointer>> {
        if is_first {
            self.earlier = page.earlier;
        } else {
            let is_overflow = page.earlier.is_empty() && !page.erased.is_empty();
            need(is_overflow, "overflow page")?;
        }
        let last = self.erased.last().into_iter();
        let in_order = last.chain(&page.erased).is_sorted_by(|a, b| a > b);
        need(in_order, "erased order")?;
        self.erased.extend(page.erased);
        Ok(page.next)
    }

    fn check_ids(&self, current: Option<&CurrentRow>) -> Result<()> {
        let earlier = &self.earlier;
        need(earlier.is_sorted_by(|a, b| a.id > b.id), "earlier order")?;
        let mut ids: BTreeSet<_> = self.erased.iter().copied().collect();
        let apart = earlier.iter().all(|version| ids.insert(version.id));
        need(apart, "earlier and erased")?;
        let current = current.map_or(&[][..], |row| &row.versions);
        let retired = current.iter().any(|version| ids.contains(&version.id));
        need(!retired, "retired version")
    }
}
