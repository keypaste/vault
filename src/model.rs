use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::{
    Deserialize, Deserializer, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer,
};
use zeroize::ZeroizeOnDrop;

use crate::{INVALID, Result, UNSUPPORTED};

pub(crate) const MAX_HISTORY: usize = 256;
pub(crate) const MAX_BLOBS: usize = 4096;
pub(crate) const MAX_RECORDS: usize = 4096;
pub(crate) const MAX_PROJECTS: usize = 4096;
pub(crate) const MAX_BINDINGS: usize = 4096;
pub(crate) const MAX_FIELDS: usize = 256;
// For short lists comparing the preceding entries costs less than building two hash tables.
const FIELD_SCAN_LIMIT: usize = 8;
pub(crate) const MAX_ATTACHMENTS: usize = 256;
pub(crate) const MAX_TIME: u64 = 253_402_300_799;
const MAX_EXTRAS: usize = 64;

#[repr(u8)]
#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    #[default]
    Text,
    Secret,
    Note,
    #[serde(skip)]
    Unsupported,
}

impl zeroize::DefaultIsZeroes for Kind {}

impl<'de> Deserialize<'de> for Kind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct KindString;
        impl Visitor<'_> for KindString {
            type Value = Kind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a field kind string")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> std::result::Result<Kind, E> {
                Ok(match text {
                    "text" => Kind::Text,
                    "secret" => Kind::Secret,
                    "note" => Kind::Note,
                    // Defer unsupported strings to validation so earlier errors keep their precedence.
                    _ => Kind::Unsupported,
                })
            }
        }
        deserializer.deserialize_str(KindString)
    }
}

// Serde's struct deserializer also accepts positional arrays. Only forward maps to it.
pub(crate) fn object_members<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

// Stage small lists on the stack to allocate the final length once.
fn list_entries<'de, const WINDOW: usize, T, A>(
    mut seq: A,
    limit: usize,
) -> std::result::Result<Vec<T>, A::Error>
where
    A: SeqAccess<'de>,
    T: Deserialize<'de>,
{
    let Some(first) = seq.next_element()? else {
        return Ok(Vec::new());
    };
    let mut staged = [const { None }; WINDOW];
    let window = WINDOW.min(limit + 1);
    staged[0] = Some(first);
    let mut len = 1;
    for slot in &mut staged[1..window] {
        let Some(value) = seq.next_element()? else {
            break;
        };
        *slot = Some(value);
        len += 1;
    }
    let mut entries = Vec::with_capacity(len);
    entries.extend(staged.into_iter().take(len).flatten());
    if len < window {
        return Ok(entries);
    }
    // Retain one excess typed element for validation and consume the rest without growing the list.
    while entries.len() <= limit {
        let Some(value) = seq.next_element()? else {
            return Ok(entries);
        };
        entries.push(value);
    }
    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
    Ok(entries)
}

pub(crate) fn bounded<'de, const MAX: usize, D, T>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct List<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for List<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> std::result::Result<Vec<T>, A::Error> {
            match N {
                MAX_EXTRAS => list_entries::<{ MAX_EXTRAS + 1 }, _, _>(seq, N),
                _ => list_entries::<4, _, _>(seq, N),
            }
        }
    }
    deserializer.deserialize_seq(List::<T, MAX>(PhantomData))
}

macro_rules! object {
    ($(#[$attr:meta])* $name:ident $body:tt) => {
        $crate::model::object! { $(#[$attr])* pub(crate) struct $name $body }
    };
    ($(#[$attr:meta])* $vis:vis struct $name:ident { $($(#[$member:meta])* $field:ident: $ty:ty),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(serde::Serialize, Clone, PartialEq, Eq)]
        $vis struct $name {
            $($vis $field: $ty),+
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Members { $($(#[$member])* $field: $ty),+ }

                let Members { $($field),+ } = $crate::model::object_members(deserializer)?;
                Ok(Self { $($field),+ })
            }
        }
    };
}
pub(crate) use object;

object! {
    #[derive(ZeroizeOnDrop)]
    Extra {
        name: Box<str>,
        data: Binary,
    }
}

object! {
    #[derive(ZeroizeOnDrop)]
    Field {
        id: String,
        label: Box<str>,
        kind: Kind,
        value: String,
    }
}

object! {
    Attachment {
        id: String,
        name: Box<str>,
        blob: String,
    }
}

// Attachments and opaque extras share the same v1 byte representation.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Binary(Vec<u8>);

impl Binary {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for Binary {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        self.0.resize(self.0.capacity(), 0);
        crate::crypto::wipe(&mut self.0);
    }
}

impl ZeroizeOnDrop for Binary {}

impl serde::Serialize for Binary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        // The v1 JSON formatter controls both the encoded size and the wire representation.
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Binary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Encoded;
        impl Visitor<'_> for Encoded {
            type Value = Binary;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a padded Base64 string")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> std::result::Result<Binary, E> {
                if !text.len().is_multiple_of(4) {
                    return Err(E::custom(INVALID));
                }
                let mut bytes = Binary(vec![0; text.len() / 4 * 3]);
                let len = STANDARD
                    .decode_slice(text, &mut bytes.0)
                    .map_err(|_| E::custom(INVALID))?;
                bytes.0.truncate(len);
                Ok(bytes)
            }
        }
        deserializer.deserialize_str(Encoded)
    }
}

object! {
    #[derive(ZeroizeOnDrop)]
    Blob {
        id: String,
        data: Binary,
    }
}

object! {
    Revision {
        id: String,
        modified: u64,
        title: Box<str>,
        #[serde(deserialize_with = "bounded::<MAX_FIELDS, _, _>")]
        fields: Vec<Field>,
        #[serde(deserialize_with = "bounded::<MAX_ATTACHMENTS, _, _>")]
        attachments: Vec<Attachment>,
    }
}

object! {
    Record {
        id: String,
        current: Revision,
        #[serde(deserialize_with = "bounded::<MAX_HISTORY, _, _>")]
        history: Vec<Revision>,
        #[serde(deserialize_with = "bounded::<MAX_EXTRAS, _, _>")]
        extras: Vec<Extra>,
    }
}

object! {
    Binding {
        stage: String,
        variable: String,
        owner: String,
        field_id: String,
        kind: Kind,
    }
}

object! {
    Project {
        id: String,
        title: Box<str>,
        #[serde(deserialize_with = "bounded::<MAX_BINDINGS, _, _>")]
        bindings: Vec<Binding>,
        #[serde(deserialize_with = "bounded::<MAX_EXTRAS, _, _>")]
        extras: Vec<Extra>,
    }
}

object! {
    Vault {
        id: String,
        #[serde(deserialize_with = "bounded::<0, _, _>")]
        required: Vec<String>,
        #[serde(deserialize_with = "bounded::<MAX_RECORDS, _, _>")]
        records: Vec<Record>,
        #[serde(deserialize_with = "bounded::<MAX_PROJECTS, _, _>")]
        projects: Vec<Project>,
        #[serde(deserialize_with = "bounded::<MAX_BLOBS, _, _>")]
        blobs: Vec<Blob>,
        #[serde(deserialize_with = "bounded::<MAX_EXTRAS, _, _>")]
        extras: Vec<Extra>,
    }
}

pub(crate) fn check_id(value: &str) -> Result<()> {
    let bytes: &[u8; 32] = value.as_bytes().try_into().map_err(|_| INVALID)?;
    // Check both ranges for every byte so the compiler can process the fixed array in parallel.
    let valid = bytes.iter().fold(true, |valid, &b| {
        valid & (b.is_ascii_digit() | (b'a'..=b'f').contains(&b))
    });
    valid.then_some(()).ok_or(INVALID)
}

pub(crate) fn check_name(value: &str) -> Result<()> {
    let mut visible = false;
    for c in value.chars() {
        if c <= '\u{1f}' || c == '\u{7f}' {
            return Err(INVALID);
        }
        visible |= !c.is_whitespace();
    }
    visible.then_some(()).ok_or(INVALID)
}

fn check_kind(kind: Kind) -> Result<()> {
    match kind {
        Kind::Text | Kind::Secret | Kind::Note => Ok(()),
        Kind::Unsupported => Err(UNSUPPORTED),
    }
}

fn claim<T: Eq + Hash>(seen: &mut HashSet<T>, key: T) -> Result<()> {
    seen.insert(key).then_some(()).ok_or(INVALID)
}

fn check_extras(extras: &[Extra]) -> Result<()> {
    if extras.len() > MAX_EXTRAS {
        return Err(UNSUPPORTED);
    }
    let mut names = HashSet::with_capacity(extras.len());
    for extra in extras {
        check_name(&extra.name)?;
        claim(&mut names, &extra.name)?;
    }
    Ok(())
}

// The previous row already established ID uniqueness and record-wide kind stability.
fn reuse_field_checks(previous: &[Field], fields: &[Field]) -> Result<bool> {
    if previous.len() != fields.len() {
        return Ok(false);
    }
    let mut renamed = None;
    for (index, (old, field)) in previous.iter().zip(fields).enumerate() {
        if old.id != field.id || old.kind != field.kind {
            return Ok(false);
        }
        if old.label != field.label {
            if renamed.is_some() {
                return Ok(false);
            }
            renamed = Some(index);
        }
    }
    if let Some(index) = renamed {
        let label = &fields[index].label;
        check_name(label)?;
        if fields
            .iter()
            .enumerate()
            .any(|(i, f)| i != index && f.label == *label)
        {
            return Err(INVALID);
        }
    }
    Ok(true)
}

fn check_record(record: &Record, used: &mut HashMap<&str, bool>) -> Result<()> {
    check_extras(&record.extras)?;
    if record.history.len() > MAX_HISTORY {
        return Err(UNSUPPORTED);
    }

    // Cross-revision uniqueness and kind checks need state only if a prior revision exists.
    let mut history = (!record.history.is_empty()).then(|| {
        (
            HashSet::with_capacity(1 + record.history.len()),
            HashMap::new(),
        )
    });
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut previous = None;
    for row in std::iter::once(&record.current).chain(&record.history) {
        check_id(&row.id)?;
        if let Some((revisions, _)) = &mut history {
            claim(revisions, &row.id)?;
        }
        check_name(&row.title)?;
        if row.modified > MAX_TIME
            || row.fields.len() > MAX_FIELDS
            || row.attachments.len() > MAX_ATTACHMENTS
        {
            return Err(INVALID);
        }

        let checked = match previous {
            Some(fields) => reuse_field_checks(fields, &row.fields)?,
            None => false,
        };
        if !checked {
            ids.clear();
            names.clear();
            for (index, field) in row.fields.iter().enumerate() {
                check_id(&field.id)?;
                check_name(&field.label)?;
                check_kind(field.kind)?;
                if row.fields.len() <= FIELD_SCAN_LIMIT {
                    if row.fields[..index]
                        .iter()
                        .any(|old| old.id == field.id || old.label == field.label)
                    {
                        return Err(INVALID);
                    }
                } else {
                    claim(&mut ids, &field.id)?;
                    claim(&mut names, &field.label)?;
                }
                if let Some((_, kinds)) = &mut history
                    && kinds
                        .insert(&field.id, field.kind)
                        .is_some_and(|kind| kind != field.kind)
                {
                    return Err(INVALID);
                }
            }
        }
        previous = Some(row.fields.as_slice());

        ids.clear();
        names.clear();
        for file in &row.attachments {
            check_id(&file.id)?;
            check_name(&file.name)?;
            claim(&mut ids, &file.id)?;
            claim(&mut names, &file.name)?;
            *used.get_mut(file.blob.as_str()).ok_or(INVALID)? = true;
        }
    }
    Ok(())
}

fn check_project(project: &Project) -> Result<()> {
    check_name(&project.title)?;
    check_extras(&project.extras)?;
    if project.bindings.len() > MAX_BINDINGS {
        return Err(UNSUPPORTED);
    }
    let mut pairs = HashSet::with_capacity(project.bindings.len());
    for binding in &project.bindings {
        check_name(&binding.stage)?;
        check_name(&binding.variable)?;
        check_id(&binding.owner)?;
        check_id(&binding.field_id)?;
        check_kind(binding.kind)?;
        // A missing or incompatible target remains available for repair.
        claim(&mut pairs, (&binding.stage, &binding.variable))?;
    }
    Ok(())
}

pub(crate) fn validate(doc: &Vault) -> Result<()> {
    if !doc.required.is_empty()
        || doc.records.len() > MAX_RECORDS
        || doc.projects.len() > MAX_PROJECTS
        || doc.blobs.len() > MAX_BLOBS
    {
        return Err(UNSUPPORTED);
    }
    check_id(&doc.id)?;
    check_extras(&doc.extras)?;

    let mut used = HashMap::with_capacity(doc.blobs.len());
    for blob in &doc.blobs {
        check_id(&blob.id)?;
        if used.insert(blob.id.as_str(), false).is_some() {
            return Err(INVALID);
        }
    }

    let mut owners = HashSet::with_capacity(doc.records.len() + doc.projects.len());
    for record in &doc.records {
        check_id(&record.id)?;
        claim(&mut owners, &record.id)?;
        check_record(record, &mut used)?;
    }
    if used.values().any(|referenced| !referenced) {
        return Err(INVALID);
    }
    for project in &doc.projects {
        check_id(&project.id)?;
        claim(&mut owners, &project.id)?;
        check_project(project)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_require_exactly_32_lowercase_hex_digits() {
        for i in 0..32 {
            let mut bytes = *b"0123456789abcdef0123456789abcdef";
            for byte in 0..=127 {
                bytes[i] = byte;
                let id = std::str::from_utf8(&bytes).unwrap();
                assert_eq!(check_id(id).is_ok(), b"0123456789abcdef".contains(&byte));
            }
        }
        for bad in ["0".repeat(31), "0".repeat(33), "é".repeat(16)] {
            assert_eq!(check_id(&bad), Err(INVALID));
        }
    }

    #[test]
    fn members_are_required_once_by_decoded_name() {
        let valid = r#"{"data":"","\u006eame":"item"}"#;
        assert!(serde_json::from_str::<Extra>(valid).is_ok());
        for invalid in [
            r#"["item",""]"#,
            r#"{"name":"item","data":"","\u006eame":"item"}"#,
            r#"{"name":"item","data":"","other":1}"#,
            r#"{"name":"item"}"#,
            r#"{"name":"item","data":null}"#,
            r#"{"name":"\ud800","data":""}"#,
        ] {
            assert!(serde_json::from_str::<Extra>(invalid).is_err());
        }
    }

    #[test]
    fn nested_objects_and_unsigned_integer_spelling_are_strict() {
        let row = r#"{"id":"a","modified":0,"title":"b","fields":[],"attachments":[]}"#;
        assert!(serde_json::from_str::<Revision>(row).is_ok());
        for token in ["-0", "-1", "1e0", "0.0", "01", r#""1""#, "true"] {
            assert!(serde_json::from_str::<Revision>(&row.replace('0', token)).is_err());
        }
        let array = row.replace(r#""fields":[]"#, r#""fields":[["a","b","text",""]]"#);
        assert!(serde_json::from_str::<Revision>(&array).is_err());
    }

    #[test]
    fn binary_requires_a_canonical_string_after_json_unescaping() {
        let decode = |s: &str| serde_json::from_str::<Binary>(s);
        for (spelling, bytes) in [
            (r#""""#, &[][..]),
            (r#""AA==""#, &[0]),
            (r#""AP8=""#, &[0, 255]),
            (r#""+\u002f\/\/""#, &[251, 255, 255]),
        ] {
            assert!(decode(spelling).unwrap() == Binary::from(bytes));
        }
        for invalid in ["AA", "AB==", "AP9=", "AA==AA==", "-_8=", "AA=\n", "éAA"] {
            assert!(decode(&serde_json::to_string(invalid).unwrap()).is_err());
        }
        assert!(decode("[0,255]").is_err());
        assert!(decode(&format!(r#""{}AA==AAAA""#, "A".repeat(4092))).is_err());
    }

    fn snapshot() -> Vault {
        serde_json::from_str(
            r#"{
              "id":"00000000000000000000000000000000","required":[],"extras":[],
              "records":[{
                "id":"11111111111111111111111111111111","extras":[],
                "current":{
                  "id":"22222222222222222222222222222222","modified":253402300799,
                  "title":"Now","fields":[],"attachments":[]
                },
                "history":[{
                  "id":"33333333333333333333333333333333","modified":0,"title":"Then",
                  "fields":[{"id":"44444444444444444444444444444444","label":"A","kind":"note","value":""}],
                  "attachments":[{"id":"44444444444444444444444444444444","name":"A","blob":"11111111111111111111111111111111"}]
                }]
              }],
              "blobs":[{"id":"11111111111111111111111111111111","data":"AA=="}],
              "projects":[{
                "id":"55555555555555555555555555555555","title":"P","extras":[],
                "bindings":[{"stage":"dev","variable":"X","owner":"11111111111111111111111111111111",
                             "field_id":"44444444444444444444444444444444","kind":"secret"}]
              }]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn field_identity_and_label_rules_hold_across_the_scan_limit() {
        for count in [FIELD_SCAN_LIMIT, FIELD_SCAN_LIMIT + 1] {
            let mut doc = snapshot();
            let record = &mut doc.records[0];
            record.history.clear();
            doc.blobs.clear();
            record.current.fields = (0..count)
                .map(|i| Field {
                    id: format!("{i:032x}"),
                    label: format!("Field {i}").into_boxed_str(),
                    kind: Kind::Text,
                    value: String::new(),
                })
                .collect();
            assert_eq!(validate(&doc), Ok(()));
            let last = count - 1;
            doc.records[0].current.fields[last].id = "0".repeat(32);
            assert_eq!(validate(&doc), Err(INVALID));
            doc.records[0].current.fields[last].id = format!("{last:032x}");
            doc.records[0].current.fields[last].label = "Field 0".into();
            assert_eq!(validate(&doc), Err(INVALID));
        }
    }

    #[test]
    fn short_field_lists_use_exact_capacity_and_overflow_is_not_truncated() {
        let mut doc = snapshot();
        let row = &mut doc.records[0].history[0];
        assert_eq!(row.fields.capacity(), 1);
        let sample = row.fields[0].clone();
        for i in 1..=256 {
            row.fields.push(Field {
                id: format!("{i:032x}"),
                label: i.to_string().into_boxed_str(),
                kind: sample.kind,
                value: String::new(),
            });
            if i <= 3 {
                let bytes = crate::storage::encode(&row).unwrap();
                let decoded: Revision = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(decoded.fields.capacity(), i + 1);
                assert!(decoded.fields == row.fields);
            }
        }
        let encoded = crate::storage::encode(&doc).unwrap();
        let oversized: Vault = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(oversized.records[0].history[0].fields.len(), 257);
        assert_eq!(validate(&oversized), Err(INVALID));
        doc.records[0].history[0].fields.pop();
        assert_eq!(validate(&doc), Ok(()));
    }

    #[test]
    fn extra_lists_keep_one_typed_overflow_element() {
        let decode = |count| {
            let mut doc = snapshot();
            doc.extras = (0..count)
                .map(|i| Extra {
                    name: format!("setting-{i}").into_boxed_str(),
                    data: Binary::from(&[7][..]),
                })
                .collect();
            let encoded = crate::storage::encode(&doc).unwrap();
            serde_json::from_slice::<Vault>(&encoded).unwrap()
        };
        for count in [0, 1, 33, MAX_EXTRAS] {
            let doc = decode(count);
            assert_eq!(doc.extras.len(), count);
            assert_eq!(doc.extras.capacity(), count);
            assert_eq!(validate(&doc), Ok(()));
        }
        let doc = decode(MAX_EXTRAS + 2);
        assert_eq!(doc.extras.len(), MAX_EXTRAS + 1);
        assert_eq!(validate(&doc), Err(UNSUPPORTED));
    }

    #[test]
    fn field_kinds_require_strings_and_unknown_kinds_fail_during_validation() {
        let known: Kind = serde_json::from_str(r#""\u0073ecret""#).unwrap();
        assert_eq!(serde_json::to_string(&known).unwrap(), r#""secret""#);
        for invalid in ["0", "null", r#"{"text":null}"#, r#"["note"]"#] {
            assert!(serde_json::from_str::<Kind>(invalid).is_err());
        }
        let mut doc = snapshot();
        doc.records[0].history[0].fields[0].kind = serde_json::from_str(r#""unknown""#).unwrap();
        assert_eq!(validate(&doc), Err(UNSUPPORTED));
        assert!(crate::storage::encode(&doc).is_err());
        doc.records[0].current.title = " ".into();
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn repeated_fields_still_check_renames_and_attachment_links() {
        let mut doc = snapshot();
        let item = &mut doc.records[0];
        let mut added = item.history[0].fields[0].clone();
        added.id = "a".repeat(32);
        added.label = "B".into();
        item.history[0].fields.push(added);
        item.current.fields.clone_from(&item.history[0].fields);
        item.current.fields[1].value = "new value".into();
        assert_eq!(validate(&doc), Ok(()));
        for label in [" ", "A", "C\n"] {
            doc.records[0].history[0].fields[1].label = label.into();
            assert_eq!(validate(&doc), Err(INVALID));
        }
        doc.records[0].history[0].fields[1].label = "C".into();
        assert_eq!(validate(&doc), Ok(()));
        doc.records[0].history[0].attachments[0].blob = "b".repeat(32);
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn changing_two_labels_together_can_swap_them_but_cannot_reassign_a_kind() {
        crate::crypto::init().unwrap();
        let mut doc = crate::shop::shop();
        let item = &mut doc.records[0];
        let mut prior = item.current.clone();
        prior.id = crate::crypto::identifier();
        let [first, second] = prior.fields.as_mut_slice() else {
            panic!("expected two fields")
        };
        std::mem::swap(&mut first.label, &mut second.label);
        item.history.push(prior);
        assert_eq!(validate(&doc), Ok(()));
        let item = &mut doc.records[0];
        let mut gap = item.current.clone();
        gap.id = crate::crypto::identifier();
        gap.fields.clear();
        item.history.insert(0, gap);
        item.history[1].fields[0].kind = Kind::Text;
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn unsupported_features_cannot_grow_an_unbounded_list() {
        let required = vec!["\"\""; 4096].join(",");
        let data = format!(
            r#"{{"id":"00000000000000000000000000000000","required":[{required}],"records":[],"projects":[],"blobs":[],"extras":[]}}"#
        );
        let doc: Vault = serde_json::from_str(&data).unwrap();
        assert_eq!(doc.required.len(), 1);
        assert_eq!(validate(&doc), Err(UNSUPPORTED));
    }

    #[test]
    fn history_can_be_the_only_blob_user() {
        let mut doc = snapshot();
        assert_eq!(validate(&doc), Ok(()));
        let blobs = std::mem::take(&mut doc.blobs);
        assert_eq!(validate(&doc), Err(INVALID));
        doc.blobs = blobs;
        doc.records[0].history.clear();
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn field_kind_is_stable_per_record_but_bindings_can_be_broken() {
        let mut doc = snapshot();
        let item = &mut doc.records[0];
        item.current.fields.clone_from(&item.history[0].fields);
        let mut other = item.clone();
        other.id = "a".repeat(32);
        other.current.fields[0].kind = Kind::Text;
        other.history.clear();
        doc.records.push(other);
        assert_eq!(validate(&doc), Ok(()));
        doc.records[0].history[0].fields[0].kind = Kind::Text;
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn duplicate_bindings_and_shared_owner_ids_are_invalid() {
        let mut doc = snapshot();
        let bindings = &mut doc.projects[0].bindings;
        bindings.push(bindings[0].clone());
        assert_eq!(validate(&doc), Err(INVALID));
        doc.projects[0].bindings[1].stage = "prod".into();
        assert_eq!(validate(&doc), Ok(()));
        doc.projects[0].id.clone_from(&doc.records[0].id);
        assert_eq!(validate(&doc), Err(INVALID));
    }

    #[test]
    fn distinguish_unsupported_features_from_invalid_data() {
        let mut doc = snapshot();
        doc.required.push("future".into());
        assert_eq!(validate(&doc), Err(UNSUPPORTED));
        doc.required.clear();
        doc.records[0].current.modified += 1;
        assert_eq!(validate(&doc), Err(INVALID));
        assert_eq!(check_name("\u{85}\u{a0}\u{3000}"), Err(INVALID));
        assert_eq!(check_name("name\u{7f}"), Err(INVALID));
        assert_eq!(check_name("\u{200b}"), Ok(()));
    }
}
