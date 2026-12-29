use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor, value::MapAccessDeserializer};
use zeroize::ZeroizeOnDrop;

use crate::{INVALID, Result, UNSUPPORTED};

pub(crate) const MAX_HISTORY: usize = 256;
pub(crate) const MAX_BLOBS: usize = 4096;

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

// Keep at most one excess element so validation can report the precise v1 refusal.
fn bounded<'de, const MAX: usize, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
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

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Vec<T>, A::Error> {
            let mut entries = Vec::new();
            // Delay allocation until a second element proves we need room to grow.
            if N > 0 {
                let Some(first) = seq.next_element()? else {
                    return Ok(entries);
                };
                let Some(second) = seq.next_element()? else {
                    return Ok(vec![first]);
                };
                entries.push(first);
                entries.push(second);
            }
            while entries.len() <= N {
                let Some(value) = seq.next_element()? else {
                    return Ok(entries);
                };
                entries.push(value);
            }
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(entries)
        }
    }
    deserializer.deserialize_seq(List::<T, MAX>(PhantomData))
}

macro_rules! object {
    ($(#[$attr:meta])* $name:ident { $($(#[$member:meta])* $field:ident: $ty:ty),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(serde::Serialize, Clone, PartialEq, Eq)]
        pub(crate) struct $name {
            $(pub(crate) $field: $ty),+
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
        name: String,
        data: Binary,
    }
}

object! {
    #[derive(ZeroizeOnDrop)]
    Field {
        id: String,
        label: String,
        kind: String,
        value: String,
    }
}

object! {
    Attachment {
        id: String,
        name: String,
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
        title: String,
        #[serde(deserialize_with = "bounded::<256, _, _>")]
        fields: Vec<Field>,
        #[serde(deserialize_with = "bounded::<256, _, _>")]
        attachments: Vec<Attachment>,
    }
}

object! {
    Record {
        id: String,
        current: Revision,
        #[serde(deserialize_with = "bounded::<MAX_HISTORY, _, _>")]
        history: Vec<Revision>,
        #[serde(deserialize_with = "bounded::<64, _, _>")]
        extras: Vec<Extra>,
    }
}

object! {
    Binding {
        stage: String,
        variable: String,
        owner: String,
        field_id: String,
        kind: String,
    }
}

object! {
    Project {
        id: String,
        title: String,
        #[serde(deserialize_with = "bounded::<4096, _, _>")]
        bindings: Vec<Binding>,
        #[serde(deserialize_with = "bounded::<64, _, _>")]
        extras: Vec<Extra>,
    }
}

object! {
    Vault {
        id: String,
        #[serde(deserialize_with = "bounded::<0, _, _>")]
        required: Vec<String>,
        #[serde(deserialize_with = "bounded::<4096, _, _>")]
        records: Vec<Record>,
        #[serde(deserialize_with = "bounded::<4096, _, _>")]
        projects: Vec<Project>,
        #[serde(deserialize_with = "bounded::<MAX_BLOBS, _, _>")]
        blobs: Vec<Blob>,
        #[serde(deserialize_with = "bounded::<64, _, _>")]
        extras: Vec<Extra>,
    }
}

fn check_id(value: &str) -> Result<()> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(INVALID);
    }
    Ok(())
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

fn check_kind(kind: &str) -> Result<()> {
    match kind {
        "text" | "secret" | "note" => Ok(()),
        _ => Err(UNSUPPORTED),
    }
}

fn claim<T: Eq + Hash>(seen: &mut HashSet<T>, key: T) -> Result<()> {
    seen.insert(key).then_some(()).ok_or(INVALID)
}

fn check_extras(extras: &[Extra]) -> Result<()> {
    if extras.len() > 64 {
        return Err(UNSUPPORTED);
    }
    let mut names = HashSet::with_capacity(extras.len());
    for extra in extras {
        check_name(&extra.name)?;
        claim(&mut names, &extra.name)?;
    }
    Ok(())
}

fn check_record(record: &Record, used: &mut HashMap<&str, bool>) -> Result<()> {
    check_extras(&record.extras)?;
    if record.history.len() > MAX_HISTORY {
        return Err(UNSUPPORTED);
    }

    let mut revisions = HashSet::with_capacity(1 + record.history.len());
    let mut kinds = HashMap::new();
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for row in std::iter::once(&record.current).chain(&record.history) {
        check_id(&row.id)?;
        claim(&mut revisions, &row.id)?;
        check_name(&row.title)?;
        if row.modified > 253_402_300_799 || row.fields.len() > 256 || row.attachments.len() > 256 {
            return Err(INVALID);
        }

        ids.clear();
        names.clear();
        for field in &row.fields {
            check_id(&field.id)?;
            check_name(&field.label)?;
            check_kind(&field.kind)?;
            claim(&mut ids, &field.id)?;
            claim(&mut names, &field.label)?;
            if kinds
                .insert(&field.id, &field.kind)
                .is_some_and(|kind| kind != &field.kind)
            {
                return Err(INVALID);
            }
        }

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
    if project.bindings.len() > 4096 {
        return Err(UNSUPPORTED);
    }
    let mut pairs = HashSet::with_capacity(project.bindings.len());
    for binding in &project.bindings {
        check_name(&binding.stage)?;
        check_name(&binding.variable)?;
        check_id(&binding.owner)?;
        check_id(&binding.field_id)?;
        check_kind(&binding.kind)?;
        // A missing or incompatible target remains available for repair.
        claim(&mut pairs, (&binding.stage, &binding.variable))?;
    }
    Ok(())
}

pub(crate) fn validate(doc: &Vault) -> Result<()> {
    if !doc.required.is_empty()
        || doc.records.len() > 4096
        || doc.projects.len() > 4096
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
    fn field_lists_keep_singletons_small_without_truncating_an_overflow_to_the_limit() {
        let mut doc = snapshot();
        let row = &mut doc.records[0].history[0];
        assert_eq!(row.fields.capacity(), 1);
        let sample = row.fields[0].clone();
        for i in 1..=256 {
            row.fields.push(Field {
                id: format!("{i:032x}"),
                label: i.to_string(),
                kind: sample.kind.clone(),
                value: String::new(),
            });
        }
        let encoded = crate::storage::encode(&doc).unwrap();
        let oversized: Vault = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(oversized.records[0].history[0].fields.len(), 257);
        assert_eq!(validate(&oversized), Err(INVALID));
        doc.records[0].history[0].fields.pop();
        assert_eq!(validate(&doc), Ok(()));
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
        other.current.fields[0].kind = "text".into();
        other.history.clear();
        doc.records.push(other);
        assert_eq!(validate(&doc), Ok(()));
        doc.records[0].history[0].fields[0].kind = "text".into();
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
        assert_eq!(check_kind("future"), Err(UNSUPPORTED));
        assert_eq!(check_name("\u{85}\u{a0}\u{3000}"), Err(INVALID));
        assert_eq!(check_name("name\u{7f}"), Err(INVALID));
        assert_eq!(check_name("\u{200b}"), Ok(()));
    }
}
