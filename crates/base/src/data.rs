//! Bounded decoding and opaque field bytes shared by both data models.
use crate::contract::INVALID;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::{
    Deserialize, Deserializer, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer,
};
use std::{fmt, marker::PhantomData};
use zeroize::ZeroizeOnDrop;

const SMALL_LIST: usize = 64;

// Serde's struct deserializer also accepts positional arrays. Only forward maps to it.
pub fn object_members<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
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

pub fn bounded<'de, const MAX: usize, D, T>(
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
                SMALL_LIST => list_entries::<{ SMALL_LIST + 1 }, _, _>(seq, N),
                _ => list_entries::<4, _, _>(seq, N),
            }
        }
    }
    deserializer.deserialize_seq(List::<T, MAX>(PhantomData))
}

#[macro_export]
macro_rules! object {
    ($(#[$attr:meta])* $name:ident $body:tt) => {
        $crate::object! { $(#[$attr])* pub(crate) struct $name $body }
    };
    (#[fields($fields:vis)] $(#[$attr:meta])* $vis:vis struct $name:ident { $($(#[$member:meta])* $field:ident: $ty:ty),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(serde::Serialize, Clone, PartialEq, Eq)]
        $vis struct $name {
            $($fields $field: $ty),+
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Members { $($(#[$member])* $field: $ty),+ }

                let Members { $($field),+ } = $crate::data::object_members(deserializer)?;
                Ok(Self { $($field),+ })
            }
        }
    };
    ($(#[$attr:meta])* $vis:vis struct $name:ident $body:tt) => {
        $crate::object! { #[fields($vis)] $(#[$attr])* $vis struct $name $body }
    };
}

// Opaque byte strings serialize as padded Base64 in the JSON formats.
#[derive(Clone, PartialEq, Eq)]
pub struct Binary(Vec<u8>);

impl Binary {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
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
        crate::buffer::wipe(&mut self.0);
    }
}

impl ZeroizeOnDrop for Binary {}

impl serde::Serialize for Binary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        // The JSON formatter controls both the encoded size and the wire representation.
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
