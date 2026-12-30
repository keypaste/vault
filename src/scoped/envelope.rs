use crate::{INVALID, LIMIT, Result, UNSUPPORTED, crypto, model::object};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

pub(super) const OVERHEAD: usize = 24 + crypto::TAG;

// Serde also accepts {"variant":null} for a unit enum. A JSON variant identifier is a string.
macro_rules! string_kind {
    ($(#[$attr:meta])* pub enum $name:ident { $($(#[$member:meta])* $variant:ident),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$member])* $variant),+ }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(variant_identifier, rename_all = "snake_case")]
                enum Name { $($variant),+ }

                Ok(match serde::Deserialize::deserialize(de)? {
                    $(Name::$variant => Self::$variant),+
                })
            }
        }
    };
}
pub(super) use string_kind;

// Fixed-width, lowercase hex for public IDs, digests and ciphertext only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bytes<const N: usize>(pub(super) [u8; N]);

impl<const N: usize> Bytes<N> {
    pub fn parse(text: &str) -> Result<Self> {
        fn nibble(b: u8) -> Result<u8> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(INVALID),
            }
        }
        if text.len() != N * 2 {
            return Err(INVALID);
        }
        let mut out = [0; N];
        for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(Self(out))
    }

    pub fn hex(&self) -> String {
        crypto::hex(&self.0)
    }
}

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.hex())
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct Hex<const N: usize>;
        impl<const N: usize> serde::de::Visitor<'_> for Hex<N> {
            type Value = Bytes<N>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "{} lowercase hex digits", N * 2)
            }
            fn visit_str<E: serde::de::Error>(
                self,
                text: &str,
            ) -> std::result::Result<Self::Value, E> {
                Bytes::parse(text).map_err(E::custom)
            }
        }
        de.deserialize_str(Hex::<N>)
    }
}

/// A nonzero 16-byte identity. Knowing it gives no access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Id(Bytes<16>);

impl Id {
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self> {
        if bytes == [0; 16] {
            return Err(INVALID);
        }
        Ok(Self(Bytes(bytes)))
    }

    /// Parse exactly 32 lowercase hexadecimal digits.
    pub fn parse(text: &str) -> Result<Self> {
        Self::from_bytes(Bytes::parse(text)?.0)
    }

    pub fn hex(&self) -> String {
        self.0.hex()
    }

    pub fn bytes(&self) -> &[u8; 16] {
        &self.0.0
    }

    pub fn random() -> Result<Self> {
        crypto::init()?;
        let mut id = [0; 16];
        crypto::random(&mut id);
        Self::from_bytes(id)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        Self::from_bytes(Bytes::deserialize(de)?.0).map_err(serde::de::Error::custom)
    }
}

object! {
    /// A key belongs to one owner, vault, group and generation.
    #[derive(Copy, Debug)]
    pub struct Scope {
        owner: Id,
        vault: Id,
        group: Id,
        generation: u64,
    }
}

impl Scope {
    pub(super) fn check(self) -> Result<()> {
        if self.generation == 0
            || self.owner == self.vault
            || self.group == self.owner
            || self.group == self.vault
        {
            return Err(INVALID);
        }
        Ok(())
    }

    pub(super) fn context(self, purpose: u8) -> Vec<u8> {
        let mut aad = Vec::with_capacity(128);
        aad.extend_from_slice(b"VLTSCP\x01\x01");
        aad.push(purpose);
        aad.extend_from_slice(self.owner.bytes());
        aad.extend_from_slice(self.vault.bytes());
        aad.extend_from_slice(self.group.bytes());
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad
    }
}

pub(super) struct Secret(pub(super) Box<Zeroizing<[u8; 32]>>);

impl Secret {
    pub(super) fn empty() -> Self {
        Self(Box::new(Zeroizing::new([0; 32])))
    }

    pub(super) fn random() -> Result<Self> {
        crypto::init()?;
        let mut key = Self::empty();
        crypto::random(key.0.as_mut_slice());
        if **key.0 == [0; 32] {
            return Err(INVALID);
        }
        Ok(key)
    }

    pub(super) fn open_key(&self, aad: &[u8], packet: &[u8]) -> Result<Self> {
        let mut key = Self::empty();
        self.open(aad, packet, key.0.as_mut_slice())?;
        if **key.0 == [0; 32] {
            return Err(INVALID);
        }
        Ok(key)
    }

    pub(super) fn seal(&self, aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
        if !(1..=LIMIT).contains(&bytes.len()) {
            return Err(UNSUPPORTED);
        }
        let mut packet = vec![0; OVERHEAD + bytes.len()];
        let (nonce, output) = packet.split_at_mut(24);
        crypto::random(nonce);
        crypto::seal_into(
            &self.0,
            (&*nonce).try_into().map_err(|_| INVALID)?,
            aad,
            bytes,
            output,
        )?;
        Ok(packet)
    }

    pub(super) fn open(&self, aad: &[u8], packet: &[u8], out: &mut [u8]) -> Result<()> {
        let (nonce, ciphertext) = packet.split_at_checked(24).ok_or(INVALID)?;
        crypto::open_into(
            &self.0,
            nonce.try_into().map_err(|_| INVALID)?,
            aad,
            ciphertext,
            out,
        )
    }
}

/// A secret that can unwrap any included version from exactly one group generation.
/// Clones retain the same allocation. The final holder clears the secret on drop.
#[derive(Clone)]
pub struct GroupKey {
    pub(super) scope: Scope,
    pub(super) key: std::sync::Arc<Secret>,
}

impl GroupKey {
    pub fn generate(owner: Id, vault: Id) -> Result<Self> {
        let scope = Scope {
            owner,
            vault,
            group: Id::random()?,
            generation: 1,
        };
        scope.check()?;
        Ok(Self {
            scope,
            key: Secret::random()?.into(),
        })
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_json_requires_named_members() {
        let array =
            serde_json::to_vec(&(Bytes([1; 16]), Bytes([2; 16]), Bytes([3; 16]), 1)).unwrap();
        assert!(serde_json::from_slice::<Scope>(&array).is_err());
    }
}
