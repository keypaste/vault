use super::{
    GroupKey, Id, Scope, SigningKey, Store,
    envelope::{Bytes, OVERHEAD, Secret, string_kind},
    sign,
};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED, crypto,
    model::{bounded, object},
};
use zeroize::Zeroizing;

const PART: usize = 1024 * 1024;
const PARTS: usize = 64;

string_kind! {
    pub enum ObjectKind {
        Record,
        File,
    }
}

object! {
    struct Descriptor {
        kind: ObjectKind,
        id: Id,
        version: Id,
        length: usize,
        #[serde(deserialize_with = "bounded::<PARTS, _, _>")]
        parts: Vec<Bytes<32>>,
    }
}

// The algorithm tag and payload live together so future profiles can change either size.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
enum Proof {
    #[serde(rename = "ed25519-v1")]
    Ed25519(Ed25519Proof),
}

object! {
    struct Ed25519Proof {
        writer: Bytes<32>,
        signature: Bytes<64>,
    }
}

impl Proof {
    fn message(scope: Scope, d: &Descriptor, wrapped: &Bytes<72>, writer: &[u8; 32]) -> Vec<u8> {
        let mut message = scope.context(5);
        message.extend_from_slice(b"ed25519-v1");
        message.extend_from_slice(writer);
        message.extend_from_slice(&d.binding(scope));
        message.extend_from_slice(&wrapped.0);
        message
    }

    fn new(scope: Scope, d: &Descriptor, wrapped: &Bytes<72>, signer: &SigningKey) -> Result<Self> {
        let writer = signer.writer();
        let signature = signer.sign(&Self::message(scope, d, wrapped, &writer))?;
        Ok(Self::Ed25519(Ed25519Proof {
            writer: Bytes(writer),
            signature: Bytes(signature),
        }))
    }
}

object! {
    #[fields(pub(self))]
    /// References to encrypted bytes and the wrapped secret for one version.
    /// Store inside an authenticated, encrypted group index.
    pub struct Ticket {
        descriptor: Descriptor,
        wrapped: Bytes<72>,
        proof: Proof,
    }
}

fn dimensions(kind: ObjectKind, length: usize) -> Result<(usize, usize)> {
    let width = match kind {
        ObjectKind::Record if (1..=LIMIT).contains(&length) => LIMIT,
        ObjectKind::File if length <= PART * PARTS => PART,
        _ => return Err(UNSUPPORTED),
    };
    Ok((width, length.div_ceil(width).max(1)))
}

impl Descriptor {
    fn context(&self, scope: Scope, purpose: u8) -> Vec<u8> {
        let mut aad = scope.context(purpose);
        aad.push(match self.kind {
            ObjectKind::Record => 1,
            ObjectKind::File => 2,
        });
        aad.extend_from_slice(self.id.bytes());
        aad.extend_from_slice(self.version.bytes());
        aad.extend_from_slice(&(self.length as u64).to_be_bytes());
        aad
    }
    fn part(&self, scope: Scope, index: usize, count: usize) -> Vec<u8> {
        let mut aad = self.context(scope, 1);
        aad.extend_from_slice(&(index as u32).to_be_bytes());
        aad.extend_from_slice(&(count as u32).to_be_bytes());
        aad
    }
    fn binding(&self, scope: Scope) -> Vec<u8> {
        let mut aad = self.context(scope, 2);
        for digest in &self.parts {
            aad.extend_from_slice(&digest.0);
        }
        aad
    }
}

impl Ticket {
    // In an index every ticket is a record with exactly one encrypted part.
    pub(super) fn encode_index(
        &self,
        e: &mut keypaste_cbor::Encoder<'_>,
    ) -> keypaste_cbor::Result<()> {
        let [part] = self.parts() else {
            return Err(keypaste_cbor::Error::UnexpectedType);
        };
        if self.kind() != ObjectKind::Record {
            return Err(keypaste_cbor::Error::UnexpectedType);
        }
        let Proof::Ed25519(proof) = &self.proof;
        e.array(8)?;
        e.bytes(self.id().bytes())?;
        e.bytes(self.version().bytes())?;
        e.uint(self.length() as u64)?;
        e.bytes(&part.0)?;
        e.bytes(&self.wrapped.0)?;
        e.uint(1)?;
        e.bytes(&proof.writer.0)?;
        e.bytes(&proof.signature.0)
    }

    pub(super) fn decode_index(d: &mut keypaste_cbor::Decoder<'_>) -> Result<Self> {
        fn bytes<const N: usize>(d: &mut keypaste_cbor::Decoder<'_>) -> Result<Bytes<N>> {
            Ok(Bytes(
                d.bytes()
                    .map_err(|_| INVALID)?
                    .try_into()
                    .map_err(|_| INVALID)?,
            ))
        }
        if d.array() != Ok(8) {
            return Err(INVALID);
        }
        let descriptor = Descriptor {
            kind: ObjectKind::Record,
            id: Id::from_bytes(bytes(d)?.0)?,
            version: Id::from_bytes(bytes(d)?.0)?,
            length: usize::try_from(d.uint().map_err(|_| INVALID)?).map_err(|_| UNSUPPORTED)?,
            parts: vec![bytes(d)?],
        };
        let wrapped = bytes(d)?;
        if d.uint().map_err(|_| INVALID)? != 1 {
            return Err(UNSUPPORTED);
        }
        let proof = Proof::Ed25519(Ed25519Proof {
            writer: bytes(d)?,
            signature: bytes(d)?,
        });
        let ticket = Self {
            descriptor,
            wrapped,
            proof,
        };
        ticket.check()?;
        Ok(ticket)
    }

    /// Verify the exact version and return its device public key. The host supplies trust.
    pub fn verify_author(&self, scope: Scope) -> Result<[u8; 32]> {
        self.check()?;
        scope.check()?;
        let Proof::Ed25519(Ed25519Proof { writer, signature }) = self.proof;
        sign::verify(
            &writer.0,
            &Proof::message(scope, &self.descriptor, &self.wrapped, &writer.0),
            &signature.0,
        )?;
        Ok(writer.0)
    }

    // Compare the complete decoded ticket without retaining every descriptor in a record.
    pub(super) fn fingerprint(&self) -> Result<[u8; 32]> {
        crypto::sha256(&serde_json::to_vec(self).map_err(|_| INVALID)?)
    }

    pub(super) fn writer(&self) -> [u8; 32] {
        let Proof::Ed25519(proof) = &self.proof;
        proof.writer.0
    }

    pub fn id(&self) -> Id {
        self.descriptor.id
    }
    pub fn version(&self) -> Id {
        self.descriptor.version
    }
    pub fn kind(&self) -> ObjectKind {
        self.descriptor.kind
    }
    pub fn length(&self) -> usize {
        self.descriptor.length
    }

    // Fixed-width stand-in for sizing the index before uploading anything.
    fn layout(kind: ObjectKind, id: Id, length: usize) -> Result<Self> {
        let (_, count) = dimensions(kind, length)?;
        Ok(Self {
            descriptor: Descriptor {
                kind,
                id,
                version: id,
                length,
                parts: vec![Bytes([0; 32]); count],
            },
            wrapped: Bytes([0; 72]),
            proof: Proof::Ed25519(Ed25519Proof {
                writer: Bytes([0; 32]),
                signature: Bytes([0; 64]),
            }),
        })
    }

    pub(super) fn record_layout(id: Id, length: usize) -> Result<Self> {
        Self::layout(ObjectKind::Record, id, length)
    }
    pub(super) fn file_layout(id: Id, length: usize) -> Result<Self> {
        Self::layout(ObjectKind::File, id, length)
    }

    pub(super) fn parts(&self) -> &[Bytes<32>] {
        &self.descriptor.parts
    }

    pub(super) fn check(&self) -> Result<()> {
        let (_, count) = dimensions(self.kind(), self.length())?;
        if self.id() == self.version() || self.descriptor.parts.len() != count {
            return Err(INVALID);
        }
        Ok(())
    }
}

/// Opens one version without holding its group key. An already issued key cannot be recalled.
pub struct VersionKey {
    author: [u8; 32],
    scope: Scope,
    descriptor: Descriptor,
    key: Secret,
}

pub(super) fn stage(store: &dyn Store, bytes: &[u8]) -> Result<Bytes<32>> {
    let address = Bytes(crypto::sha256(bytes)?);
    let name = address.hex();
    store.put(&name, bytes)?;
    if store.get(&name)? != bytes {
        return Err(INVALID);
    }
    Ok(address)
}

impl GroupKey {
    /// Stage immutable objects without publishing a group update.
    pub fn stage_version(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        kind: ObjectKind,
        id: Id,
        bytes: &[u8],
    ) -> Result<Ticket> {
        let (width, count) = dimensions(kind, bytes.len())?;
        let key = Secret::random()?;
        let mut descriptor = Descriptor {
            kind,
            id,
            version: Id::random()?,
            length: bytes.len(),
            parts: Vec::with_capacity(count),
        };
        // Empty files still have an authenticated part.
        let input: &[u8] = if bytes.is_empty() { &[0] } else { bytes };
        for (i, part) in input.chunks(width).enumerate() {
            let aad = descriptor.part(self.scope, i, count);
            let body = key.seal(&aad, part)?;
            let address = stage(store, &body)?;
            let mut check = Zeroizing::new(vec![0; part.len()]);
            key.open(&aad, &body, &mut check)?;
            if check.as_slice() != part {
                return Err(INVALID);
            }
            descriptor.parts.push(address);
        }
        let wrapper = self
            .key
            .seal(&descriptor.binding(self.scope), key.0.as_slice())?;
        let wrapped = Bytes(wrapper.try_into().map_err(|_| INVALID)?);
        let proof = Proof::new(self.scope, &descriptor, &wrapped, signer)?;
        let ticket = Ticket {
            descriptor,
            wrapped,
            proof,
        };
        ticket.verify_author(self.scope)?;
        Ok(ticket)
    }

    /// Borrow the group key just long enough to release one version key.
    pub fn version_key(&self, ticket: &Ticket) -> Result<VersionKey> {
        let author = ticket.verify_author(self.scope)?;
        let descriptor = &ticket.descriptor;
        let key = self
            .key
            .open_key(&descriptor.binding(self.scope), &ticket.wrapped.0)?;
        Ok(VersionKey {
            author,
            scope: self.scope,
            descriptor: descriptor.clone(),
            key,
        })
    }
}

impl VersionKey {
    /// A verified signing identity. The host checks enrollment before delegating.
    pub fn author(&self) -> [u8; 32] {
        self.author
    }

    /// Authenticate every part before the caller receives any bytes.
    pub fn read(&self, store: &dyn Store) -> Result<Zeroizing<Vec<u8>>> {
        let desc = &self.descriptor;
        let (width, count) = dimensions(desc.kind, desc.length)?;
        let mut out = Zeroizing::new(vec![0; desc.length.max(1)]);
        for (i, chunk) in out.chunks_mut(width).enumerate() {
            let expected = &desc.parts[i];
            let bytes = store.get(&expected.hex())?;
            if bytes.len() != chunk.len() + OVERHEAD || crypto::sha256(&bytes)? != expected.0 {
                return Err(INVALID);
            }
            self.key
                .open(&desc.part(self.scope, i, count), &bytes, chunk)?;
        }
        if desc.length == 0 && out[0] != 0 {
            return Err(INVALID);
        }
        out.truncate(desc.length);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::testing::Memory;

    #[test]
    fn ticket_json_requires_named_members() {
        let mut ticket = Ticket::record_layout(Id::from_bytes([1; 16]).unwrap(), 1).unwrap();
        ticket.descriptor.version = Id::from_bytes([2; 16]).unwrap();
        let array = serde_json::to_vec(&(ticket.descriptor, ticket.wrapped, ticket.proof)).unwrap();
        assert!(serde_json::from_slice::<Ticket>(&array).is_err());
    }

    #[test]
    fn proof_json_requires_named_members_in_the_payload() {
        let proof = serde_json::json!({"ed25519-v1": [Bytes([1; 32]), Bytes([2; 64])]});
        assert!(serde_json::from_str::<Proof>(&proof.to_string()).is_err());
    }

    #[test]
    fn object_kind_json_requires_a_string() {
        for input in [r#"{"record":null}"#, "0", r#""Record""#] {
            assert!(serde_json::from_str::<ObjectKind>(input).is_err());
        }
    }

    #[test]
    fn unwrapping_a_version_rejects_the_reserved_zero_key() -> Result<()> {
        let signer = SigningKey::generate()?;
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let mut ticket = Ticket::file_layout(Id::random()?, 0)?;
        ticket.descriptor.version = Id::random()?;
        let aad = ticket.descriptor.binding(key.scope);
        ticket.wrapped = Bytes(key.key.seal(&aad, &[0; 32])?.try_into().unwrap());
        ticket.proof = Proof::new(key.scope, &ticket.descriptor, &ticket.wrapped, &signer)?;
        assert_eq!(ticket.verify_author(key.scope)?, signer.writer());
        assert!(matches!(key.version_key(&ticket), Err(INVALID)));
        Ok(())
    }

    #[test]
    fn full_inspection_matches_shared_file_tickets_across_revisions() -> Result<()> {
        use crate::scoped::{Group, Record, Search, testing::keys};

        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key.clone(), writers);
        let store = Memory::default();
        let mut row = Record::new(Search::new("Example"))?;
        let file = group.attach(&store, &signer, &mut row, "sample", b"retained")?;
        group.put(&store, &signer, &row)?;
        let mut row = group.read(&store, row.id())?;
        group.put(&store, &signer, &row)?;
        group.verify_all(&store)?;
        row = group.read(&store, row.id())?;

        // A writer resealed a retained key instead of copying the immutable ticket.
        let ticket = &mut row.files_mut()[0].ticket;
        let original = key.version_key(ticket)?;
        let aad = ticket.descriptor.binding(key.scope);
        let fresh = key.key.seal(&aad, original.key.0.as_slice())?;
        ticket.wrapped = Bytes(fresh.try_into().unwrap());
        ticket.proof = Proof::new(key.scope, &ticket.descriptor, &ticket.wrapped, &signer)?;
        let revision = group.put(&store, &signer, &row)?;
        group.save(&store, &signer)?;
        let current = group.read(&store, row.id())?;
        assert_eq!(
            group.read_file(&store, &current, file)?.as_slice(),
            b"retained"
        );

        let mut issues = Vec::new();
        let counts = group.check_all(&store, |issue| issues.push(issue))?;
        assert_eq!(counts.files, 3);
        assert_eq!(counts.issues, 1);
        assert_eq!(issues[0].revision, revision);
        assert_eq!(issues[0].file, Some(file));
        assert_eq!(issues[0].reason, INVALID);
        assert_eq!(group.verify_all(&store), Err(INVALID));
        Ok(())
    }

    #[test]
    fn one_key_opens_exactly_one_record_or_file_version() -> Result<()> {
        let store = Memory::default();
        let signer = SigningKey::generate()?;
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let id = Id::random()?;
        let file = Id::random()?;
        let mut versions = vec![];
        for (kind, id) in [
            (ObjectKind::Record, id),
            (ObjectKind::Record, id),
            (ObjectKind::Record, Id::random()?),
            (ObjectKind::File, file),
            (ObjectKind::File, file),
        ] {
            let staged = key.stage_version(&store, &signer, kind, id, b"same value")?;
            let bytes = serde_json::to_vec(&staged).unwrap();
            let stored: Ticket = serde_json::from_slice(&bytes).unwrap();
            let opened = key.version_key(&stored)?;
            assert_eq!(opened.author(), signer.writer());
            versions.push(opened);
        }
        drop(key);
        for (i, allowed) in versions.iter().enumerate() {
            for (j, other) in versions.iter().enumerate() {
                let packet = store.get(&other.descriptor.parts[0].hex())?;
                let mut out = [0; 10];
                let context = other.descriptor.part(other.scope, 0, 1);
                let opened = allowed.key.open(&context, &packet, &mut out);
                assert_eq!(opened.is_ok(), i == j);
                if i == j {
                    assert_eq!(&out, b"same value");
                }
            }
            assert_eq!(allowed.read(&store)?.as_slice(), b"same value");
        }
        Ok(())
    }

    #[test]
    fn binding_covers_group_generation_kind_version_and_ordered_parts() -> Result<()> {
        let store = Memory::default();
        let signer = SigningKey::generate()?;
        let mut key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let ticket = key.stage_version(
            &store,
            &signer,
            ObjectKind::File,
            Id::random()?,
            &vec![42; 2 * PART],
        )?;
        let other = GroupKey::generate(key.scope.owner, key.scope.vault)?;
        assert!(other.version_key(&ticket).is_err());
        let saved = key.scope;
        for scope in [
            Scope {
                owner: Id::random()?,
                ..saved
            },
            Scope {
                vault: Id::random()?,
                ..saved
            },
            Scope {
                group: Id::random()?,
                ..saved
            },
            Scope {
                generation: 2,
                ..saved
            },
        ] {
            key.scope = scope;
            assert!(key.version_key(&ticket).is_err());
        }
        key.scope = saved;
        for i in 0..9 {
            let mut changed = ticket.clone();
            let info = &mut changed.descriptor;
            match i {
                0 => info.id = Id::random()?,
                1 => info.version = Id::random()?,
                2 => info.kind = ObjectKind::Record,
                3 => info.length -= 1,
                4 => info.parts.swap(0, 1),
                5 => {
                    info.parts.pop();
                }
                6 => changed.wrapped.0[0] ^= 1,
                7 => {
                    let Proof::Ed25519(proof) = &mut changed.proof;
                    proof.writer.0 = SigningKey::generate()?.writer();
                }
                _ => {
                    let Proof::Ed25519(proof) = &mut changed.proof;
                    proof.signature.0[0] ^= 1;
                }
            }
            assert!(changed.verify_author(key.scope).is_err());
            assert!(key.version_key(&changed).is_err());
        }
        let grant = key.version_key(&ticket)?;
        assert_eq!(grant.read(&store)?.as_slice(), vec![42; 2 * PART]);
        let last = ticket.descriptor.parts[1].hex();
        store.objects.borrow_mut().get_mut(&last).unwrap()[0] ^= 1;
        assert!(grant.read(&store).is_err());
        store.objects.borrow_mut().remove(&last);
        assert_eq!(grant.read(&store).err(), Some(crate::IO));
        Ok(())
    }

    #[test]
    fn empty_and_partial_last_parts_are_exact() -> Result<()> {
        let store = Memory::default();
        let signer = SigningKey::generate()?;
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let id = Id::random()?;
        assert!(
            key.stage_version(&store, &signer, ObjectKind::Record, id, &[])
                .is_err()
        );
        assert_eq!(
            dimensions(ObjectKind::File, PART * PARTS + 1).err(),
            Some(UNSUPPORTED)
        );
        for len in [0, 1, PART, PART + 1] {
            let data = vec![7; len];
            let t = key.stage_version(&store, &signer, ObjectKind::File, id, &data)?;
            assert_eq!(key.version_key(&t)?.read(&store)?.as_slice(), data);
        }
        Ok(())
    }
}
