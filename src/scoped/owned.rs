//! One private catalog publishes all of a local owner's groups together.
//! This store contains personal envelopes. Never use a shared backend for it.
use super::{
    Checkpoint, Disclosure, Factors, Group, GroupKey, Id, PersonalKey, Scope, SigningKey, Store,
    Writers,
    envelope::{Bytes, OVERHEAD},
    sign, version,
};
use crate::{
    INVALID, LIMIT, Result, UNSUPPORTED, crypto,
    model::{bounded, object},
    recovery::{COMMIT_UNCERTAIN, STALE},
};
use std::collections::HashSet;

const PREFIX: &[u8; 8] = b"VLTOWN\x01\x01";
const PAGED: &[u8; 8] = b"VLTOWN\x02\x01";
const MAX_GROUPS: usize = 4096;
type Wrapped = Bytes<{ OVERHEAD + 32 }>;
type Personal = Bytes<{ crypto::HEADER + 32 + crypto::TAG + 32 }>;

fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<Bytes<N>> {
    Ok(Bytes(bytes.try_into().map_err(|_| INVALID)?))
}

object! {
    struct Grant {
        scope: Scope,
        checkpoint: Checkpoint,
        wrapped: Wrapped,
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    #[serde(skip)]
    paged: bool,
    owner: Id,
    vault: Id,
    personal: Personal,
    signer: Wrapped,
    #[serde(deserialize_with = "bounded::<MAX_GROUPS, _, _>")]
    grants: Vec<Grant>,
}

impl Grant {
    fn prepare(
        store: &dyn Store,
        mut group: Group,
        personal: &PersonalKey,
        signer: &SigningKey,
    ) -> Result<Self> {
        Ok(Self {
            scope: group.scope(),
            checkpoint: group.prepare_update(store, signer)?,
            wrapped: fixed(personal.wrap_group(&group.key)?)?,
        })
    }
}

impl Catalog {
    fn enroll(
        owner: Id,
        vault: Id,
        factors: &Factors<'_>,
        paged: bool,
    ) -> Result<(Self, PersonalKey, SigningKey)> {
        let (personal, envelope) = PersonalKey::create(owner, vault, factors)?;
        let signer = SigningKey::generate()?;
        let catalog = Self {
            paged,
            owner,
            vault,
            personal: fixed(envelope)?,
            signer: fixed(personal.wrap_signer(&signer)?)?,
            grants: Vec::new(),
        };
        Ok((catalog, personal, signer))
    }

    fn insert(
        &mut self,
        store: &dyn Store,
        personal: &PersonalKey,
        signer: &SigningKey,
    ) -> Result<Id> {
        let key = GroupKey::generate(self.owner, self.vault)?;
        let id = key.scope().group;
        let Err(index) = self.find(id) else {
            return Err(INVALID);
        };
        let writers = Writers::new(1, vec![signer.writer()])?;
        let group = if self.paged {
            Group::new_paged(key, writers)
        } else {
            Group::new(key, writers)
        };
        let grant = Grant::prepare(store, group, personal, signer)?;
        self.grants.insert(index, grant);
        Ok(id)
    }

    fn find(&self, group: Id) -> std::result::Result<usize, usize> {
        self.grants.binary_search_by_key(&group, |g| g.scope.group)
    }

    fn stage(&self, local: &dyn Store, signer: &SigningKey) -> Result<Checkpoint> {
        let mut packet = if self.paged { PAGED } else { PREFIX }.to_vec();
        serde_json::to_writer(&mut packet, self).map_err(|_| INVALID)?;
        let signature = signer.sign(&packet)?;
        packet.extend_from_slice(&signature);
        let digest = version::stage(local, &packet)?;
        let pin = Checkpoint::from_parts(digest.0, signer.writer());
        if Self::decode(&packet, self.owner, self.vault, pin)? != *self {
            return Err(INVALID);
        }
        Ok(pin)
    }

    fn decode(packet: &[u8], owner: Id, vault: Id, expected: Checkpoint) -> Result<Self> {
        let paged = packet.starts_with(PAGED);
        if packet.len() > LIMIT || (!paged && !packet.starts_with(PREFIX)) {
            return Err(UNSUPPORTED);
        }
        crypto::init()?;
        if crypto::fingerprint(packet)? != expected.address() {
            return Err(INVALID);
        }
        let (message, signature) = packet.split_last_chunk::<64>().ok_or(INVALID)?;
        sign::verify(&expected.writer(), message, signature)?;
        let body = message.get(PREFIX.len()..).ok_or(INVALID)?;
        let mut catalog: Self = serde_json::from_slice(body).map_err(|_| INVALID)?;
        catalog.paged = paged;
        if catalog.grants.len() > MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        if catalog.owner != owner || catalog.vault != vault || catalog.grants.is_empty() {
            return Err(INVALID);
        }
        let mut previous = None;
        for grant in &catalog.grants {
            let scope = grant.scope;
            scope.check()?;
            if scope.owner != owner
                || scope.vault != vault
                || grant.checkpoint.writer() != expected.writer()
                || previous.is_some_and(|id| id >= scope.group)
            {
                return Err(INVALID);
            }
            previous = Some(scope.group);
        }
        if serde_json::to_vec(&catalog).map_err(|_| INVALID)? != body {
            return Err(INVALID);
        }
        Ok(catalog)
    }
}

#[derive(Clone, Copy)]
enum Publication {
    Staged(Checkpoint),
    Accepted(Checkpoint),
    Uncertain {
        base: Option<Checkpoint>,
        candidate: Checkpoint,
    },
}

/// A local owner's signed catalog. Retain the owner, vault and latest root
/// checkpoint independently of the store. No open keys live in this handle.
///
/// Pass this handle to group operations as their store. Publish changes through
/// [Self::save] so only the vault head can make a group revision current.
pub struct OwnedVault<'a> {
    local: &'a dyn Store,
    catalog: Catalog,
    publication: Publication,
    journal: Option<&'a dyn Fn(super::Prepared) -> Result<()>>,
}

impl<'a> OwnedVault<'a> {
    /// Enroll once and stage a first empty group. Call [Self::publish] to
    /// create the vault head. The backend must be private to the local owner.
    pub fn create(
        local: &'a dyn Store,
        owner: Id,
        vault: Id,
        factors: &Factors<'_>,
    ) -> Result<(Self, Id)> {
        Self::create_with(local, owner, vault, factors, false)
    }

    /// Stage a new private vault whose groups use the draft paged index.
    /// Existing catalogs keep their original format on all ordinary saves.
    pub fn create_paged(
        local: &'a dyn Store,
        owner: Id,
        vault: Id,
        factors: &Factors<'_>,
    ) -> Result<(Self, Id)> {
        Self::create_with(local, owner, vault, factors, true)
    }

    fn create_with(
        local: &'a dyn Store,
        owner: Id,
        vault: Id,
        factors: &Factors<'_>,
        paged: bool,
    ) -> Result<(Self, Id)> {
        if local.head(&vault.hex())?.is_some() {
            return Err(STALE);
        }
        let (mut catalog, personal, signer) = Catalog::enroll(owner, vault, factors, paged)?;
        let group = catalog.insert(local, &personal, &signer)?;
        drop(personal);
        let pin = catalog.stage(local, &signer)?;
        Ok((
            Self {
                local,
                catalog,
                publication: Publication::Staged(pin),
                journal: None,
            },
            group,
        ))
    }

    /// Publish the initial catalog once. A definite failure permits retry.
    pub fn publish(&mut self) -> Result<Checkpoint> {
        match self.publication {
            Publication::Staged(candidate) => self.commit(candidate),
            Publication::Uncertain { .. } => Err(COMMIT_UNCERTAIN),
            Publication::Accepted(_) => Err(INVALID),
        }
    }

    /// Authenticate the exact pinned root before requesting any factors.
    pub fn open(local: &'a dyn Store, owner: Id, vault: Id, expected: Checkpoint) -> Result<Self> {
        let address = expected.address();
        if local.head(&vault.hex())?.as_deref() != Some(address.as_str()) {
            return Err(STALE);
        }
        let catalog = Catalog::decode(&local.get_published(&address)?, owner, vault, expected)?;
        let opened = Self {
            local,
            catalog,
            publication: Publication::Accepted(expected),
            journal: None,
        };
        opened.current()?;
        Ok(opened)
    }

    /// Install a host callback for every root update on this handle. It must
    /// persist both checkpoints independently and return an error on failure.
    /// Reinstall it after opening a new handle.
    pub fn journal(&mut self, before: &'a dyn Fn(super::Prepared) -> Result<()>) {
        self.journal = Some(before);
    }

    pub fn owner(&self) -> Id {
        self.catalog.owner
    }

    pub fn vault(&self) -> Id {
        self.catalog.vault
    }

    /// Whether this private catalog requires paged group indexes.
    pub fn is_paged(&self) -> bool {
        self.catalog.paged
    }

    pub fn groups(&self) -> impl Iterator<Item = Scope> + '_ {
        self.catalog.grants.iter().map(|grant| grant.scope)
    }

    /// Last accepted root, including the base of any uncertain publication.
    pub fn checkpoint(&self) -> Option<Checkpoint> {
        match self.publication {
            Publication::Staged(_) => None,
            Publication::Accepted(pin) => Some(pin),
            Publication::Uncertain { base, .. } => base,
        }
    }

    /// Retain this candidate alongside the base if publication is uncertain.
    pub fn pending(&self) -> Option<Checkpoint> {
        match self.publication {
            Publication::Uncertain { candidate, .. } => Some(candidate),
            _ => None,
        }
    }

    fn current(&self) -> Result<Checkpoint> {
        match self.publication {
            Publication::Staged(_) => Err("unpublished_vault"),
            Publication::Uncertain { .. } => Err(COMMIT_UNCERTAIN),
            Publication::Accepted(pin) => {
                if self.local.head(&self.vault().hex())? != Some(pin.address()) {
                    return Err(STALE);
                }
                Ok(pin)
            }
        }
    }

    fn commit(&mut self, candidate: Checkpoint) -> Result<Checkpoint> {
        let base = self.checkpoint();
        if let Some(retain) = self.journal {
            retain(super::Prepared {
                namespace: self.vault(),
                base,
                candidate,
            })?;
        }
        let expected = base.map(Checkpoint::address);
        let result = self.local.compare_exchange(
            &self.vault().hex(),
            expected.as_deref(),
            &candidate.address(),
        );
        if result == Err(COMMIT_UNCERTAIN) {
            self.publication = Publication::Uncertain { base, candidate };
        }
        result?;
        self.publication = Publication::Accepted(candidate);
        Ok(candidate)
    }

    fn replace(&mut self, catalog: Catalog, signer: &SigningKey) -> Result<Checkpoint> {
        let candidate = catalog.stage(self.local, signer)?;
        self.commit(candidate)?;
        self.catalog = catalog;
        Ok(candidate)
    }

    /// After the request has finished, accept only the exact candidate or
    /// unchanged base. When true, reopen edited groups from the accepted root.
    pub fn resolve(&mut self) -> Result<bool> {
        let Publication::Uncertain { base, candidate } = self.publication else {
            return Err(INVALID);
        };
        let observed = self.local.confirmed_head(&self.vault().hex())?;
        if observed == Some(candidate.address()) {
            let mut opened = Self::open(self.local, self.owner(), self.vault(), candidate)?;
            opened.journal = self.journal;
            *self = opened;
            Ok(true)
        } else if observed == base.map(Checkpoint::address) {
            self.publication = base.map_or(Publication::Staged(candidate), Publication::Accepted);
            Ok(false)
        } else {
            Err(COMMIT_UNCERTAIN)
        }
    }

    fn credentials(&self, factors: &Factors<'_>) -> Result<(PersonalKey, SigningKey)> {
        let pin = self.current()?;
        let key = PersonalKey::unlock(
            &self.catalog.personal.0,
            self.owner(),
            self.vault(),
            factors,
        )?;
        let signer = key.open_signer(&self.catalog.signer.0, pin.writer())?;
        Ok((key, signer))
    }

    fn open_group(&self, grant: &Grant, personal: &PersonalKey) -> Result<Group> {
        let key = personal.open_group(&grant.wrapped.0, grant.scope)?;
        let writers = Writers::new(1, vec![grant.checkpoint.writer()])?;
        let group = Group::open(self, key, writers, grant.checkpoint)?;
        if group.is_paged() != self.is_paged() {
            return Err(INVALID);
        }
        Ok(group)
    }

    /// Open only the selected groups in request order, with one factor check.
    /// Drop the returned groups and signer to release their local keys.
    pub fn unlock(
        &self,
        factors: &Factors<'_>,
        selected: &[Id],
    ) -> Result<(SigningKey, Vec<Group>)> {
        if selected.is_empty() || selected.len() > self.catalog.grants.len() {
            return Err(INVALID);
        }
        let mut distinct = HashSet::new();
        let mut grants = Vec::with_capacity(selected.len());
        for &id in selected {
            if !distinct.insert(id) {
                return Err(INVALID);
            }
            let index = self.catalog.find(id).map_err(|_| INVALID)?;
            grants.push(&self.catalog.grants[index]);
        }
        let (personal, signer) = self.credentials(factors)?;
        let groups = grants
            .into_iter()
            .map(|grant| self.open_group(grant, &personal))
            .collect::<Result<_>>()?;
        Ok((signer, groups))
    }

    /// Publish one more empty group. Retain the new [Self::checkpoint].
    pub fn add_group(&mut self, factors: &Factors<'_>) -> Result<Id> {
        if self.catalog.grants.len() >= MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        let (personal, signer) = self.credentials(factors)?;
        let mut catalog = self.catalog.clone();
        let group = catalog.insert(self, &personal, &signer)?;
        drop(personal);
        self.replace(catalog, &signer)?;
        Ok(group)
    }

    /// Publish one edited group through the catalog, returning the root pin.
    /// On failure the draft stays dirty. Resolve any uncertainty here first.
    pub fn save(&mut self, group: &mut Group, signer: &SigningKey) -> Result<Checkpoint> {
        let pin = self.current()?;
        let index = self.catalog.find(group.scope().group).map_err(|_| STALE)?;
        let grant = &self.catalog.grants[index];
        if grant.scope != group.scope()
            || Some(grant.checkpoint) != group.checkpoint()
            || self.is_paged() != group.is_paged()
        {
            return Err(STALE);
        }
        if signer.writer() != pin.writer() {
            return Err("writer_not_trusted");
        }
        if !group.is_dirty() {
            group.ensure_current(self)?;
            return Ok(pin);
        }
        let checkpoint = group.prepare_update(self, signer)?;
        let mut catalog = self.catalog.clone();
        catalog.grants[index].checkpoint = checkpoint;
        let pin = self.replace(catalog, signer)?;
        group.mark_saved(checkpoint);
        Ok(pin)
    }

    /// Save drafts first. Supply the complete replacement factor set, including
    /// a different password. Re-encrypt all the groups this catalog owns and
    /// their history with fresh keys, then publish one replacement root.
    ///
    /// Retain the returned root checkpoint and reopen with the new factors.
    /// Earlier copies remain readable with old factors. Separately managed
    /// shared grants keep their access until the owning party rotates them.
    pub fn change_password(&mut self, old: &Factors<'_>, new: &Factors<'_>) -> Result<Checkpoint> {
        if new.password.is_none_or(<[u8]>::is_empty) {
            return Err("empty_password");
        }
        if new.password == old.password {
            return Err(INVALID);
        }
        let (previous, authority) = self.credentials(old)?;
        let (mut catalog, personal, signer) =
            Catalog::enroll(self.owner(), self.vault(), new, self.is_paged())?;
        let writers = Writers::new(1, vec![signer.writer()])?;
        for grant in &self.catalog.grants {
            let group = self.open_group(grant, &previous)?;
            let rotated =
                group.rotated(self, &authority, writers.clone(), &signer, Disclosure::All)?;
            catalog
                .grants
                .push(Grant::prepare(self, rotated, &personal, &signer)?);
        }
        drop((previous, authority, personal));
        self.replace(catalog, &signer)
    }
}

impl Store for OwnedVault<'_> {
    fn get_published(&self, object: &str) -> Result<Vec<u8>> {
        self.local.get_published(object)
    }

    fn historical(&self) -> bool {
        self.local.historical()
    }
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        self.local.get(object)
    }

    fn put(&self, object: &str, bytes: &[u8]) -> Result<()> {
        self.local.put(object, bytes)
    }

    fn head(&self, group: &str) -> Result<Option<String>> {
        self.current()?;
        Ok(self
            .catalog
            .find(Id::parse(group)?)
            .ok()
            .map(|index| self.catalog.grants[index].checkpoint.address()))
    }

    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> Result<()> {
        Err("catalog_publication_required")
    }
}

mod merge;
pub use merge::OwnedMerge;
mod portable;
#[cfg(test)]
mod reliability;
#[cfg(test)]
mod tests;
