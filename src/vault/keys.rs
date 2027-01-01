//! The ways into a file: the first vault, new factors, a new code and new keys.
use super::change::{Change, NextList};
use super::{Done, Open, Vault, WaysIn};
use crate::contract::{Error, Hash, HeadName, IdentityId, Result, SectionId, ensure};
use crate::crypto::{self, Cost, SecretText};
use crate::record::{
    CodeKeys, Home, IdentityRecord, KeyPair, Keyring, KitProof, OwnerRecord, RecoveryCode,
    identity_id, open_recovery_box, seal, seal_recovery_box,
};
use crate::store::Store;
use crate::verify::{LastSeen, Reader, Session, Unlock, Warning};
use crate::wire::{Factors, UnlockBox, seal_unlock_box};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// What locks the unlock box from now on. Every given factor is then necessary.
#[derive(Clone, Copy)]
pub struct NewLock<'a> {
    pub factors: Factors<'a>,
    pub cost: Cost,
    /// The bytes that the hardware key answered. Without hardware, leave it out.
    ///
    /// Two identities with the same challenge open with one touch, which shows that they belong
    /// together.
    pub challenge: Option<[u8; 32]>,
}

impl NewLock<'_> {
    /// A fresh challenge for a hardware key.
    pub fn new_challenge() -> [u8; 32] {
        crypto::random()
    }

    /// Locks the keyring and opens it again, because nothing else would show a mistake.
    fn seal(&self, ring: &Keyring) -> Result<Vec<u8>> {
        let has_answer = self.factors.hardware.is_some();
        ensure(
            has_answer == self.challenge.is_some(),
            Error::InvalidInput,
            "an answer needs its challenge",
        )?;
        let challenge = self.challenge.unwrap_or_else(crypto::random);
        let ring = ring.encode()?;
        let sealed = seal_unlock_box(ring.bytes(), &self.factors, self.cost, &challenge)?;
        let opened = UnlockBox::read(&sealed)?.open(&self.factors)?;
        let opens = opened.bytes() == ring.bytes();
        ensure(opens, Error::DidNotOpen, "new unlock box")?;
        Ok(sealed)
    }
}

/// A code that is not in use yet. The person notes it and types it back.
pub struct NewCode(RecoveryCode);

impl NewCode {
    pub fn print(&self) -> SecretText {
        self.0.print()
    }

    /// True if the typed code is this one. Nothing opens.
    pub fn accepts(&self, typed: &str) -> bool {
        RecoveryCode::parse(typed).is_ok_and(|typed| {
            typed.finder == self.0.finder
                && crypto::same(typed.secret.bytes(), self.0.secret.bytes())
        })
    }

    /// Seals the recovery box and opens it with what the person typed.
    fn seal(&self, typed: &str, ring: &Keyring) -> Result<(CodeKeys, Vec<u8>)> {
        let typed = RecoveryCode::parse(typed).map_err(|_| Error::DidNotOpen)?;
        let keys = self.0.keys();
        let sealed = seal_recovery_box(&keys, ring)?;
        let is_same = typed.finder == self.0.finder && typed.keys() == keys;
        ensure(is_same, Error::DidNotOpen, "typed code")?;
        open_recovery_box(&typed, &ring.id, &sealed)?;
        Ok((keys, sealed))
    }
}

/// An identity that exists only in memory until the person has typed its code.
pub struct NewVault {
    ring: Keyring,
    code: NewCode,
}

impl NewVault {
    /// Makes the keys and the code. Nothing is written.
    pub fn prepare() -> Self {
        let current = KeyPair::random();
        let id = identity_id(&crypto::signing_public(&current.signing));
        Self {
            ring: Keyring {
                id,
                current,
                earlier: Vec::new(),
            },
            code: NewCode(RecoveryCode::new(&id, crypto::Key::random())),
        }
    }

    pub fn code(&self) -> &NewCode {
        &self.code
    }

    /// Writes the file with an empty home. A code that is typed wrongly leaves no file.
    pub fn create(&self, path: &Path, typed: &str, lock: &NewLock<'_>) -> Result<Done<Vault>> {
        let (code, recovery_box) = self.code.seal(typed, &self.ring)?;
        let unlock_box = lock.seal(&self.ring)?;
        let (store, ()) = Store::create(path, |writer| {
            let signer = &self.ring.current.signing;
            let me = self.ring.party();
            let vault = writer.add_block(&seal(signer, &owner_record(&self.ring, None))?)?;
            let mut record = IdentityRecord {
                id: me.id,
                previous: None,
                signing: me.signing,
                opening: me.opening,
                code,
                recovery_box: writer.add_block(&recovery_box)?,
                keyring: self.ring.commitment()?,
                devices: Vec::new(),
                home: Home {
                    vault,
                    section: Hash([0; 32]),
                },
                device_receipt: None,
            };
            writer.set_head(HeadName::Owner(vault), None, Some(vault.0.to_vec()))?;
            let reader = Reader::new(&**writer);
            let (before, body) = (BTreeMap::new(), record.clone());
            let session = Session::first(&self.ring, body, vault);
            let mut change = Change::new(writer, &reader, session, &before);
            record.home.section = change.first_list(vault, vault)?;
            let record = writer.add_block(&seal(signer, &record)?)?;
            reader.identity(record)?;
            writer.set_head(HeadName::Identity, None, Some(record.0.to_vec()))?;
            writer.set_head(HeadName::UnlockBox, None, Some(unlock_box))
        })?;
        store.close()?;
        Vault::unlock(path, LastSeen::FirstUse, Unlock::Factors(lock.factors))
    }
}

fn owner_record(ring: &Keyring, previous: Option<Hash>) -> OwnerRecord {
    let me = ring.party();
    OwnerRecord {
        previous,
        salt: crypto::random(),
        id: me.id,
        signing: me.signing,
        opening: me.opening,
        roster: None,
        receipt: None,
    }
}

impl Vault {
    /// Makes a code that can replace the present one. Until the change, the old one works.
    pub fn new_code(&self) -> NewCode {
        NewCode(RecoveryCode::new(&self.identity(), crypto::Key::random()))
    }

    /// Replaces the factors, the keys of the identity and all section keys in one change. With a
    /// new code, give also what the person typed.
    ///
    /// The sections in the result are not done. They can only be read until the owner goes back
    /// there. Older copies of the file still open with the old factors and code.
    pub fn change_keys(
        &mut self,
        lock: &NewLock<'_>,
        code: Option<(&NewCode, &str)>,
    ) -> Result<Done<Vec<SectionId>>> {
        let old = &self.session.identity.body;
        ensure(
            old.devices.is_empty(),
            Error::NeedsNewerApp,
            "synced devices",
        )?;
        let ring = &self.session.keyring;
        let earlier = std::iter::once(&ring.current).chain(&ring.earlier);
        let ring = Keyring {
            id: ring.id,
            current: KeyPair::random(),
            earlier: earlier.cloned().collect(),
        };
        let (code, recovery_box) = match code {
            Some((code, typed)) => code.seal(typed, &ring)?,
            None => (old.code.clone(), seal_recovery_box(&old.code, &ring)?),
        };
        let unlock_box = lock.seal(&ring)?;
        let waiting = self.change(|change| {
            change.replace_keys(ring, code, &recovery_box, unlock_box)?;
            change.renew_sections()
        })?;
        self.ways_in = WaysIn {
            factors: Ok(()),
            code: Ok(()),
        };
        Ok(waiting)
    }

    /// Makes each guess at the present factors slower. The keys stay, because nothing was exposed.
    pub fn raise_cost(&mut self, factors: Factors<'_>, cost: Cost) -> Result<Done<()>> {
        let stored = self.look(|view, _| view.head(HeadName::UnlockBox))?;
        let stored = stored.ok_or(Error::Missing)?;
        let present = UnlockBox::read(&stored)?;
        let (old, challenge) = (present.cost(), *present.challenge());
        let is_higher = cost.passes() >= old.passes() && cost.memory_kib() >= old.memory_kib();
        ensure(is_higher, Error::InvalidInput, "a lower cost")?;
        let ring = Keyring::decode(present.open(&factors)?.bytes())?;
        self.session.identity.body.check_keyring(&ring)?;
        let lock = NewLock {
            factors,
            cost,
            challenge: factors.hardware.map(|_| challenge),
        };
        let unlock_box = lock.seal(&ring)?;
        self.change(|change| {
            let name = HeadName::UnlockBox;
            change.writer.set_head(name, Some(stored), Some(unlock_box))
        })
    }

    /// Shows one service that the person has the code. The service gives a fresh challenge, and
    /// the app takes the name of the service from its own connection.
    pub fn prove_code(
        &self,
        typed: &str,
        service: &str,
        purpose: &str,
        challenge: [u8; 32],
    ) -> Result<Vec<u8>> {
        let is_named = !service.is_empty() && !purpose.is_empty();
        ensure(is_named, Error::InvalidInput, "a proof names its service")?;
        let code = RecoveryCode::parse(typed).map_err(|_| Error::DidNotOpen)?;
        let record = &self.session.identity.body;
        let is_current = record.id.0.starts_with(&code.finder) && code.keys() == record.code;
        ensure(is_current, Error::DidNotOpen, "incorrect or replaced code")?;
        let proof = KitProof {
            id: record.id,
            service: service.to_owned(),
            purpose: purpose.to_owned(),
            challenge,
        };
        seal(&code.proving_seed(), &proof)
    }
}

/// Changes the factors of several identities of one person, such as a private and a work one.
///
/// Each file is its own change, so one can fail. Then its old factors still open it.
#[must_use = "each identity that failed still has its old factors"]
pub fn change_locks(
    vaults: Vec<(&mut Vault, NewLock<'_>)>,
) -> Vec<(IdentityId, Result<Done<Vec<SectionId>>>)> {
    let change = |(vault, lock): (&mut Vault, NewLock<'_>)| {
        (vault.identity(), vault.change_keys(&lock, None))
    };
    vaults.into_iter().map(change).collect()
}

impl Change<'_> {
    /// Writes the next identity and owner record with both boxes. The old boxes go.
    fn replace_keys(
        &mut self,
        ring: Keyring,
        code: CodeKeys,
        recovery_box: &[u8],
        unlock_box: Vec<u8>,
    ) -> Result<()> {
        let (writer, old) = (self.writer, self.session.clone());
        let (signer, me) = (&old.keyring.current.signing, ring.party());
        let vault = old.home().vault;
        let recovery_box = writer.add_block(recovery_box)?;
        let record = IdentityRecord {
            id: me.id,
            previous: Some(old.address),
            signing: me.signing,
            opening: me.opening,
            code,
            recovery_box,
            keyring: ring.commitment()?,
            devices: Vec::new(),
            home: old.home(),
            device_receipt: None,
        };
        let record = self.signed(signer, &record)?;
        let identity = self.reader.identity(record)?;
        let before = self.file().owner(vault)?.address;
        let owner = self.signed(signer, &owner_record(&ring, Some(before)))?;
        self.reader.owner(vault, owner)?;
        let set = |name, value: Vec<u8>| writer.set_head(name, writer.head(name)?, Some(value));
        set(HeadName::Identity, record.0.to_vec())?;
        set(HeadName::UnlockBox, unlock_box)?;
        set(HeadName::Owner(vault), owner.0.to_vec())?;
        for earlier in self.reader.identity_chain(record)? {
            let earlier = self.reader.identity_record(earlier)?.body.recovery_box;
            if earlier != recovery_box {
                writer.remove_block(earlier)?;
            }
        }
        // Each section is noted at its newest save before the new owner record counts as seen.
        let sections = self.section_names()?;
        for section in sections {
            if let Ok(open) = self.look(section) {
                self.session.note(open.line.head()?.point());
                self.note(section, Some(open));
            }
        }
        self.session.address = record;
        self.session.identity = identity;
        self.session.keyring = ring;
        self.session.owners.insert(vault, owner);
        Ok(())
    }

    fn section_names(&self) -> Result<Vec<SectionId>> {
        let names = self.writer.head_names()?.into_iter();
        let section = |name| match name {
            HeadName::Section(section) => Some(section),
            _ => None,
        };
        Ok(names.filter_map(section).collect())
    }

    /// Gives every section that opens new keys. It returns the others.
    fn renew_sections(&mut self) -> Result<Vec<SectionId>> {
        let mut waiting = Vec::new();
        for section in self.section_names()? {
            match self.renew(section) {
                Ok(()) => {}
                Err(Error::Storage) => return Err(Error::Storage),
                Err(_) => waiting.push(section),
            }
            // The warnings of a section depend on the owner record.
            if let Ok(open) = self.look(section) {
                self.note(section, Some(open));
            }
        }
        Ok(waiting)
    }

    fn renew(&mut self, section: SectionId) -> Result<()> {
        let open: Arc<Open> = self.seen(section)?;
        let is_known = !open.has(Warning::NeedsNewerApp);
        ensure(is_known, Error::NeedsNewerApp, "newer save")?;
        open.fault.map_or(Ok(()), Err)?;
        let roots = self.contents(open.line.head()?)?.roots();
        self.new_list(&open, &roots, NextList::default(), &[])
    }
}
