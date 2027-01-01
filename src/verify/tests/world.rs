//! Builds signed records for the tests, true or false. Nothing here refuses anything.
use super::super::*;
use crate::contract::{HeadName, Id, SectionId, VaultId, VersionId};
use crate::crypto::{Cost, Key, random, sha256};
use crate::item::{Details, HistoryPage, Item, ItemKind, Summary};
use crate::record::*;
use crate::testing::Memory;
use crate::tree::{Content, CurrentRow, Edge, HistoryRow, ObjectKind, Top, Version, seal_top};
use crate::wire::{Factors, seal_unlock_box};

pub const NO_EDIT: fn(&mut AccessList) = |_| {};

pub fn ring() -> Keyring {
    let current = KeyPair::random();
    Keyring {
        id: identity_id(&crate::crypto::signing_public(&current.signing)),
        current,
        earlier: Vec::new(),
    }
}

/// The same identity with new keys.
pub fn renewed(old: &Keyring) -> Keyring {
    let earlier = std::iter::once(&old.current).chain(&old.earlier).cloned();
    Keyring {
        id: old.id,
        current: KeyPair::random(),
        earlier: earlier.collect(),
    }
}

/// A person whose newest identity record is known.
#[derive(Clone)]
pub struct Person {
    pub ring: Keyring,
    pub record: Hash,
}

pub struct Row<'a> {
    pub person: &'a Person,
    pub role: Role,
    pub history: bool,
}

pub fn row(person: &Person, role: Role) -> Row<'_> {
    Row {
        person,
        role,
        history: true,
    }
}

/// What the next list says. The rest follows from the line.
pub struct Next<'a> {
    pub owner: Hash,
    pub entity: &'a Keyring,
    pub signer: &'a Keyring,
    pub rows: Vec<Row<'a>>,
    pub receipt: Option<Hash>,
    pub first_section: bool,
    pub source: Option<Hash>,
    pub limit: u64,
}

impl<'a> Next<'a> {
    pub fn new(owner: Hash, entity: &'a Keyring) -> Self {
        Self {
            owner,
            entity,
            signer: entity,
            rows: Vec::new(),
            receipt: None,
            first_section: false,
            source: None,
            limit: 10,
        }
    }
}

/// The parts of an exchange that a test can make false.
#[derive(Default)]
pub struct Lies {
    pub offer_signer: Option<Key>,
    pub answer_signer: Option<Key>,
    pub answer_secret: Option<Key>,
    pub confirm_signer: Option<Key>,
    pub check: Option<Hash>,
    pub answered_offer: Option<Hash>,
    pub confirmed_offer: Option<Hash>,
    pub confirmed_answer: Option<Hash>,
    pub last_challenge: Option<[u8; 32]>,
    pub time: u64,
    pub secret: Option<Key>,
}

pub fn terms(purpose: Purpose, line: &Line, role: Role) -> Terms {
    Terms {
        purpose,
        vault: line.vault,
        section: line.section,
        issuer: Hash([0; 32]),
        target: Target::IdentityRecord(Hash([0; 32])),
        role: role as u64,
        history: true,
        expiry: 10,
    }
}

pub fn item_id(number: u8) -> Id {
    Id::new([number; 16]).unwrap()
}

#[derive(Default)]
pub struct World {
    pub memory: Memory,
}

impl World {
    pub fn add<T: Record>(&mut self, signer: &Keyring, record: &T) -> Hash {
        self.memory
            .add(seal(&signer.current.signing, record).unwrap())
    }

    pub fn identity_record(&self, ring: &Keyring, previous: Option<Hash>) -> IdentityRecord {
        let party = ring.party();
        IdentityRecord {
            id: party.id,
            previous,
            signing: party.signing,
            opening: party.opening,
            code: RecoveryCode::new(&ring.id, Key::from_slice(&[3; 32]).unwrap()).keys(),
            recovery_box: Hash([4; 32]),
            keyring: ring.commitment().unwrap(),
            devices: Vec::new(),
            home: Home {
                vault: Hash([1; 32]),
                section: Hash([2; 32]),
            },
            device_receipt: None,
        }
    }

    pub fn person(&mut self) -> Person {
        let ring = ring();
        let record = self.add(&ring, &self.identity_record(&ring, None));
        Person { ring, record }
    }

    /// The next record of a person, with new keys.
    pub fn renew(&mut self, old: &Person) -> Person {
        let ring = renewed(&old.ring);
        let record = self.identity_record(&ring, Some(old.record));
        let record = self.add(&old.ring, &record);
        Person { ring, record }
    }

    pub fn owner_record(&self, ring: &Keyring, previous: Option<Hash>) -> OwnerRecord {
        let party = ring.party();
        OwnerRecord {
            previous,
            salt: random(),
            id: party.id,
            signing: party.signing,
            opening: party.opening,
            roster: None,
            receipt: None,
        }
    }

    /// An organization record with a true key copy for each owner, in order of their IDs.
    pub fn organization(
        &mut self,
        ring: &Keyring,
        previous: Option<Hash>,
        owners: &[&Person],
        count: u64,
    ) -> OwnerRecord {
        let mut owners = owners.to_vec();
        owners.sort_by_key(|owner| owner.ring.id);
        let rows = owners.iter().map(|owner| OwnerRow {
            identity_record: owner.record,
            key_copy: self
                .memory
                .add(seal_key_copy(&owner.ring.party().opening, &owner.ring.id, ring).unwrap()),
        });
        let owners = rows.collect();
        OwnerRecord {
            roster: Some(Roster { owners, count }),
            ..self.owner_record(ring, previous)
        }
    }

    pub fn add_voted(
        &mut self,
        signer: &Keyring,
        record: &OwnerRecord,
        voters: &[&Person],
    ) -> Hash {
        let address = self.add(signer, record);
        let votes = voters.iter();
        let votes = votes.map(|voter| seal(&voter.ring.current.signing, &Vote(address)).unwrap());
        let votes = encode_votes(&votes.collect::<Vec<_>>()).unwrap();
        self.memory.heads.insert(HeadName::Votes(address), votes);
        address
    }

    /// A complete exchange. The issuer and the target of the terms are filled in.
    pub fn receipt(&mut self, issuer: &Person, target: &Person, terms: Terms, lies: Lies) -> Hash {
        let (x, y, secret) = (random(), random(), lies.secret.unwrap_or_else(Key::random));
        let target_party = target.ring.party();
        let mut terms = terms;
        terms.issuer = issuer.record;
        terms.target = if terms.purpose == Purpose::Device {
            Target::Device {
                signing: target_party.signing,
                opening: Box::new(target_party.opening),
            }
        } else {
            Target::IdentityRecord(target.record)
        };
        let issuer_seed = issuer.ring.current.signing.clone();
        let offer = Offer {
            check: lies.check.unwrap_or(sha256(&[&x])),
            wrapped: seal_offer_challenge(&target_party.opening, &terms, &x).unwrap(),
            terms,
        };
        let signer = lies.offer_signer.unwrap_or(issuer_seed.clone());
        let package = seal_double(&signer, &secret, &offer).unwrap();
        let named = sha256(&[&package]);
        let answer = Answer {
            offer: lies.answered_offer.unwrap_or(named),
            challenge: x,
            check: sha256(&[&y]),
            wrapped: seal_answer_challenge(&issuer.ring.party().opening, &named, &y).unwrap(),
        };
        let signer = lies
            .answer_signer
            .unwrap_or(target.ring.current.signing.clone());
        let secret = lies.answer_secret.unwrap_or(secret);
        let proof = seal_double(&signer, &secret, &answer).unwrap();
        let confirmation = Confirmation {
            offer: lies.confirmed_offer.unwrap_or(named),
            answer: lies.confirmed_answer.unwrap_or(sha256(&[&proof])),
            challenge: lies.last_challenge.unwrap_or(y),
            time: lies.time,
        };
        let signer = lies.confirm_signer.unwrap_or(issuer_seed);
        let confirmation = seal(&signer, &confirmation).unwrap();
        self.memory
            .add(seal_receipt(&package, &proof, &confirmation).unwrap())
    }

    /// Writes a list with true locked copies. `edit` can then change any position.
    pub fn list(
        &mut self,
        vault: VaultId,
        before: Option<&Line>,
        next: &Next<'_>,
        edit: impl FnOnce(&mut AccessList),
    ) -> (Hash, SectionKeys) {
        let salt = random();
        let keys = SectionKeys {
            current: Key::random(),
            history: Some(Key::random()),
        };
        let copy = |ring: &Keyring, history: bool| {
            let keys = SectionKeys {
                current: keys.current.clone(),
                history: keys.history.clone().filter(|_| history),
            };
            seal_copy(&ring.party().opening, &vault, &salt, &ring.id, &keys).unwrap()
        };
        let owner_copy = copy(next.entity, true);
        let mut rows: Vec<_> = next.rows.iter().collect();
        rows.sort_by_key(|row| row.person.ring.id);
        let members = rows.iter().map(|row| MemberRow {
            identity_record: row.person.record,
            role: row.role,
            history: row.history,
            copy: self.memory.add(copy(&row.person.ring, row.history)),
        });
        let head = before.map(|line| line.head().unwrap());
        let mut list = AccessList {
            vault,
            owner_record: next.owner,
            previous_list: head.map(|head| head.access.address),
            previous_save: head.map(|head| head.address),
            salt,
            owner_copy,
            members: members.collect(),
            receipt: next.receipt,
            is_first_section: next.first_section,
            source: next.source,
            history_limit: next.limit,
        };
        edit(&mut list);
        (self.add(next.signer, &list), keys)
    }

    /// Writes a save with these lists.
    pub fn save(
        &mut self,
        before: Option<&Line>,
        (list, keys): (Hash, &SectionKeys),
        signer: &Keyring,
        roots: &(Option<Edge>, Option<Edge>),
    ) -> Hash {
        let section = before.map_or(list, |line| line.section);
        let mut top = |top, key: &Key, root| {
            self.memory
                .add(seal_top(top, key, &section, &list, root).unwrap())
        };
        let save = Save {
            section,
            revision: before.map_or(1, |line| line.head().unwrap().save.revision + 1),
            previous: before.map(|line| line.head().unwrap().address),
            list,
            current_top: top(Top::Current, &keys.current, &roots.0),
            history_top: top(Top::History, keys.history.as_ref().unwrap(), &roots.1),
            is_check: false,
        };
        self.add(signer, &save)
    }

    /// A new list with its first save. The content stays that of the line.
    pub fn change(
        &mut self,
        vault: VaultId,
        before: Option<&Line>,
        next: &Next<'_>,
        edit: impl FnOnce(&mut AccessList),
    ) -> Result<Line> {
        let roots = before.map_or((None, None), |line| self.roots(line, next.entity));
        let (list, keys) = self.list(vault, before, next, edit);
        let save = self.save(before, (list, &keys), next.signer, &roots);
        self.line_to(vault, before, list, save)
    }

    pub fn line_to(
        &self,
        vault: VaultId,
        before: Option<&Line>,
        list: Hash,
        save: Hash,
    ) -> Result<Line> {
        let section = before.map_or(list, |line| line.section);
        Reader::new(&self.memory).line(vault, section, save)
    }

    /// The lists of the newest save, opened by any holder of it.
    pub fn roots(&self, line: &Line, ring: &Keyring) -> (Option<Edge>, Option<Edge>) {
        let reader = Reader::new(&self.memory);
        match Contents::open(&reader, line.head().unwrap(), ring) {
            Ok(contents) => (
                contents.current.clone(),
                contents.past.clone().unwrap_or(None),
            ),
            Err(_) => (None, None),
        }
    }

    /// A private vault with one section, which could be its home.
    pub fn private(&mut self, ring: &Keyring) -> Line {
        let vault = self.add(ring, &self.owner_record(ring, None));
        self.change(vault, None, &Next::new(vault, ring), NO_EDIT)
            .unwrap()
    }

    /// Adds one person to the section of a private vault, with a true receipt.
    pub fn enroll(&mut self, line: &Line, entity: &Keyring, rows: Vec<Row<'_>>) -> Line {
        let issuer = Person {
            ring: entity.clone(),
            record: self.add(entity, &self.identity_record(entity, None)),
        };
        self.enroll_by(&issuer, line, entity, rows)
    }

    pub fn enroll_by(
        &mut self,
        issuer: &Person,
        line: &Line,
        entity: &Keyring,
        rows: Vec<Row<'_>>,
    ) -> Line {
        let known = |row: &&Row<'_>| {
            line.head()
                .unwrap()
                .access
                .member(&row.person.ring.id)
                .is_none()
        };
        let new = rows.iter().find(known).unwrap();
        let terms = Terms {
            history: new.history,
            ..terms(Purpose::Member, line, new.role)
        };
        let receipt = self.receipt(issuer, new.person, terms, Lies::default());
        let next = Next {
            rows,
            receipt: Some(receipt),
            signer: &issuer.ring,
            ..Next::new(line.head().unwrap().access.owner.address, entity)
        };
        self.change(line.vault, Some(line), &next, NO_EDIT).unwrap()
    }

    pub fn version(&mut self, section: &SectionId, item: Id, step: u64, title: &str) -> Version {
        let random: [u8; 16] = random();
        let id = [step.to_be_bytes().as_slice(), &random].concat();
        let id = VersionId::new(id.try_into().unwrap()).unwrap();
        let item = note(item, id, title);
        self.version_of(section, &item)
    }

    pub fn version_of(&mut self, section: &SectionId, item: &Item) -> Version {
        let (summary, details) = item.encode().unwrap();
        let mut object = |kind, bytes: &[u8]| self.memory.object(section, kind, bytes);
        Version {
            id: item.summary.version,
            content: Some(Content {
                summary: object(ObjectKind::Summary, summary.bytes()),
                details: object(ObjectKind::Details, details.bytes()),
            }),
        }
    }

    /// The history of one item on a single page.
    pub fn past(
        &mut self,
        section: &SectionId,
        item: Id,
        earlier: &[&Version],
        erased: &[VersionId],
    ) -> HistoryRow {
        let page = HistoryPage {
            item,
            earlier: earlier.iter().map(|version| (*version).clone()).collect(),
            erased: erased.to_vec(),
            next: None,
        };
        let page = page.encode().unwrap();
        let kind = ObjectKind::HistoryPage;
        let first_page = self.memory.object(section, kind, page.bytes());
        HistoryRow { item, first_page }
    }

    /// A save under the same list with exactly these rows.
    pub fn write(
        &mut self,
        line: &Line,
        signer: &Keyring,
        current: Vec<CurrentRow>,
        past: Vec<HistoryRow>,
    ) -> Result<Line> {
        self.write_as(line, (signer, signer), current, past)
    }

    /// An owner opens with the keyring of the organization and signs with the own one.
    pub fn write_as(
        &mut self,
        line: &Line,
        (holder, signer): (&Keyring, &Keyring),
        current: Vec<CurrentRow>,
        past: Vec<HistoryRow>,
    ) -> Result<Line> {
        let roots = (
            self.memory.tree(&line.section, current),
            self.memory.tree(&line.section, past),
        );
        let head = line.head()?.clone();
        let keys = open_keys(&Reader::new(&self.memory), &head, holder)?;
        let save = self.save(Some(line), (head.access.address, &keys), signer, &roots);
        self.line_to(line.vault, Some(line), head.access.address, save)
    }

    /// The next save is a check.
    pub fn check(
        &mut self,
        line: &Line,
        signer: &Keyring,
        edit: impl FnOnce(&mut Save),
    ) -> Result<Line> {
        let head = line.head()?.clone();
        let mut save = Save {
            revision: head.save.revision + 1,
            previous: Some(head.address),
            is_check: true,
            ..head.save.clone()
        };
        edit(&mut save);
        let save = self.add(signer, &save);
        self.line_to(line.vault, Some(line), head.access.address, save)
    }
}

pub fn note(item: Id, version: VersionId, title: &str) -> Item {
    Item {
        summary: Summary {
            item,
            version,
            kind: ItemKind::Note,
            title: Some(title.to_owned()),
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
    }
}

pub const PASSWORD: Factors<'static> = Factors {
    password: Some("invented password"),
    file: None,
    hardware: None,
};

pub fn unlock_box(ring: &Keyring) -> Vec<u8> {
    let cost = Cost::new(3, 65_536).unwrap();
    seal_unlock_box(ring.encode().unwrap().bytes(), &PASSWORD, cost, &[0; 32]).unwrap()
}
