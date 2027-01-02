//! Random people who join, leave, change keys and edit offline in one organization.
use super::service::Service;
use super::sharing::{EDITOR, MANAGER, Person, READER, opens_nothing};
use super::*;
use crate::crypto::{Key, opening_public};
use crate::testing::Numbers;
use std::collections::BTreeSet;

struct Crowd {
    service: Service,
    people: Vec<Person>,
    first: SectionId,
    section: SectionId,
    item: Id,
    /// The keys that lost the section, with its first revision after that.
    lost: Vec<(usize, u64, Vec<Key>)>,
    had: Vec<bool>,
    /// What really happened, so that the test cannot pass without doing anything.
    done: BTreeSet<&'static str>,
}

/// What a person can meet who does not know the newest state.
fn expected<T>(result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(Error::OutOfDate | Error::NotAllowed | Error::Missing) => None,
        Err(error) => panic!("{error:?}"),
    }
}

impl Crowd {
    fn new() -> Self {
        let mut service = Service::default();
        let mut people: Vec<_> = (0..4).map(|_| service.person()).collect();
        let ana = &mut people[0];
        let first = ana.create_organization().unwrap().value;
        let directory = ana.open(first);
        let section = ana.create_organization_section(&directory).unwrap().value;
        let open = ana.open(section);
        let item = ana.add(&open, "start");
        service.sync(ana);
        Self {
            service,
            people,
            first,
            section,
            item,
            lost: Vec::new(),
            had: vec![false; 4],
            done: BTreeSet::new(),
        }
    }

    fn access(&self) -> Arc<crate::verify::Access> {
        self.service.head_of(self.section).access.clone()
    }

    fn owners(&self) -> Vec<usize> {
        let owners = &self.service.head_of(self.first).access.owner.owners;
        let is_owner = |at: &usize| owners.iter().any(|one| one.id == self.people[*at].id);
        (0..self.people.len()).filter(is_owner).collect()
    }

    /// Takes what is there and sends what the service accepts.
    fn exchange(&mut self, at: usize) {
        let person = &mut self.people[at];
        for one in self.service.give_to(person).unwrap().sections {
            let change = expected(one.change);
            assert!(change.is_none_or(|change| change.missing.is_empty()));
        }
        let heads = self.service.heads_of(&person.id);
        for given in person.give(&heads).unwrap() {
            for upload in expected(given.uploads).unwrap_or_default() {
                let sent = self.service.send(&upload, &|block| person.block(block));
                let refused = matches!(sent, Err(Error::OutOfDate | Error::Damaged(_)));
                assert!(sent.is_ok() || refused, "{sent:?}");
                if sent.is_err() {
                    break;
                }
                person.accepted(&upload).unwrap();
            }
        }
    }

    fn edit(&mut self, at: usize, text: &str) {
        let (section, item) = (self.section, self.item);
        let person = &mut self.people[at];
        let Ok(open) = person.open_section(section) else {
            return;
        };
        let open = open.value.0;
        let items = person.items(&open).unwrap().items;
        let item = items.iter().find(|one| one.id == item).unwrap();
        let seen = item.versions.iter().map(|version| version.id).collect();
        let edit = Edit::replace(item.id, seen, login(text));
        expected(person.save(&open, vec![edit]).map(|_| ()));
    }

    /// Notes who lost the section, and takes back what someone got again.
    fn note(&mut self) {
        let (access, from) = (self.access(), self.service.head_of(self.section));
        for (at, person) in self.people.iter().enumerate() {
            let party = access.party_of(&person.id);
            let had = std::mem::replace(&mut self.had[at], party.is_some());
            if let Some(party) = party {
                for lost in self.lost.iter_mut().filter(|lost| lost.0 == at) {
                    lost.2.retain(|key| opening_public(key) != party.opening);
                }
            } else if had {
                self.lost.push((at, from.save.revision, person.keys()));
            }
        }
    }

    /// A manager or an owner adds, changes or removes one person.
    fn change_member(&mut self, by: usize, target: usize, numbers: &mut Numbers) {
        let (section, id) = (self.section, self.people[target].id);
        let access = self.access();
        let rights = [READER, EDITOR, MANAGER][numbers.below(3)];
        if by == target {
            return;
        }
        let mut person = self.people.remove(by);
        let other = &self.people[target - usize::from(target > by)];
        let mut name = "a new member";
        let result = if access.member(&id).is_none() {
            self.service.enroll(&mut person, section, other, rights)
        } else if numbers.flip() {
            name = "a new role";
            self.service.change_role(&mut person, section, id, rights)
        } else {
            name = "a removed member";
            let change = |vault: &mut Vault| vault.remove_members(section, &[id]);
            self.service.change(&mut person, change)
        };
        self.people.insert(by, person);
        self.done.extend(expected(result).map(|()| name));
    }

    /// New keys of one person. Each list that names the earlier ones follows at once or later.
    fn change_keys(&mut self, at: usize) {
        let person = &mut self.people[at];
        let changed = self
            .service
            .change(person, |v| v.change_keys(&lock(PASSWORD), None));
        if expected(changed).is_some() {
            self.done.insert("new keys");
            let section = self.section;
            expected(self.service.change(person, |vault| vault.renew(section)));
        }
    }

    /// An owner adds or removes another one. It can stop before the other section has new keys.
    fn change_owners(&mut self, by: usize, target: usize, stops: bool) {
        let owners = self.owners();
        if by == target || !owners.contains(&by) {
            return;
        }
        let (first, section) = (self.first, self.section);
        let gone = [self.people[target].id];
        let mut person = self.people.remove(by);
        let other = &self.people[target - usize::from(target > by)];
        let result = (|| {
            let invited = if owners.contains(&target) {
                None
            } else {
                Some(self.service.invite_owner(&mut person, first, other)?)
            };
            let next = OwnerChange {
                remove: if invited.is_none() { &gone } else { &[] },
                add: invited.as_ref().map(|one| (&one.0, one.1.as_slice(), 3)),
                ..OwnerChange::default()
            };
            let block = |block| self.service.block(block);
            let mut proposal = person.propose_owners(first, &next, &block)?;
            person.vote(first, &mut proposal)?;
            let change = |vault: &mut Vault| vault.change_owners(first, &proposal);
            self.service.change(&mut person, change)
        })();
        if expected(result).is_some() {
            let is_removal = owners.contains(&target);
            self.done.insert(match (is_removal, stops) {
                (true, true) => "a removal of an owner that stopped",
                (true, false) => "a removed owner",
                (false, _) => "a new owner",
            });
            if !stops {
                let renew = |vault: &mut Vault| vault.renew(section);
                self.service.change(&mut person, renew).unwrap();
            }
        }
        self.people.insert(by, person);
    }

    /// Everyone is online again. An owner finishes what stopped, and the work of each person who
    /// may still write arrives.
    fn settle(&mut self) {
        let everyone: Vec<_> = self.people.iter().map(|one| one.id).collect();
        let owners = self.owners();
        for at in owners.iter().chain(&owners) {
            self.exchange(*at);
            let (first, section) = (self.first, self.section);
            let person = &mut self.people[*at];
            let old = person.warnings(first).contains(&Warning::EarlierKeysListed);
            if old {
                let next = OwnerChange::default();
                let none = |_| Err(Error::Missing);
                let mut proposal = person.propose_owners(first, &next, &none).unwrap();
                person.vote(first, &mut proposal).unwrap();
                let change = |vault: &mut Vault| vault.change_owners(first, &proposal);
                self.service.change(person, change).unwrap();
            }
            if person.warnings(section).contains(&Warning::NotRenewed) {
                self.service
                    .change(person, |vault| vault.renew(section))
                    .unwrap();
            }
        }
        // An owner lists the newest keys of each member.
        let by = owners[0];
        for member in self.access().members.clone() {
            let newest = self.service.record_of(&member.party.id);
            if newest != member.identity_record && member.party.id != self.people[by].id {
                let (section, copy) = (self.section, self.service.clone());
                let block = |block| copy.block(block);
                let id = member.party.id;
                let list = |vault: &mut Vault| vault.list_new_keys(section, id, newest, &block);
                self.service.change(&mut self.people[by], list).unwrap();
            }
        }
        for _ in 0..2 {
            (0..everyone.len()).for_each(|at| self.exchange(at));
        }
        let access = self.access();
        let mut seen = Vec::new();
        for (at, id) in everyone.iter().enumerate() {
            if access.party_of(id).is_some() {
                let person = &mut self.people[at];
                let warnings = person.warnings(self.section);
                let is_known = |one: &Warning| *one == Warning::NotConfirmedByHome;
                let is_known = warnings.iter().all(is_known);
                assert!(is_known, "{warnings:?}");
                let open = person.open(self.section);
                let items = person.items(&open).unwrap().items;
                let item = items.iter().find(|one| one.id == self.item).unwrap();
                let versions = item.versions.iter();
                let value = |one: &ListedVersion| person.secret_of(&open, item.id, Some(one.id));
                let mut values: Vec<_> = versions.map(|one| value(one).unwrap()).collect();
                values.sort();
                seen.push(values);
            }
        }
        assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:?}");
        self.note();
        for (_, from, keys) in &self.lost {
            opens_nothing(&self.service, self.section, *from, keys);
        }
    }
}

fn run(seed: u64, steps: usize) -> BTreeSet<&'static str> {
    let mut numbers = Numbers::new(seed);
    let mut crowd = Crowd::new();
    for step in 0..steps {
        let count = crowd.people.len();
        let (at, other) = (numbers.below(count), numbers.below(count));
        match numbers.below(10) {
            0..=2 => crowd.edit(at, &format!("{seed} {step}")),
            3 | 4 => crowd.exchange(at),
            5 | 6 => {
                let access = crowd.access();
                let can = |id| access.owner.is_owned_by(&id) || access.is_manager(&id);
                let mut all = crowd.people.iter();
                // Most changes come from someone who is allowed to make them.
                let allowed = all.position(|one| can(one.id) && numbers.flip());
                let at = allowed.unwrap_or(at);
                crowd.exchange(at);
                crowd.change_member(at, other, &mut numbers);
            }
            7 => {
                crowd.exchange(at);
                crowd.change_keys(at);
            }
            8 => {
                let owners = crowd.owners();
                let at = owners[numbers.below(owners.len())];
                crowd.exchange(at);
                crowd.change_owners(at, other, numbers.flip());
            }
            _ => crowd.settle(),
        }
        crowd.note();
    }
    crowd.settle();
    crowd.done
}

#[test]
fn people_who_come_and_go_agree_and_take_nothing_with_them() {
    let seeds = std::env::var("VAULT_SEEDS").ok();
    let seeds = seeds.and_then(|seeds| seeds.parse().ok()).unwrap_or(2);
    let mut done = BTreeSet::new();
    for seed in 1..=seeds {
        println!("seed {seed}");
        done.extend(run(seed, 40));
    }
    assert_eq!(done.len(), 7, "{done:?}");
}
