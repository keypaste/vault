//! Several devices in any order. The seed is fixed, so a failure comes back.
use super::service::Service;
use super::sync::{Device, invite, joined};
use super::*;
use crate::crypto::Key;
use crate::testing::Numbers;
use std::collections::BTreeSet;

type Place = (SectionId, Id);

/// A device of the test, with the password that opens its file now.
struct One {
    file: Folder,
    vault: Vault,
    key: Key,
    password: String,
}

/// Everything that a device saved, whether the service accepted it or not.
#[derive(Default)]
struct Ledger {
    live: BTreeMap<(Place, VersionId), String>,
    /// Every item in the order of its creation, because the IDs are random.
    places: Vec<Place>,
    /// Versions that someone has seen and replaced.
    replaced: BTreeSet<VersionId>,
}

impl Ledger {
    fn add(&mut self, place: Place, version: VersionId, value: String) {
        self.live.insert((place, version), value);
        if !self.places.contains(&place) {
            self.places.push(place);
        }
    }

    /// Exactly what nobody has replaced must be current at the end.
    fn expected(&self) -> BTreeMap<Place, BTreeSet<String>> {
        let mut all = BTreeMap::<Place, BTreeSet<String>>::new();
        for ((place, version), value) in &self.live {
            let values = all.entry(*place).or_default();
            if !self.replaced.contains(version) {
                values.insert(value.clone());
            }
        }
        all
    }
}

struct World {
    service: Service,
    /// The password of the newest identity record that the service has.
    password: String,
    devices: Vec<One>,
    ledger: Ledger,
    /// In the order of their creation.
    sections: Vec<SectionId>,
    count: usize,
    seen: Seen,
    /// An owner goes back at times, which takes newer values out on purpose.
    returns: bool,
}

/// How often the interesting cases occurred.
#[derive(Debug, Default)]
struct Seen {
    joined: usize,
    clashes: usize,
    moves: usize,
    lost_replies: usize,
    key_changes: usize,
    limits: usize,
    returns: usize,
}

impl One {
    fn reopen(self) -> Self {
        let Self {
            file,
            vault,
            key,
            password,
        } = self;
        let known = vault.remembered();
        vault.lock().unwrap();
        let vault = unlocked(&file.path("b.vault"), &known, &key, &password);
        Self {
            file,
            vault,
            key,
            password,
        }
    }

    fn open(&mut self, sections: &[SectionId]) -> Vec<Section> {
        let open = |one: &SectionId| Some(self.vault.open_section(*one).ok()?.value.0);
        sections.iter().filter_map(open).collect()
    }
}

fn unlocked(path: &Path, known: &Remembered, key: &Key, password: &str) -> Vault {
    let unlock = Unlock::Device(key, factors(password));
    let opened = Vault::unlock(path, LastSeen::Known(known), unlock, AcceptedBy::ThisFile);
    opened.unwrap().value
}

impl World {
    fn new(returns: bool) -> Self {
        let (mut service, mut mine) = (Service::default(), made());
        mine.vault.use_service();
        service.send_all(&mut mine.vault).unwrap();
        let devices = (0..3).map(|_| {
            let device = invite(&mut service, &mut mine.vault, DevicePlace::Elsewhere);
            let Device {
                file, vault, key, ..
            } = joined(&service, &device, PASSWORD, &mine.code);
            let password = PASSWORD.to_owned();
            One {
                file,
                vault,
                key,
                password,
            }
        });
        let devices = devices.collect();
        let sections = vec![mine.vault.home()];
        Self {
            service,
            password: PASSWORD.to_owned(),
            devices,
            ledger: Ledger::default(),
            sections,
            count: 0,
            seen: Seen::default(),
            returns,
        }
    }

    /// Adds, changes or deletes one item, or chooses between two versions.
    fn edit(&mut self, at: usize, numbers: &mut Numbers) {
        let one = &mut self.devices[at];
        let sections = one.open(&self.sections);
        let section = &sections[numbers.below(sections.len())];
        let places = self.ledger.places.iter();
        let here = places
            .filter(|place| place.0 == section.id())
            .filter(|(_, item)| one.vault.history(section, *item).is_ok());
        let here: Vec<_> = here.collect();
        self.count += 1;
        let value = format!("value {}", self.count);
        let (item, seen) = if here.is_empty() || numbers.below(4) == 0 {
            (Id::new(crate::crypto::random()).unwrap(), Vec::new())
        } else {
            let item = here[numbers.below(here.len())].1;
            (item, one.vault.current(section, item))
        };
        let is_deletion = !seen.is_empty() && numbers.below(6) == 0;
        let edit = if is_deletion {
            Edit::delete(item, seen.clone())
        } else {
            Edit::replace(item, seen.clone(), login(&value))
        };
        match one.vault.save(section, vec![edit]) {
            Ok(saved) => {
                self.ledger.replaced.extend(seen);
                if !is_deletion {
                    let place = (section.id(), item);
                    self.ledger.add(place, saved.value[0].1, value);
                }
            }
            // Only a section that waits for new keys cannot change.
            Err(error) => assert_eq!(error, Error::NotAllowed),
        }
    }

    fn move_one(&mut self, at: usize, numbers: &mut Numbers) {
        let one = &mut self.devices[at];
        let sections = one.open(&self.sections);
        let (from, to) = (numbers.below(sections.len()), numbers.below(sections.len()));
        let (from, to) = (&sections[from], &sections[to]);
        let places = self.ledger.places.iter();
        let places = places.filter(|place| place.0 == from.id());
        let single = places.filter_map(|(_, item)| {
            let value = one.vault.secret(from, *item).ok()?;
            Some((*item, one.vault.current(from, *item)[0], value))
        });
        let Some((item, version, value)) = single.last().filter(|_| from.id() != to.id()) else {
            return;
        };
        match one.vault.move_item(from, item, version, to) {
            Ok(moved) => {
                let moved = moved.value;
                let version = one.vault.current(to, moved)[0];
                self.ledger.add((to.id(), moved), version, value);
            }
            Err(error) => assert_eq!(error, Error::NotAllowed),
        }
    }

    /// Notes which sources a command has deleted after a move.
    fn after(&mut self, at: usize, before: &[super::super::sync::Move], taken: &Taken) {
        let waits = &self.devices[at].vault.moves;
        for one in before {
            let is_waiting = waits.iter().any(|other| other.moved == one.moved);
            if !is_waiting && !taken.in_two_places.contains(&(one.source, one.item)) {
                self.ledger.replaced.insert(one.version);
                self.seen.moves += 1;
            }
        }
        for section in &taken.sections {
            let change = match &section.change {
                Ok(change) => change,
                // This section waits for a home that the device does not have yet.
                Err(error) => {
                    assert_eq!(*error, Error::OutOfDate);
                    continue;
                }
            };
            self.seen.joined += usize::from(change.draft == DraftFate::Joined);
            self.seen.clashes += change.clashes.len();
            assert!(
                change.missing.is_empty() && (self.returns || change.gone.is_empty()),
                "{at} {section:?}"
            );
            assert!(
                !matches!(change.draft, DraftFate::Refused(error) if error != Error::NotAllowed)
            );
        }
    }

    fn take(&mut self, at: usize, only: impl Fn(&SectionId) -> bool) {
        let one = &mut self.devices[at];
        let moves = one.vault.moves.clone();
        let mut heads = self.service.heads.clone();
        heads.retain(|section, _| only(section));
        let (service, password) = (&self.service, self.password.clone());
        let changes = Changes {
            heads: &heads,
            block: &|block| service.block(block),
            votes: &|_| Err(Error::Missing),
        };
        let unlock = Unlock::Device(&one.key, factors(&password));
        let keys = one.vault.session.address;
        let taken = one.vault.take(&changes, Some(unlock)).unwrap().value;
        if one.vault.session.address != keys {
            one.password = password;
        }
        self.after(at, &moves, &taken);
    }

    /// Sends what it can. `loses` says for each save if its reply is lost.
    fn give(&mut self, at: usize, mut loses: impl FnMut() -> bool) -> bool {
        let mut sent = false;
        for given in self.devices[at].vault.give(&self.service.heads).unwrap() {
            for upload in given.uploads.into_iter().flatten() {
                let one = &mut self.devices[at];
                let moves = one.vault.moves.clone();
                let answer = self.service.send(&upload, &|block| one.vault.block(block));
                if answer == Err(Error::OutOfDate) {
                    break;
                }
                answer.unwrap();
                sent = true;
                if loses() {
                    self.seen.lost_replies += 1;
                    return true;
                }
                let taken = one.vault.accepted(&upload).unwrap().value;
                self.after(at, &moves, &taken);
            }
        }
        sent
    }

    fn change_keys(&mut self, at: usize, is_lost: bool) {
        self.take(at, |_| true);
        self.give(at, || false);
        self.count += 1;
        let password = format!("password {}", self.count);
        let one = &mut self.devices[at];
        let pending = one.vault.prepare(&self.service.heads, |vault| {
            vault.change_keys(&lock(&password), None)
        });
        let pending = pending.unwrap();
        let block = |block| pending.block(&one.vault, block);
        self.service.send(&pending.upload, &block).unwrap();
        self.password = password.clone();
        self.seen.key_changes += 1;
        if !is_lost {
            let moves = one.vault.moves.clone();
            let taken = self.service.finish(&mut one.vault, &pending).unwrap();
            one.password = password;
            self.after(at, &moves, &taken);
        }
    }

    /// Changes the history limit of one section, or goes back in it. The person edits meanwhile.
    fn change_list(&mut self, at: usize, goes_back: bool, numbers: &mut Numbers) {
        self.take(at, |_| true);
        self.renew(at);
        self.give(at, || false);
        let one = &mut self.devices[at];
        let sections = one.open(&self.sections);
        let section = &sections[numbers.below(sections.len())];
        let (id, heads) = (section.id(), &self.service.heads);
        if goes_back {
            let saves = one.vault.kept_saves(id).unwrap();
            let source = &saves[numbers.below(saves.len())];
            let pending = one.vault.prepare(heads, |vault| vault.go_back(source, &[]));
            self.seen.returns += usize::from(pending.is_ok());
            self.finish(at, pending, numbers);
        } else {
            let limit = 1 + numbers.below(5) as u64;
            let change = |vault: &mut Vault| vault.change_history_limit(section, limit);
            let pending = one.vault.prepare(heads, change);
            self.seen.limits += usize::from(pending.is_ok());
            self.finish(at, pending, numbers);
        }
    }

    fn finish<T>(&mut self, at: usize, pending: Result<Pending<T>>, numbers: &mut Numbers) {
        // An edit that came with the last exchange can still be unsent.
        let Ok(pending) = pending else {
            return;
        };
        self.edit(at, numbers);
        let one = &mut self.devices[at];
        let moves = one.vault.moves.clone();
        let taken = self.service.finish(&mut one.vault, &pending).unwrap();
        self.after(at, &moves, &taken);
    }

    /// Gives every section that waits new keys. The device has taken all changes.
    fn renew(&mut self, at: usize) {
        for section in self.devices[at].vault.sections().unwrap() {
            let one = &mut self.devices[at];
            let warnings = section.state.unwrap().warnings;
            if !warnings.contains(&Warning::NotRenewed) {
                continue;
            }
            let heads = &self.service.heads;
            let renewal = one
                .vault
                .prepare(heads, |vault| vault.renew(section.section));
            let moves = one.vault.moves.clone();
            let taken = self.service.finish(&mut one.vault, &renewal.unwrap());
            self.after(at, &moves, &taken.unwrap());
        }
    }

    /// Everyone comes back in this order, until nobody has anything new.
    fn settle(&mut self, order: &[usize]) -> BTreeMap<Place, BTreeSet<String>> {
        for round in 0.. {
            assert!(round < 9, "no end");
            let mut is_busy = false;
            for at in order {
                let heads = self.service.heads.clone();
                self.take(*at, |_| true);
                self.renew(*at);
                self.give(*at, || false);
                is_busy |= self.service.heads != heads;
            }
            if !is_busy {
                break;
            }
        }
        for at in order {
            self.take(*at, |_| true);
        }
        let states = self.devices.iter_mut().map(|one| {
            one.vault.clean_up().unwrap();
            assert!(one.vault.check_vault(None).unwrap().is_empty());
            let heads = one.vault.sections().unwrap();
            for section in &heads {
                let state = section.state.as_ref().unwrap();
                assert!(!state.has_draft && state.warnings.is_empty());
                assert_eq!(state.point.save, self.service.heads[&section.section]);
            }
            assert_eq!(heads.len(), self.service.heads.len());
            one.state(&self.sections, &self.ledger, self.returns)
        });
        let states: Vec<_> = states.collect();
        assert!(states.iter().all(|state| *state == states[0]));
        states.into_iter().next().unwrap()
    }
}

impl One {
    /// The current values of every item that anyone saved. Each known version must still have its
    /// place: current, earlier or erased.
    fn state(
        &mut self,
        sections: &[SectionId],
        ledger: &Ledger,
        returns: bool,
    ) -> BTreeMap<Place, BTreeSet<String>> {
        let sections: BTreeMap<_, _> = self
            .open(sections)
            .into_iter()
            .map(|one| (one.id(), one))
            .collect();
        let mut state = BTreeMap::<Place, BTreeSet<String>>::new();
        for ((place, version), value) in &ledger.live {
            let section = &sections[&place.0];
            let history = match self.vault.history(section, place.1) {
                Err(Error::Missing) if returns => continue,
                history => history.unwrap(),
            };
            let values = state.entry(*place).or_default();
            if history.erased.contains(version) {
                continue;
            }
            let found = self.vault.secret_of(section, place.1, Some(*version));
            if returns && found == Err(Error::Missing) {
                continue;
            }
            assert_eq!(found.as_ref(), Ok(value));
            if history.current.iter().any(|one| one.0 == *version) {
                values.insert(value.clone());
            }
        }
        state
    }
}

fn run(seed: u64, steps: usize, returns: bool) -> Seen {
    let (mut world, mut numbers) = (World::new(returns), Numbers::new(seed));
    for _ in 0..steps {
        let at = numbers.below(world.devices.len());
        let what = numbers.below(if returns { 45 } else { 42 });
        eprintln!("{at} {what}");
        match what {
            0..18 => world.edit(at, &mut numbers),
            18..21 => world.move_one(at, &mut numbers),
            21..26 => world.take(at, |_| true),
            26 => {
                let home = world.devices[at].vault.home();
                let only_home = numbers.flip();
                world.take(at, |section| (*section == home) == only_home);
            }
            27..34 => {
                world.give(at, || numbers.below(5) == 0);
            }
            34 => {
                world.take(at, |_| true);
                world.renew(at);
            }
            35 if world.sections.len() < 4 => {
                let section = world.devices[at].vault.create_section().unwrap();
                world.sections.push(section.value);
            }
            36 => {
                let sections = world.devices[at].open(&world.sections);
                let section = &sections[numbers.below(sections.len())];
                let _ = world.devices[at].vault.check(section.id());
            }
            37 => {
                let vault = &mut world.devices[at].vault;
                let mut waiting = vault.clean_up().unwrap().waiting;
                // Home can name a save that the device has not taken yet.
                let opens = vault.sections().unwrap().into_iter();
                let opens = opens.filter(|one| one.state.is_ok());
                let opens: BTreeSet<_> = opens.map(|one| one.section).collect();
                waiting.retain(|section| opens.contains(section));
                assert!(waiting.is_empty());
            }
            38 => {
                let one = world.devices.remove(at);
                world.devices.insert(at, one.reopen());
            }
            40..42 => world.change_list(at, false, &mut numbers),
            42..45 => world.change_list(at, true, &mut numbers),
            39 if numbers.flip() => world.change_keys(at, numbers.flip()),
            _ => {}
        }
    }

    // A second world starts from the same files and comes back the other way round.
    let devices = std::mem::take(&mut world.devices);
    let copied = devices.into_iter().map(|one| {
        let one = one.reopen();
        let (file, known) = (Folder::new(), one.vault.remembered());
        fs::copy(one.file.path("b.vault"), file.path("b.vault")).unwrap();
        let vault = unlocked(&file.path("b.vault"), &known, &one.key, &one.password);
        let (key, password) = (one.key.clone(), one.password.clone());
        let copy = One {
            file,
            vault,
            key,
            password,
        };
        (one, copy)
    });
    let (devices, copies): (Vec<_>, Vec<_>) = copied.unzip();
    world.devices = devices;
    let mut other = World {
        service: world.service.clone(),
        password: world.password.clone(),
        devices: copies,
        ledger: std::mem::take(&mut world.ledger),
        sections: world.sections.clone(),
        count: 0,
        seen: Seen::default(),
        returns,
    };
    let backwards = other.settle(&[2, 1, 0]);
    world.ledger = other.ledger;
    let forwards = world.settle(&[0, 1, 2]);
    assert_eq!(forwards, backwards);
    if !returns {
        assert_eq!(forwards, world.ledger.expected());
    }
    world.seen
}

#[test]
fn devices_agree_and_lose_nothing_in_any_order() {
    let seen = [1, 2].map(|seed| run(seed, 90, false));
    let all = |count: fn(&Seen) -> usize| seen.iter().map(count).sum::<usize>() > 0;
    assert!(all(|seen| seen.joined) && all(|seen| seen.clashes) && all(|seen| seen.moves));
    assert!(all(|seen| seen.lost_replies) && all(|seen| seen.key_changes));
    assert!(all(|seen| seen.limits));
}

#[test]
fn devices_agree_after_an_owner_goes_back() {
    let seen = run(10, 90, true);
    assert!(seen.returns > 0 && seen.key_changes > 0 && seen.joined > 0);
}
