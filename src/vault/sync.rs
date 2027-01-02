//! Changes to and from an ordering service. The app carries the bytes.
//!
//! The file names the last accepted save of each section, and beside it the last unsent one.
//! [`Vault::give`] says what to send and [`Vault::accepted`] notes what the service accepted.
//! [`Vault::take`] takes what other devices saved and joins the unsent edits with it.
use super::change::{Change, Order, Roots};
use super::{Done, Edit, Open, Part, Section, Vault, WaysIn, stored_hash};
use crate::contract::{
    Error, Hash, HeadName, Id, MAX_BLOCK, MAX_LISTED_BLOCKS, Place, Result, SectionId, Source,
    VersionId, ensure,
};
use crate::crypto::{opening_public, sha256, signing_public};
use crate::platform;
use crate::record::{BlockList, Keyring, seal};
use crate::store::{Store, Writer};
use crate::tree::{CurrentRow, Pointer, changes};
use crate::verify::{
    Bookmarks, Contents, Head, Line, OpenFile, Reader, Session, Unlock, Warning, open_keyring,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// The accepted save of each section that the service has.
pub type ServiceHeads = BTreeMap<SectionId, Hash>;

/// One save for the service, which accepts it whole or not at all.
#[derive(Clone, Debug)]
pub struct Upload {
    pub section: SectionId,
    pub save: Hash,
    /// The signed block lists of this save.
    pub lists: Vec<Vec<u8>>,
    /// What the service needs with it. Read each one with [`Vault::block`] or [`Pending::block`].
    pub blocks: Vec<Hash>,
    /// Only for the first save of home: the record of the identity, which no save names.
    pub identity_record: Option<Hash>,
}

/// What one section has for the service, in the order of sending.
#[derive(Clone, Debug)]
pub struct Given {
    pub section: SectionId,
    /// Out of date means: take changes first. Not allowed means: renew the section first.
    pub uploads: Result<Vec<Upload>>,
}

/// A change of keys or access that the service must accept before the file has it.
///
/// A drop forgets it. Then nothing has changed, unless the service did accept it.
#[must_use = "send `upload`, then call `Vault::finish`"]
pub struct Pending<T> {
    pub value: T,
    pub upload: Upload,
    found: Rehearsed,
}

impl<T> Pending<T> {
    pub fn block(&self, vault: &Vault, address: Hash) -> Result<Vec<u8>> {
        match self.found.blocks.get(&address) {
            Some(block) => Ok(block.clone()),
            None => vault.block(address),
        }
    }
}

/// A change that is prepared for the service.
pub(super) struct Rehearsal {
    service: ServiceHeads,
    pub found: Option<Rehearsed>,
}

pub(super) struct Rehearsed {
    upload: Upload,
    /// The blocks that the file does not have.
    blocks: BTreeMap<Hash, Vec<u8>>,
    keys: Option<ReadyKeys>,
}

struct ReadyKeys {
    keyring: Keyring,
    /// The value that the file keeps, and the same without the wrap for this device.
    stored_box: Vec<u8>,
    factor_box: Option<Vec<u8>>,
}

/// An item that is in two sections until the service has accepted the copy.
#[derive(Clone)]
pub(super) struct Move {
    pub source: SectionId,
    pub item: Id,
    pub version: VersionId,
    pub destination: SectionId,
    pub moved: Id,
}

/// The items that stay in two sections, and the moves that still wait.
type MovesLeft = (Vec<(SectionId, Id)>, Vec<Move>);

/// What the service has accepted.
pub struct Changes<'a> {
    pub heads: &'a ServiceHeads,
    /// Gives a block of the service. `Missing` says that the service does not have it. Any other
    /// error stops the whole command.
    ///
    /// The file waits meanwhile, so load what is new before the call.
    pub block: &'a dyn Fn(Hash) -> Result<Vec<u8>>,
}

/// What came from the service, section by section. Home is first.
#[derive(Clone, Debug)]
pub struct Taken {
    pub sections: Vec<TakenSection>,
    /// Items whose source changed during the move. They stay in both sections.
    pub in_two_places: Vec<(SectionId, Id)>,
}

#[derive(Clone, Debug)]
pub struct TakenSection {
    pub section: SectionId,
    /// After an error the section stays as it was.
    pub change: Result<SectionChange>,
}

#[derive(Clone, Debug)]
pub struct SectionChange {
    pub draft: DraftFate,
    /// Changed items with more than one version. Someone must choose.
    pub clashes: Vec<Id>,
    /// Items of the last shown save that are not in this one. Only giving up removes them.
    pub gone: Vec<Id>,
    /// Blocks that the service does not have. What needs them is damaged here.
    pub missing: Vec<Hash>,
    pub warnings: Vec<Warning>,
}

/// What became of the unsent saves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftFate {
    None,
    /// The service has accepted all of them.
    Accepted,
    /// They still follow the accepted save.
    Unsent,
    /// They are now one save on the accepted one.
    Joined,
    /// They stay beside the section, see [`Vault::open_refused`]. After not allowed, the section
    /// first needs new keys or an owner who goes back. The next exchange then joins them.
    Refused(Error),
}

enum NewKeys<'a> {
    None,
    Unlock(Unlock<'a>),
    Ready(&'a ReadyKeys),
}

/// Reads the file first, then the service. What it reads from there is in the file afterwards.
struct Incoming<'a> {
    writer: &'a Writer<'a>,
    block: &'a dyn Fn(Hash) -> Result<Vec<u8>>,
}

impl Source for Incoming<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        let here = self.writer.block(address);
        let Err(Error::Missing | Error::Damaged(_)) = here else {
            return here;
        };
        let block = match (self.block)(address) {
            Err(Error::Missing) => return here,
            block => block?,
        };
        let is_it = (1..=MAX_BLOCK).contains(&block.len()) && sha256(&[&block]) == address;
        ensure(
            is_it,
            Error::Damaged(Place::Block(address)),
            "another block",
        )?;
        self.writer.add_block(&block)?;
        Ok(block)
    }

    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>> {
        self.writer.head(name)
    }
}

impl Vault {
    /// From now on a save is a draft until the service accepts it. A file with unsent saves, or
    /// of an identity with devices, already works this way.
    pub fn use_service(&mut self) {
        self.syncs = true;
    }

    /// Reads a stored block for the service. A block holds no open secret.
    pub fn block(&self, address: Hash) -> Result<Vec<u8>> {
        self.store.read(|view| view.block(address))
    }

    /// What the service does not have yet. Send home first, and all saves in this order.
    ///
    /// Nothing counts as accepted before [`Vault::accepted`].
    pub fn give(&mut self, service: &ServiceHeads) -> Result<Vec<Given>> {
        let home = self.home();
        let others = self.sections()?.into_iter().map(|one| one.section);
        let others = others.filter(|section| *section != home);
        let all: Vec<_> = std::iter::once(home).chain(others).collect();
        let mut given = Vec::new();
        for section in all {
            let uploads = self.load(section).and_then(|open| {
                self.look(|view, file| {
                    let reader = Reader::new(view);
                    let from = service.get(&section).copied();
                    let uploads = uploads(&reader, file, &open.line, from)?;
                    let can_go = uploads.is_empty() || !open.has(Warning::NotRenewed);
                    ensure(can_go, Error::NotAllowed, "not renewed")?;
                    Ok(uploads)
                })
            });
            match uploads {
                Err(Error::Storage) => return Err(Error::Storage),
                // A section that was lost here can still come from the service.
                Err(Error::Missing) if service.contains_key(&section) => {}
                Ok(uploads) if uploads.is_empty() => {}
                uploads => given.push(Given { section, uploads }),
            }
        }
        Ok(given)
    }

    /// Notes that the service has accepted this save.
    pub fn accepted(&mut self, upload: &Upload) -> Result<Done<Taken>> {
        let heads = ServiceHeads::from([(upload.section, upload.save)]);
        let changes = Changes {
            heads: &heads,
            block: &|_| Err(Error::Missing),
        };
        self.receive(&changes, NewKeys::None, Some(upload.section))
    }

    /// Runs one command that changes keys or access, without a change of the file.
    ///
    /// The command sees only accepted saves. In it, call exactly one such command of this vault:
    /// `vault.prepare(&heads, |vault| vault.renew(section))`.
    pub fn prepare<T>(
        &mut self,
        service: &ServiceHeads,
        command: impl FnOnce(&mut Self) -> Result<Done<T>>,
    ) -> Result<Pending<T>> {
        let accepted = self.sections.iter().map(|(section, open)| {
            let open = open.without_draft()?;
            Ok((*section, Arc::new(open)))
        });
        let accepted = accepted.collect::<Result<_>>()?;
        let sections = std::mem::replace(&mut self.sections, accepted);
        let (session, ways_in) = (self.session.clone(), self.ways_in);
        let factor_box = self.factor_box.clone();
        self.rehearsal = Some(Rehearsal {
            service: service.clone(),
            found: None,
        });
        let done = command(self);
        let found = self.rehearsal.take().and_then(|rehearsal| rehearsal.found);
        (self.sections, self.session) = (sections, session);
        (self.ways_in, self.factor_box) = (ways_in, factor_box);
        let value = done?.value;
        let found = found.ok_or(Error::InvalidInput)?;
        Ok(Pending {
            value,
            upload: found.upload.clone(),
            found,
        })
    }

    /// Writes a prepared change that the service has accepted. Unsent edits are joined with it.
    ///
    /// `changes` are all accepted saves, asked for after the acceptance. A section can have a save
    /// from just before a key change, and later nobody can tell such a save from a forged one.
    pub fn finish<T>(
        &mut self,
        pending: &Pending<T>,
        changes: &Changes<'_>,
    ) -> Result<Done<Taken>> {
        let (upload, found) = (&pending.upload, &pending.found);
        let mut heads = changes.heads.clone();
        heads.entry(upload.section).or_insert(upload.save);
        let block = |address| match found.blocks.get(&address) {
            Some(block) => Ok(block.clone()),
            None => (changes.block)(address),
        };
        let changes = Changes {
            heads: &heads,
            block: &block,
        };
        let keys = found.keys.as_ref().map_or(NewKeys::None, NewKeys::Ready);
        self.receive(&changes, keys, Some(upload.section))
    }

    /// Takes the accepted saves and joins unsent edits with them. Give the heads of all sections,
    /// because a part can leave a section behind after a key change.
    ///
    /// If another device changed the keys, this gives locked. Then call it again with the new
    /// factors or code. Not allowed means that the other device removed this one. After a code,
    /// the file has no factors until the next change of keys.
    pub fn take(
        &mut self,
        changes: &Changes<'_>,
        unlock: Option<Unlock<'_>>,
    ) -> Result<Done<Taken>> {
        let keys = unlock.map_or(NewKeys::None, NewKeys::Unlock);
        self.receive(changes, keys, None)
    }

    fn receive(
        &mut self,
        changes: &Changes<'_>,
        keys: NewKeys<'_>,
        own: Option<SectionId>,
    ) -> Result<Done<Taken>> {
        let (session, before, moves) = (&self.session, &self.sections, &self.moves);
        let (taken, after, moves, ways_in) = self.store.save(|writer| {
            writer.expect_head(HeadName::Identity, Some(session.address.bytes()))?;
            let source = Incoming {
                writer,
                block: changes.block,
            };
            let reader = Reader::new(&source);
            let order = Order::Service;
            let session = Session::clone(session);
            let mut change = Change::new(writer, &reader, session, before, order);
            let taken = change.take_all(changes.heads, keys, own)?;
            let (in_two_places, moves) = change.finish_moves(moves)?;
            let taken = Taken {
                sections: taken,
                in_two_places,
            };
            let ways_in = change.file().ways_in();
            Ok((taken, change.finish(), moves, ways_in))
        })?;
        self.adopt(after);
        self.moves = moves;
        self.ways_in = WaysIn {
            factors: ways_in.0,
            code: ways_in.1,
        };
        self.syncs = true;
        Ok(self.done(taken))
    }

    /// Makes the file of a new device, or of a lost one, from what the service has accepted.
    ///
    /// `identity_record` is any record of the identity that the caller trusts: the one that
    /// [`NewDevice::identity_record`](super::NewDevice::identity_record) gives, or for a recovery
    /// code the one that the service found. A failure leaves no file.
    pub fn download(
        path: &Path,
        identity_record: Hash,
        changes: &Changes<'_>,
        unlock: Unlock<'_>,
    ) -> Result<Done<(Self, Taken)>> {
        let path = platform::local_path(path)?;
        platform::create_new(&path)?;
        let (none, no_keys) = (BTreeMap::new(), NewKeys::None);
        let write = || {
            Store::create(&path, |writer| {
                let source = Incoming {
                    writer,
                    block: changes.block,
                };
                let reader = Reader::new(&source);
                let found = first_session(&reader, writer, changes.heads, identity_record, unlock)?;
                let (session, factor_box) = found;
                let mut change = Change::new(writer, &reader, session, &none, Order::Service);
                change.factor_box = factor_box;
                let sections = change.take_all(changes.heads, no_keys, None)?;
                let ways_in = change.file().ways_in();
                let taken = Taken {
                    sections,
                    in_two_places: Vec::new(),
                };
                Ok((taken, change.session.clone(), change.finish(), ways_in))
            })
        };
        let (store, (taken, session, after, ways_in)) = write().inspect_err(|_| {
            let _ = platform::remove_file(&path);
        })?;
        let mut vault = Self {
            store,
            session: Arc::new(session),
            sections: BTreeMap::new(),
            ways_in: WaysIn {
                factors: ways_in.0,
                code: ways_in.1,
            },
            factor_box: None,
            syncs: true,
            moves: Vec::new(),
            rehearsal: None,
        };
        vault.adopt(after);
        let remember = vault.remembered();
        Ok(Done {
            value: (vault, taken),
            remember,
        })
    }

    /// Opens the unsent saves that could not be joined, only for reading.
    pub fn open_refused(&mut self, section: SectionId) -> Result<Section> {
        let open = self.load(section)?;
        let refused = open.refused.as_ref().ok_or(Error::Missing)?;
        refused.as_ref().map_err(|error| *error)?;
        Ok(Section(section, Part::Refused))
    }

    /// Forgets a refused draft. The edits are what the person keeps from it, and can be empty.
    /// They can name files of the draft.
    pub fn settle_refused(
        &mut self,
        section: SectionId,
        edits: Vec<Edit<'_>>,
    ) -> Result<Done<Vec<(Id, VersionId)>>> {
        self.change(|change| {
            let open = change.seen(section)?;
            ensure(open.refused.is_some(), Error::Missing, "no refused draft")?;
            change.drop_draft(&open)?;
            if edits.is_empty() {
                return Ok(Vec::new());
            }
            change.save_edits(section, edits)
        })
    }
}

/// What the service needs to have all saves of this line.
fn uploads(
    reader: &Reader<'_>,
    file: &OpenFile<'_>,
    line: &Line,
    from: Option<Hash>,
) -> Result<Vec<Upload>> {
    let head = line.head()?;
    let ring = file.holder(head)?;
    let Some(from) = from else {
        // Earlier saves can be without their content, so the whole chain goes with the newest one.
        let blocks = reader.line_blocks(line, &[&ring], head.retention_point())?;
        let upload = upload(
            reader,
            file,
            line.section,
            None,
            head,
            blocks,
            BTreeSet::new(),
        )?;
        return Ok(vec![upload]);
    };
    let from = line.revision_of(from);
    ensure(
        from.is_some(),
        Error::OutOfDate,
        "the service has later saves",
    )?;
    let from = line.at(from.unwrap_or(0)).ok_or(Error::Missing)?;
    let mut before = from;
    let later = line.saves().iter();
    let mut all = Vec::new();
    for save in later.filter(|save| save.save.revision > from.save.revision) {
        let ring = file.holder(save)?;
        let added = reader.new_blocks(Some(before), save, &ring, &mut Err)?;
        let dropped = if save.save.is_check {
            dropped(reader, line, before, save, &ring)?
        } else {
            BTreeSet::new()
        };
        let section = line.section;
        all.push(upload(
            reader,
            file,
            section,
            Some(before),
            save,
            added,
            dropped,
        )?);
        before = save;
    }
    Ok(all)
}

/// What the section needed before this check and does not need after it.
fn dropped(
    reader: &Reader<'_>,
    line: &Line,
    before: &Arc<Head>,
    check: &Arc<Head>,
    ring: &Keyring,
) -> Result<BTreeSet<Hash>> {
    let line = line.until(check.save.revision);
    let earlier = reader.content_blocks(&line, &[ring], before.retention_point());
    let mut gone = match earlier {
        Ok(blocks) => blocks,
        // Damage can hide a file, so then nothing goes.
        Err(Error::Storage) => return Err(Error::Storage),
        Err(_) => return Ok(BTreeSet::new()),
    };
    for block in reader.content_blocks(&line, &[ring], check.retention_point())? {
        gone.remove(&block);
    }
    Ok(gone)
}

fn upload(
    reader: &Reader<'_>,
    file: &OpenFile<'_>,
    section: SectionId,
    before: Option<&Arc<Head>>,
    save: &Arc<Head>,
    added: BTreeSet<Hash>,
    dropped: BTreeSet<Hash>,
) -> Result<Upload> {
    let keyring = &file.keyring;
    let mut pairs = std::iter::once(&keyring.current).chain(&keyring.earlier);
    let signer = pairs.find(|pair| signing_public(&pair.signing) == save.signer);
    ensure(
        signer.is_some(),
        Error::NotAllowed,
        "save of another person",
    )?;
    let signer = &signer.ok_or(Error::NotAllowed)?.signing;
    let names: Vec<_> = (added.iter().map(|block| (false, *block)))
        .chain(dropped.iter().map(|block| (true, *block)))
        .collect();
    let mut parts: Vec<_> = names.chunks(MAX_LISTED_BLOCKS).collect();
    if parts.is_empty() {
        parts.push(&[]);
    }
    let count = parts.len() as u64;
    let list = |(part, names): (u64, &[(bool, Hash)])| {
        let side = |is_dropped| {
            let names = names.iter().filter(|name| name.0 == is_dropped);
            names.map(|name| name.1).collect()
        };
        let list = BlockList {
            section,
            save: save.address,
            part,
            parts: count,
            added: side(false),
            dropped: side(true),
        };
        seal(signer, &list)
    };
    let lists = (1..).zip(parts).map(list).collect::<Result<_>>()?;
    let is_home = section == file.home().section;
    let named = save.access.identity;
    let is_new = before.is_none_or(|before| before.access.identity != named);
    let mut blocks = added;
    let record = match before {
        None => named.or(Some(file.address)),
        Some(_) => named,
    };
    if let Some(record) = record.filter(|_| is_home && is_new) {
        blocks.extend(reader.identity_blocks(record)?);
        let record = reader.identity_record(record)?;
        blocks.insert(record.body.recovery_box);
        blocks.extend(record.body.devices.iter().map(|device| device.delivery));
    }
    Ok(Upload {
        section,
        save: save.address,
        lists,
        blocks: blocks.into_iter().collect(),
        identity_record: record.filter(|_| is_home && named.is_none() && before.is_none()),
    })
}

/// The keys and records of an identity that has no file here.
fn first_session(
    reader: &Reader<'_>,
    writer: &Writer<'_>,
    heads: &ServiceHeads,
    known: Hash,
    unlock: Unlock<'_>,
) -> Result<(Session, Option<Vec<u8>>)> {
    let home = reader.identity(known)?.body.home;
    let newest = heads.get(&home.section).ok_or(Error::Missing)?;
    let line = reader.line(home.vault, home.section, *newest)?;
    let access = &line.head()?.access;
    // Home names every record after the first one.
    let address = match access.identity {
        Some(named) => named,
        None => *reader.identity_chain(known)?.last().ok_or(Error::Missing)?,
    };
    let continues = reader.identity_continues(address, known)?;
    ensure(continues, Error::DoesNotMatchLastSeen, "record after home")?;
    let record = reader.identity(address)?;
    let (keyring, stored_box, factor_box) = new_keys(reader, &record.body, unlock)?;
    let owner = access.owner.address;
    let mut session = Session::first(&keyring, record.body.clone(), owner);
    session.address = address;
    let set = |name, value: Vec<u8>| writer.set_head(name, None, Some(value));
    set(HeadName::Identity, address.0.to_vec())?;
    set(HeadName::Owner(home.vault), owner.0.to_vec())?;
    if let Some(stored_box) = stored_box {
        set(HeadName::UnlockBox, stored_box)?;
    }
    take_boxes(reader, &record.body)?;
    Ok((session, factor_box))
}

type FoundKeys = (Keyring, Option<Vec<u8>>, Option<Vec<u8>>);

/// Opens the keyring of a received record. It gives also what the file keeps as unlock box, and
/// that box without the wrap for this device.
fn new_keys(
    reader: &Reader<'_>,
    record: &crate::record::IdentityRecord,
    unlock: Unlock<'_>,
) -> Result<FoundKeys> {
    let delivery = match &unlock {
        Unlock::Device(key, _) => {
            let public = opening_public(key);
            let entry = record.devices.iter().find(|one| one.public == public);
            ensure(entry.is_some(), Error::NotAllowed, "device removed")?;
            let entry = entry.ok_or(Error::NotAllowed)?;
            Some(reader.source.block(entry.delivery)?)
        }
        Unlock::Factors(_) | Unlock::Code(_) => None,
    };
    let stored = || delivery.clone().ok_or(Error::Locked);
    let (keyring, factor_box) = open_keyring(reader, record, unlock, &stored)?;
    Ok((keyring, delivery, factor_box))
}

/// Brings the boxes of a record into the file. One that is missing closes only its way in.
fn take_boxes(reader: &Reader<'_>, record: &crate::record::IdentityRecord) -> Result<()> {
    let deliveries = record.devices.iter().map(|device| device.delivery);
    for block in deliveries.chain([record.recovery_box]) {
        match reader.source.block(block) {
            Ok(_) | Err(Error::Missing | Error::Damaged(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// True for an error that says something about one section and not about the whole work.
fn is_local(error: Error) -> bool {
    !matches!(error, Error::Storage | Error::Busy | Error::MaybeSaved)
}

/// Notes each missing block. Other damage shows when someone opens it.
fn note_missing(missing: &mut Vec<Hash>, error: Error) -> Result<()> {
    if let Error::Damaged(Place::Block(block)) = error {
        missing.push(block);
    }
    if is_local(error) { Ok(()) } else { Err(error) }
}

impl Change<'_> {
    /// Collects what the service needs for the one save of this change.
    pub(super) fn rehearsed(&self, wanted: &Rehearsal) -> Result<Rehearsed> {
        let is_new = |(section, open): &(&SectionId, &Arc<Open>)| {
            let before = self.before.get(*section);
            before.is_none_or(|before| before.newest != open.newest)
        };
        let after = self.after.iter();
        let after = after.filter_map(|(section, open)| Some((section, open.as_ref()?)));
        let changed: Vec<_> = after.filter(is_new).collect();
        let [(section, open)] = changed.as_slice() else {
            return Err(Error::InvalidInput);
        };
        let from = wanted.service.get(*section).copied();
        let uploads = uploads(self.reader, &self.file(), &open.line, from)?;
        let only = <[Upload; 1]>::try_from(uploads);
        ensure(only.is_ok(), Error::OutOfDate, "send earlier saves first")?;
        let [upload] = only.map_err(|_| Error::OutOfDate)?;
        let added = self.writer.added();
        let blocks = upload.blocks.iter().filter(|block| added.contains(block));
        let blocks = blocks.map(|block| Ok((*block, self.writer.block(*block)?)));
        let blocks = blocks.collect::<Result<_>>()?;
        let stored = self.writer.head(HeadName::Identity)?;
        let has_new_keys = self.factor_box.is_some() && stored.is_some();
        let keys = has_new_keys.then(|| -> Result<_> {
            Ok(ReadyKeys {
                keyring: self.session.keyring.clone(),
                stored_box: self
                    .writer
                    .head(HeadName::UnlockBox)?
                    .ok_or(Error::Missing)?,
                factor_box: self.factor_box.clone(),
            })
        });
        Ok(Rehearsed {
            upload,
            blocks,
            keys: keys.transpose()?,
        })
    }

    /// Takes home first, because it decides which identity and owner record count. `own` is the
    /// section of a save that this device made.
    fn take_all(
        &mut self,
        heads: &ServiceHeads,
        keys: NewKeys<'_>,
        own: Option<SectionId>,
    ) -> Result<Vec<TakenSection>> {
        let home = self.session.home().section;
        let mut taken = Vec::new();
        let mut has_new_owner = self.before.is_empty();
        if let Some(newest) = heads.get(&home) {
            let (before, line) = self.received(home, *newest)?;
            has_new_owner |= self.adopt_identity(line.head()?, keys)?;
            let owner = self.file().owner(line.vault)?.address;
            let named = line.head()?.access.owner.address;
            ensure(named == owner, Error::OutOfDate, "owner change pending")?;
            let change = self.take_section(before, line, *newest, own == Some(home))?;
            if let Some(Some(open)) = self.after.get(&home)
                && let Ok(contents) = self.contents(&open.shown)
            {
                self.session.bookmarks = Bookmarks::of(&contents);
            }
            taken.push(TakenSection {
                section: home,
                change: Ok(change),
            });
        }
        for (section, newest) in heads.iter().filter(|(section, _)| **section != home) {
            let is_here = self.writer.head(HeadName::Section(*section))?.is_some();
            if !is_here && self.file().is_given_up(section) {
                continue;
            }
            let names = [HeadName::Section(*section), HeadName::Draft(*section)];
            let heads = [self.writer.head(names[0])?, self.writer.head(names[1])?];
            let point = self.session.points.get(section).copied();
            let change =
                self.take_beside_home(*section, *newest, has_new_owner, own == Some(*section));
            if change.is_err() {
                for (name, value) in names.into_iter().zip(heads) {
                    self.writer.set_head(name, self.writer.head(name)?, value)?;
                }
                match point {
                    Some(point) => self.session.points.insert(*section, point),
                    None => self.session.points.remove(section),
                };
            }
            if let Err(error) = change.as_ref().map(|_| ()).map_err(|error| *error)
                && !is_local(error)
            {
                return Err(error);
            }
            taken.push(TakenSection {
                section: *section,
                change,
            });
        }
        // What a section may do depends on the records and bookmarks that came with home.
        let open = self.before.keys().chain(self.after.keys());
        for section in open.copied().collect::<BTreeSet<_>>() {
            let is_done = |one: &TakenSection| one.section == section && one.change.is_ok();
            if !taken.iter().any(is_done)
                && let Ok(open) = self.look(section)
            {
                self.note(section, Some(open));
            }
        }
        Ok(taken)
    }

    fn take_beside_home(
        &mut self,
        section: SectionId,
        newest: Hash,
        has_new_owner: bool,
        is_own: bool,
    ) -> Result<SectionChange> {
        let (before, line) = self.received(section, newest)?;
        let named = line.head()?.access.owner.address;
        let owner = self.file().owner(line.vault)?;
        let is_known = before.as_ref().is_some_and(|open| open.newest == newest);
        // The service refuses old keys after a key change, so only what came before it can still
        // name the old record.
        let is_current =
            named == owner.address || (owner.follows(named) && (has_new_owner || is_known));
        ensure(is_current, Error::OutOfDate, "section not renewed")?;
        self.take_section(before, line, newest, is_own)
    }

    /// Checks the order and the signatures of received saves. It gives the state before them, and
    /// the line of accepted saves with them.
    fn received(&self, section: SectionId, newest: Hash) -> Result<(Option<Arc<Open>>, Line)> {
        let stored = stored_hash(&**self.writer, HeadName::Section(section))?;
        let Some(stored) = stored else {
            let line = self
                .reader
                .line(self.session.home().vault, section, newest)?;
            if let Some(point) = self.session.points.get(&section) {
                ensure(
                    line.has(point),
                    Error::DoesNotMatchLastSeen,
                    "does not match last seen",
                )?;
            }
            return Ok((None, line));
        };
        let before = match self.before.get(&section) {
            Some(open) if open.newest == stored => self.seen(section)?,
            _ => {
                // A bookmark that came with home can name a save that is only on its way here.
                let mut session = self.session.clone();
                session.bookmarks.by_section.remove(&section);
                let file = OpenFile::resume(self.reader, Arc::new(session));
                Arc::new(Open::of(&**self.writer, &file, section)?)
            }
        };
        let accepted = before.without_draft()?.line;
        let head = accepted.head()?;
        if newest == stored {
            return Ok((Some(before), accepted));
        }
        let is_older = accepted.revision_of(newest).is_some();
        ensure(!is_older, Error::OlderThanLastSeen, "older than last seen")?;
        let chain = self.reader.save_chain(newest)?;
        let continues = chain.contains(&stored) && chain.contains(&head.address);
        ensure(
            continues,
            Error::DoesNotMatchLastSeen,
            "does not match last seen",
        )?;
        let line = self.reader.successors(&accepted, newest)?;
        Ok((Some(before), line))
    }

    /// Takes over the identity record that this save of home names. True if the keys are new.
    fn adopt_identity(&mut self, home: &Arc<Head>, keys: NewKeys<'_>) -> Result<bool> {
        let (writer, reader) = (self.writer, self.reader);
        let Some(address) = home.access.identity else {
            return Ok(false);
        };
        if address == self.session.address {
            return Ok(false);
        }
        let continues = reader.identity_continues(address, self.session.address)?;
        ensure(
            continues,
            Error::DoesNotMatchLastSeen,
            "identity does not match last seen",
        )?;
        let identity = reader.identity(address)?;
        let keeps_keys = identity.body.keyring == self.session.identity.body.keyring;
        let found = match keys {
            NewKeys::Ready(ready) => {
                identity.body.check_keyring(&ready.keyring)?;
                let stored = Some(ready.stored_box.clone());
                Some((ready.keyring.clone(), stored, ready.factor_box.clone()))
            }
            _ if keeps_keys => None,
            NewKeys::Unlock(unlock) => Some(new_keys(reader, &identity.body, unlock)?),
            NewKeys::None => {
                ensure(false, Error::Locked, "new keys")?;
                None
            }
        };
        let vault = home.access.owner.vault;
        let (known, owner) = (self.file().owner(vault)?.address, home.access.owner.address);
        ensure(
            home.access.owner.follows(known),
            Error::DoesNotMatchLastSeen,
            "owner does not match last seen",
        )?;
        self.note_sections()?;
        let set = |name, value| writer.set_head(name, writer.head(name)?, value);
        set(HeadName::Identity, Some(address.0.to_vec()))?;
        set(HeadName::Owner(vault), Some(owner.0.to_vec()))?;
        if let Some((keyring, stored_box, factor_box)) = found {
            set(HeadName::UnlockBox, stored_box)?;
            self.session.keyring = keyring;
            self.factor_box = factor_box;
        }
        self.remove_earlier_boxes(address)?;
        take_boxes(reader, &identity.body)?;
        self.session.address = address;
        self.session.identity = identity;
        self.session.owners.insert(vault, owner);
        Ok(owner != known)
    }

    /// Takes over received saves with their blocks. Then it settles the unsent ones.
    fn take_section(
        &mut self,
        before: Option<Arc<Open>>,
        line: Line,
        newest: Hash,
        is_own: bool,
    ) -> Result<SectionChange> {
        let (section, head) = (line.section, line.head()?.clone());
        let old = before.as_ref().map(|open| open.accepted()).transpose()?;
        let old_revision = old.map_or(0, |old| old.save.revision);
        let mut missing = Vec::new();
        if old.is_none_or(|old| old.address != head.address) {
            missing = self.take_blocks(old, &line)?;
        }
        let name = HeadName::Section(section);
        let stored = self.writer.head(name)?;
        self.writer
            .set_head(name, stored, Some(newest.0.to_vec()))?;
        self.session.note(head.point());

        let name = HeadName::Draft(section);
        let draft = stored_hash(&**self.writer, name)?;
        let all_sent = draft.filter(|draft| line.revision_of(*draft).is_some());
        if let Some(sent) = all_sent {
            self.writer.set_head(name, Some(sent.0.to_vec()), None)?;
        }
        let mut open = self.look(section)?;
        let fate = match draft {
            None => DraftFate::None,
            Some(_) if all_sent.is_some() => DraftFate::Accepted,
            Some(_) if open.refused.is_none() => DraftFate::Unsent,
            Some(draft) => match self.join_draft(&open, draft) {
                Ok(()) => DraftFate::Joined,
                Err(error) if is_local(error) => DraftFate::Refused(error),
                Err(error) => return Err(error),
            },
        };
        match self.after.get(&section) {
            Some(Some(joined)) if fate == DraftFate::Joined => open = Open::clone(joined),
            _ => self.note(section, Some(open.clone())),
        }
        // A draft that was accepted in part still follows the accepted save.
        let is_mine = is_own || matches!(fate, DraftFate::Accepted | DraftFate::Unsent);
        // If the reply to the first save was lost, home still does not know the section.
        let is_known = old.is_some_and(|old| old.address == head.address);
        let new = line.saves().iter();
        let mut new = new.filter(|save| save.save.revision > old_revision);
        if is_mine || is_known {
            self.confirm_accepted(section, new.any(|save| save.save.is_check))?;
        }
        let before = match (before, fate) {
            // The items of a refused draft are still in it.
            (Some(before), DraftFate::Refused(_)) => Some(before.without_draft()?.shown),
            (before, _) => before.map(|before| before.shown.clone()),
        };
        let (clashes, gone) = self.difference(before.as_ref(), &open.shown);
        let warnings = self.after.get(&section).and_then(Option::as_ref);
        Ok(SectionChange {
            draft: fate,
            clashes,
            gone,
            missing,
            warnings: warnings.map_or(open.warnings, |open| open.warnings.clone()),
        })
    }

    /// Brings every block that the kept saves need into the file. It returns those that the
    /// service does not have.
    fn take_blocks(&self, old: Option<&Arc<Head>>, line: &Line) -> Result<Vec<Hash>> {
        let first = line.head()?.retention_point();
        let (mut before, mut missing) = (old, Vec::new());
        let old_revision = old.map_or(0, |old| old.save.revision);
        let kept = line.saves().iter();
        for save in kept.filter(|save| save.save.revision >= first.max(old_revision)) {
            if Some(save.address) == old.map(|old| old.address) {
                continue;
            }
            let ring = self.file().holder(save)?;
            let mut faults = Vec::new();
            let blocks = self.reader.new_blocks(before, save, &ring, &mut |error| {
                faults.push(error);
                if is_local(error) { Ok(()) } else { Err(error) }
            })?;
            for error in faults {
                note_missing(&mut missing, error)?;
            }
            for block in blocks {
                match self.reader.source.block(block) {
                    Ok(_) => {}
                    Err(error) if is_local(error) => missing.push(block),
                    Err(error) => return Err(error),
                }
            }
            before = Some(save);
        }
        missing.sort();
        missing.dedup();
        Ok(missing)
    }

    /// The changed items that clash now, and the items that are gone. It is empty if one side
    /// does not open.
    fn difference(&self, old: Option<&Arc<Head>>, new: &Arc<Head>) -> (Vec<Id>, Vec<Id>) {
        let rows = || {
            let new = self.contents(new)?;
            let old = old.map(|old| self.contents(old)).transpose()?;
            let roots = |contents: &Contents<'_>| -> Roots { contents.roots() };
            let open_old =
                |kind, pointer: &Pointer| old.as_ref().ok_or(Error::Missing)?.object(kind, pointer);
            let open_new = |kind, pointer: &Pointer| new.object(kind, pointer);
            let before = old.as_ref().map(roots).unwrap_or_default();
            changes::<CurrentRow>(&before.0, &new.roots().0, &open_old, &open_new)
        };
        let rows = rows().unwrap_or_default();
        let has_clash = |row: &&CurrentRow| row.is_clash() && !row.is_deleted();
        let clashes = rows.iter().filter_map(|(_, after)| after.as_ref());
        let clashes = clashes.filter(has_clash).map(|row| row.item).collect();
        let gone = rows.iter().filter(|(_, after)| after.is_none());
        let gone = gone.filter_map(|(before, _)| Some(before.as_ref()?.item));
        (clashes, gone.collect())
    }

    /// Deletes the source of each move whose destination is accepted. It returns the items whose
    /// source changed meanwhile, and the moves that still wait.
    fn finish_moves(&mut self, moves: &[Move]) -> Result<MovesLeft> {
        let (mut in_two_places, mut waiting) = (Vec::new(), Vec::new());
        for one in moves {
            let has_arrived = self.seen(one.destination).and_then(|open| {
                let contents = self.contents(open.accepted()?)?;
                Ok(contents.row(&one.moved)?.is_some())
            });
            match has_arrived {
                Ok(true) => {}
                Err(error) if !is_local(error) => return Err(error),
                _ => {
                    waiting.push(one.clone());
                    continue;
                }
            }
            if !self.before.contains_key(&one.source)
                && !self.after.contains_key(&one.source)
                && let Ok(open) = self.look(one.source)
            {
                self.note(one.source, Some(open));
            }
            let deletion = super::change::ItemChange {
                item: one.item,
                reviewed: Some(&[one.version]),
                content: None,
            };
            match self.save_items(one.source, vec![deletion]) {
                Ok(_) => {}
                Err(error) if is_local(error) => in_two_places.push((one.source, one.item)),
                Err(error) => return Err(error),
            }
        }
        Ok((in_two_places, waiting))
    }
}
