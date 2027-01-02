//! Changes to and from an ordering service. The app carries the bytes.
//!
//! The file names the last accepted save of each section, and beside it the last unsent one.
//! [`Vault::give`] says what to send and [`Vault::accepted`] notes what the service accepted.
//! [`Vault::take`] takes what other devices saved and joins the unsent edits with it.
use super::change::{Change, Order};
use super::{Done, Edit, Fetch, Open, Part, Section, Vault, WaysIn, stored_hash};
use crate::contract::{
    CountVotes, Error, Hash, HeadName, Id, IdentityId, MAX_BLOCK, MAX_LISTED_BLOCKS, Place, Result,
    SectionId, Source, VaultId, VersionId, ensure,
};
use crate::crypto::{Key, opening_public, sha256, signing_public};
use crate::item::Bookmark;
use crate::platform;
use crate::record::{BlockList, Keyring, seal};
use crate::store::{Store, Writer};
use crate::tree::{CurrentRow, Pointer, changes};
use crate::verify::{
    Bookmarks, Contents, Head, Line, OpenFile, Reader, Session, Unlock, Warning, is_at,
    open_keyring, organization_keyring,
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
    /// Only for a new owner record: the accepted save of each other section. The service
    /// refuses the change if it has another one, because nobody takes that one afterwards.
    pub sections: Option<ServiceHeads>,
    /// The votes for each new owner record of an organization, by the address of the record. They
    /// are beside the blocks, because no address proves them.
    pub votes: Vec<(Hash, Vec<u8>)>,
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
    pub service: ServiceHeads,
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
    pub block: Fetch<'a>,
    /// Gives the votes for an owner record of an organization.
    pub votes: Fetch<'a>,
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
    /// Blocks that the service does not have. What needs them is damaged here. The next take asks
    /// for them again.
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
    block: Fetch<'a>,
    votes: Fetch<'a>,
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

    /// No address proves votes, so only those that count come into the file.
    fn has_votes(&self, record: Hash, enough: &CountVotes<'_>) -> Result<bool> {
        let name = HeadName::Votes(record);
        let stored = self.writer.head(name)?;
        let known = stored.clone().unwrap_or_default();
        if enough(&[&known])?.is_some() {
            return Ok(true);
        }
        let more = match (self.votes)(record) {
            Err(Error::Missing) => return Ok(false),
            more => more?,
        };
        ensure(more.len() <= MAX_BLOCK, Error::TooLarge, "votes")?;
        let all = enough(&[&known, &more])?;
        let is_enough = all.is_some();
        if is_enough {
            self.writer.set_head(name, stored, all)?;
        }
        Ok(is_enough)
    }
}

impl Vault {
    /// From now on a save is a draft until the service accepts it. The file does not note this,
    /// so unlock it with [`AcceptedBy::Service`](super::AcceptedBy::Service) from now on.
    pub fn use_service(&mut self) {
        self.syncs = true;
    }

    /// Makes unsent edits of the saves that this file accepted alone, and lists their sections.
    /// Then take the changes, which joins them.
    ///
    /// Use it after does not match last seen, if this file was unlocked without the service. Ask
    /// the person first, because a dishonest service gives the same error. Put `remember` in
    /// place of the stored value. A join would keep the later points.
    pub fn draft_again(&mut self, changes: &Changes<'_>) -> Result<Done<Vec<SectionId>>> {
        let drafts = self.exchange(changes.block, changes.votes, |change| {
            change.draft_again(changes.heads)
        })?;
        self.syncs = true;
        Ok(self.done(drafts))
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
        // A vault of an organization starts at the service with its first section.
        let mut others = self.sections()?;
        others.sort_by_key(|one| !one.is_first_section);
        let others = others.into_iter().map(|one| one.section);
        let others = others.filter(|section| *section != home);
        let all: Vec<_> = std::iter::once(home).chain(others).collect();
        let mut given = Vec::new();
        for section in all {
            // A section that is not here can still come from the service.
            let is_here = self.look(|view, _| view.head(HeadName::Section(section)))?;
            if is_here.is_none() && service.contains_key(&section) {
                continue;
            }
            let uploads = self.load(section).and_then(|open| {
                self.look(|view, file| {
                    let reader = Reader::new(view);
                    let uploads = uploads(&reader, file, &open.line, service)?;
                    let can_go = uploads.is_empty() || !open.has(Warning::NotRenewed);
                    ensure(can_go, Error::NotAllowed, "not renewed")?;
                    Ok(uploads)
                })
            });
            match uploads {
                Err(Error::Storage) => return Err(Error::Storage),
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
            votes: &|_| Err(Error::Missing),
        };
        self.receive(&changes, NewKeys::None, Some(upload), None)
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
    /// `changes` are the accepted saves, asked for after the acceptance. Out of date means that
    /// they do not have this change. Then nothing is written. Keep `pending` and ask again.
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
        let votes = |record| match upload.votes.iter().find(|one| one.0 == record) {
            Some((_, votes)) => Ok(votes.clone()),
            None => (changes.votes)(record),
        };
        let changes = Changes {
            heads: &heads,
            block: &block,
            votes: &votes,
        };
        let keys = found.keys.as_ref().map_or(NewKeys::None, NewKeys::Ready);
        self.receive(&changes, keys, Some(upload), None)
    }

    /// Takes the accepted saves and joins unsent edits with them. It asks for everything that a
    /// kept save needs and the file lacks. The first take of a section after an unlock opens all
    /// its kept values for that.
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
        self.receive(changes, keys, None, None)
    }

    /// Takes a section that is not renewed and whose bookmark in the first section is false or
    /// gone. Without one, nobody can tell a last save from a later one under the old keys.
    ///
    /// Use it only for a section that gives out of date although everything else was taken, and
    /// after the person agreed. Then show who signed the last saves, see [`Vault::kept_saves`],
    /// before [`Vault::renew`] or [`Vault::go_back`].
    pub fn take_unconfirmed(
        &mut self,
        section: SectionId,
        changes: &Changes<'_>,
    ) -> Result<Done<Taken>> {
        self.receive(changes, NewKeys::None, None, Some(section))
    }

    /// Who wrote the bookmark of a section in the first section of its organization. `None` if
    /// that save is not kept any more.
    pub fn bookmark_signer(&self, section: SectionId) -> Result<Option<IdentityId>> {
        self.look(|_, file| file.bookmark_signer(section))
    }

    fn receive(
        &mut self,
        changes: &Changes<'_>,
        keys: NewKeys<'_>,
        own: Option<&Upload>,
        unconfirmed: Option<SectionId>,
    ) -> Result<Done<Taken>> {
        let moves = self.moves.clone();
        let (taken, moves, ways_in) = self.exchange(changes.block, changes.votes, |change| {
            change.unconfirmed = unconfirmed;
            let sections = change.take_all(changes.heads, keys, own)?;
            let (in_two_places, moves) = change.finish_moves(&moves)?;
            let taken = Taken {
                sections,
                in_two_places,
            };
            Ok((taken, moves, change.file().ways_in()))
        })?;
        self.moves = moves;
        self.ways_in = WaysIn {
            factors: ways_in.0,
            code: ways_in.1,
        };
        self.syncs = true;
        Ok(self.done(taken))
    }

    /// Makes one change with blocks from elsewhere for what the file lacks.
    pub(super) fn exchange<T>(
        &mut self,
        block: Fetch<'_>,
        votes: Fetch<'_>,
        work: impl FnOnce(&mut Change<'_>) -> Result<T>,
    ) -> Result<T> {
        let (session, before) = (&self.session, &self.sections);
        let (value, after) = self.store.save(|writer| {
            writer.expect_head(HeadName::Identity, Some(session.address.bytes()))?;
            let source = Incoming {
                writer,
                block,
                votes,
            };
            let reader = Reader::new(&source);
            let (session, order) = (Session::clone(session), Order::Service);
            let mut change = Change::new(writer, &reader, session, before, order);
            let value = work(&mut change)?;
            Ok((value, change.finish()))
        })?;
        self.adopt(after);
        Ok(value)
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
                    votes: changes.votes,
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
    service: &ServiceHeads,
) -> Result<Vec<Upload>> {
    let head = line.head()?;
    let Some(from) = service.get(&line.section) else {
        // Earlier saves can be without their content, so the whole chain goes with the newest one.
        return Ok(vec![whole_upload(reader, file, line, None, service)?]);
    };
    let from = line.revision_of(*from);
    ensure(
        from.is_some(),
        Error::OutOfDate,
        "the service has later saves",
    )?;
    let from = line.at(from.unwrap_or(0)).ok_or(Error::Missing)?;
    let fault = match later_uploads(reader, file, line, from, service) {
        Err(error) if is_local(error) => error,
        found => return found,
    };
    // Cleanup removes what only the saves before a check needed. Then the service goes on from
    // the check.
    let check = line.at(head.last_check);
    let check = check.filter(|check| check.save.revision > from.save.revision);
    let check = check.ok_or(fault)?;
    let until = line.until(check.save.revision);
    let mut all = vec![whole_upload(reader, file, &until, Some(from), service)?];
    all.extend(later_uploads(reader, file, line, check, service)?);
    Ok(all)
}

/// The newest save of this line, with its whole chain and all that its kept saves need.
fn whole_upload(
    reader: &Reader<'_>,
    file: &OpenFile<'_>,
    line: &Line,
    before: Option<&Arc<Head>>,
    service: &ServiceHeads,
) -> Result<Upload> {
    let (head, ring) = (line.head()?, file.holder(line.head()?)?);
    let first = head.retention_point();
    // A later owner cannot name what an earlier save of the first section needs.
    let opens_all = line
        .at(first)
        .is_some_and(|save| save.access.names(&ring.id));
    ensure(opens_all, Error::NotAllowed, "an earlier holder sends this")?;
    let blocks = reader.line_blocks(line, &[&ring], first)?;
    let nothing = BTreeSet::new();
    upload(reader, file, service, before, head, blocks, nothing)
}

/// Each save after `from`, with the blocks that it adds.
fn later_uploads(
    reader: &Reader<'_>,
    file: &OpenFile<'_>,
    line: &Line,
    from: &Arc<Head>,
    service: &ServiceHeads,
) -> Result<Vec<Upload>> {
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
        let before_it = Some(before);
        all.push(upload(
            reader, file, service, before_it, save, added, dropped,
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
    service: &ServiceHeads,
    before: Option<&Arc<Head>>,
    save: &Arc<Head>,
    added: BTreeSet<Hash>,
    dropped: BTreeSet<Hash>,
) -> Result<Upload> {
    let own = &file.keyring;
    // An owner also signs with the keys of the organization.
    let owner = &save.access.owner;
    let entity = (owner.is_organization && owner.is_owned_by(&own.id))
        .then(|| organization_keyring(reader, &*file.owner(owner.vault)?, own))
        .transpose()?;
    let rings = [Some(own), entity.as_ref()].into_iter().flatten();
    let mut pairs = rings.flat_map(|ring| std::iter::once(&ring.current).chain(&ring.earlier));
    let signer = pairs.find(|pair| signing_public(&pair.signing) == save.signer);
    ensure(
        signer.is_some(),
        Error::NotAllowed,
        "save of another person",
    )?;
    let signer = &signer.ok_or(Error::NotAllowed)?.signing;
    let section = save.save.section;
    let lists = block_lists(signer, save, &added, &dropped)?;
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
    let owner = |head: &Head| head.access.owner.address;
    let is_directory = is_home || save.access.list.is_first_section;
    let has_new_owner = is_directory && before.is_some_and(|before| owner(before) != owner(save));
    let others = || {
        let others = service.iter().filter(|(one, _)| **one != section);
        others.map(|(one, save)| (*one, *save)).collect()
    };
    Ok(Upload {
        section,
        save: save.address,
        lists,
        identity_record: record.filter(|_| is_home && named.is_none() && before.is_none()),
        sections: has_new_owner.then(others),
        votes: new_votes(reader, save, &blocks)?,
        blocks: blocks.into_iter().collect(),
    })
}

/// The votes for the owner records among these blocks.
fn new_votes(
    reader: &Reader<'_>,
    save: &Head,
    blocks: &BTreeSet<Hash>,
) -> Result<Vec<(Hash, Vec<u8>)>> {
    let mut all = Vec::new();
    for record in save.access.owner.chain() {
        if blocks.contains(&record)
            && let Some(votes) = reader.source.head(HeadName::Votes(record))?
        {
            all.push((record, votes));
        }
    }
    Ok(all)
}

/// Signs which blocks a save needs for the first time and which ones a check no longer needs.
pub(super) fn block_lists(
    signer: &Key,
    save: &Head,
    added: &BTreeSet<Hash>,
    dropped: &BTreeSet<Hash>,
) -> Result<Vec<Vec<u8>>> {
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
            section: save.save.section,
            save: save.address,
            part,
            parts: count,
            added: side(false),
            dropped: side(true),
        };
        seal(signer, &list)
    };
    (1..).zip(parts).map(list).collect()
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
        let added = self.writer.added();
        let is_new = |(_, open): &(&SectionId, &Arc<Open>)| added.contains(&open.newest);
        let after = self.after.iter();
        let after = after.filter_map(|(section, open)| Some((section, open.as_ref()?)));
        let changed: Vec<_> = after.filter(is_new).map(|(_, open)| open).collect();
        let [open] = changed.as_slice() else {
            return Err(Error::InvalidInput);
        };
        let uploads = uploads(self.reader, &self.file(), &open.line, &wanted.service)?;
        let only = <[Upload; 1]>::try_from(uploads);
        let [upload] = only.map_err(|_| Error::OutOfDate)?;
        let blocks = upload.blocks.iter().filter(|block| added.contains(block));
        let blocks = blocks.map(|block| Ok((*block, self.writer.block(*block)?)));
        let blocks = blocks.collect::<Result<_>>()?;
        let has_new_keys = self.factor_box.is_some();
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

    /// Takes home first, because it decides which identity and owner record count. `own` is a
    /// save of this device. It must be among the accepted ones.
    fn take_all(
        &mut self,
        heads: &ServiceHeads,
        keys: NewKeys<'_>,
        own: Option<&Upload>,
    ) -> Result<Vec<TakenSection>> {
        let home = self.session.home().section;
        let own = |section| own.filter(|own| own.section == section).map(|own| own.save);
        let mut taken = Vec::new();
        if let Some(newest) = heads.get(&home) {
            let (before, line) = self.received(self.session.home().vault, home, *newest)?;
            self.reader.check_home_keys(&line)?;
            self.adopt_identity(line.head()?, keys)?;
            let owner = self.file().owner(line.vault)?.address;
            let named = line.head()?.access.owner.address;
            ensure(named == owner, Error::OutOfDate, "owner change pending")?;
            let mut change = self.take_section(before, line, *newest, own(home))?;
            change.missing.extend(self.take_boxes()?);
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
        // The first section of an organization decides which owner record counts for the others.
        let others = heads.iter().filter(|(section, _)| **section != home);
        let (first, others): (Vec<_>, Vec<_>) =
            others.partition(|(section, _)| self.file().is_first_section(**section));
        for (section, newest) in first.into_iter().chain(others) {
            let is_here = self.writer.head(HeadName::Section(*section))?.is_some();
            if !is_here && self.file().is_given_up(section) {
                continue;
            }
            let mut names = vec![HeadName::Section(*section), HeadName::Draft(*section)];
            names.extend(self.reader.vault_of(*section).map(HeadName::Owner));
            let heads = names.iter().map(|name| self.writer.head(*name));
            let heads = heads.collect::<Result<Vec<_>>>()?;
            let (point, owners) = (
                self.session.points.get(section).copied(),
                self.session.owners.clone(),
            );
            let change = self.take_beside_home(*section, *newest, own(*section));
            if change.is_err() {
                for (name, value) in names.into_iter().zip(heads) {
                    self.writer.set_head(name, self.writer.head(name)?, value)?;
                }
                self.session.owners = owners;
                match point {
                    Some(point) => self.session.points.insert(*section, point),
                    None => self.session.points.remove(section),
                };
            }
            if let Err(error) = change.as_ref().map(|_| ()).map_err(|error| *error)
                && (own(*section).is_some() || !is_local(error))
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
        own: Option<Hash>,
    ) -> Result<SectionChange> {
        let vault = self.reader.vault_of(section)?;
        let (before, line) = self.received(vault, section, newest)?;
        if vault != self.session.home().vault {
            self.adopt_owner(line.head()?)?;
        }
        self.still_opens(line.head()?)?;
        let head = line.head()?;
        let named = head.access.owner.address;
        let owner = self.file().owner(line.vault)?;
        let is_known = before.as_ref().is_some_and(|open| open.newest == newest);
        // The key change put a bookmark at the last save under the old keys.
        let (noted, listed) = self.file().bookmarks_of(head)?;
        let is_last = |one: &Bookmark| (one.revision, one.save) == (head.save.revision, newest);
        let is_last = noted.iter().chain(&listed).any(is_last);
        // A true bookmark shows each later save under the old keys, whatever the owner says.
        let chain = self.reader.save_chain(newest)?;
        let is_false = |one: &Bookmark| !is_at(&chain, one.revision, &one.save);
        let is_agreed = self.unconfirmed == Some(section) && listed.iter().all(is_false);
        let can_take = is_last || is_known || is_agreed;
        let is_current = named == owner.address || (owner.follows(named) && can_take);
        ensure(is_current, Error::OutOfDate, "section not renewed")?;
        self.take_section(before, line, newest, own)
    }

    /// Takes over the newest owner record of another vault. The service put it in order.
    fn adopt_owner(&mut self, head: &Head) -> Result<()> {
        let (vault, named) = (head.access.owner.vault, &head.access.owner);
        let name = HeadName::Owner(vault);
        let known = stored_hash(&**self.writer, name)?;
        if let Some(known) = known.filter(|known| *known != named.address) {
            if !named.follows(known) {
                let follows = self.file().owner(vault)?.follows(named.address);
                return ensure(follows, Error::DoesNotMatchLastSeen, "another owner record");
            }
            self.note_sections()?;
        }
        let stored = known.map(|known| known.0.to_vec());
        self.writer
            .set_head(name, stored, Some(named.address.0.to_vec()))?;
        self.session.owners.insert(vault, named.address);
        if known != Some(named.address) {
            // A new owner opens also what an earlier copy did not.
            let reader = self.reader;
            self.session
                .whole
                .retain(|section| reader.vault_of(*section) != Ok(vault));
        }
        Ok(())
    }

    /// Asks for each box of the identity that is not here. One that is missing closes only its
    /// way in.
    pub(super) fn take_boxes(&self) -> Result<Vec<Hash>> {
        let record = &self.session.identity.body;
        let deliveries = record.devices.iter().map(|device| device.delivery);
        let mut missing = Vec::new();
        for block in deliveries.chain([record.recovery_box]) {
            match self.reader.source.block(block) {
                Ok(_) => {}
                Err(error) if is_local(error) => missing.push(block),
                Err(error) => return Err(error),
            }
        }
        Ok(missing)
    }

    /// Checks the order and the signatures of received saves. It gives the state before them, and
    /// the line of accepted saves with them.
    fn received(
        &self,
        vault: VaultId,
        section: SectionId,
        newest: Hash,
    ) -> Result<(Option<Arc<Open>>, Line)> {
        let stored = stored_hash(&**self.writer, HeadName::Section(section))?;
        let Some(stored) = stored else {
            return Ok((None, self.reader.line(vault, section, newest)?));
        };
        let before = match self.before.get(&section) {
            Some(open) if open.newest == stored => self.seen(section)?,
            _ => {
                // A bookmark that came with home can name a save that is only on its way here.
                let file = self.file().without_bookmarks(section);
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

    /// Takes over the identity record that this save of home names.
    fn adopt_identity(&mut self, home: &Arc<Head>, keys: NewKeys<'_>) -> Result<()> {
        let (writer, reader) = (self.writer, self.reader);
        let Some(address) = home.access.identity else {
            return Ok(());
        };
        if address == self.session.address {
            return Ok(());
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
        // Home's list ties its owner record to the keys of this identity record.
        let owner = home.access.owner.address;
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
        self.session.address = address;
        self.session.identity = identity;
        self.session.owners.insert(vault, owner);
        Ok(())
    }

    /// Takes over received saves with their blocks. Then it settles the unsent ones.
    fn take_section(
        &mut self,
        before: Option<Arc<Open>>,
        line: Line,
        newest: Hash,
        own: Option<Hash>,
    ) -> Result<SectionChange> {
        let (section, head) = (line.section, line.head()?.clone());
        let has_own = own.is_none_or(|own| line.revision_of(own).is_some());
        ensure(has_own, Error::OutOfDate, "the accepted saves are older")?;
        let old = before.as_ref().map(|open| open.accepted()).transpose()?;
        let old_revision = old.map_or(0, |old| old.save.revision);
        // Without this, a block that the service once lacked would be lost for good.
        let was_whole = self.session.whole.contains(&section);
        let is_whole = |open: &Arc<Open>| {
            was_whole && open.fault.is_none() && !open.has(Warning::CannotBeCompared)
        };
        let known = old.filter(|_| before.as_ref().is_some_and(is_whole));
        let missing = self.take_blocks(known, &line, head.retention_point())?;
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
        let is_mine = own.is_some() || matches!(fate, DraftFate::Accepted | DraftFate::Unsent);
        // If the reply to the first save was lost, home still does not know the section.
        let is_known = old.is_some_and(|old| old.address == head.address)
            && !self.file().is_given_up(&section);
        let new = line.saves().iter();
        let mut new = new.filter(|save| save.save.revision > old_revision);
        if is_mine || is_known {
            let is_false = open.has(Warning::BookmarkDoesNotMatch);
            let has_check = new.any(|save| save.save.is_check);
            self.confirm_accepted(section, has_check || (is_mine && is_false))?;
        }
        let before = match (before, fate) {
            // The items of a refused draft are still in it.
            (Some(before), DraftFate::Refused(_)) => Some(before.without_draft()?.shown),
            (before, _) => before.map(|before| before.shown.clone()),
        };
        let (clashes, gone) = self.difference(before.as_ref(), &open.shown);
        let warnings = self.after.get(&section).and_then(Option::as_ref);
        if missing.is_empty() {
            self.session.whole.insert(section);
        } else {
            self.session.whole.remove(&section);
        }
        Ok(SectionChange {
            draft: fate,
            clashes,
            gone,
            missing,
            warnings: warnings.map_or(open.warnings, |open| open.warnings.clone()),
        })
    }

    /// A member keeps the last save that opened, for example over a false copy. An owner takes each
    /// save, because only an owner can go back.
    fn still_opens(&self, head: &Arc<Head>) -> Result<()> {
        let ring = self.file().holder(head)?;
        let owner = self.file().owner(head.access.owner.vault)?;
        if owner.is_owned_by(&self.session.keyring.id) {
            return Ok(());
        }
        Contents::open(self.reader, head, &ring).map(|_| ())
    }

    /// Brings every block that the saves from `first` on need into the file, if `old` does not
    /// need it too. It returns those that nobody has.
    pub(super) fn take_blocks(
        &self,
        old: Option<&Arc<Head>>,
        line: &Line,
        first: u64,
    ) -> Result<Vec<Hash>> {
        let (mut before, mut missing) = (old, Vec::new());
        if old.is_some_and(|old| line.head().is_ok_and(|head| head.address == old.address)) {
            return Ok(missing);
        }
        let mut stored = self.writer.addresses()?;
        let old_revision = old.map_or(0, |old| old.save.revision);
        let kept = line.saves().iter();
        for save in kept.filter(|save| save.save.revision >= first.max(old_revision)) {
            if Some(save.address) == old.map(|old| old.address) {
                continue;
            }
            let ring = match self.file().holder(save) {
                // A member starts at the first save that lists it.
                Err(Error::NotAllowed) => continue,
                ring => ring?,
            };
            let mut faults = Vec::new();
            let blocks = self.reader.new_blocks(before, save, &ring, &mut |error| {
                faults.push(error);
                if is_local(error) { Ok(()) } else { Err(error) }
            })?;
            for error in faults {
                note_missing(&mut missing, error)?;
            }
            for block in blocks {
                if stored.contains(&block) {
                    continue;
                }
                match self.reader.source.block(block) {
                    Ok(_) => {
                        stored.insert(block);
                    }
                    Err(error) if is_local(error) => missing.push(block),
                    Err(error) => return Err(error),
                }
            }
            before = Some(save);
        }
        missing.sort();
        missing.dedup();
        // A false copy of the keys opens nothing of a list, but the blocks are here.
        missing.retain(|block| self.writer.block(*block).is_err());
        Ok(missing)
    }

    /// Puts the accepted saves that the service does not have beside its own last one.
    fn draft_again(&mut self, heads: &ServiceHeads) -> Result<Vec<SectionId>> {
        let home = self.session.home().section;
        let mut drafts = Vec::new();
        let others = heads.iter().filter(|(section, _)| **section != home);
        for (section, newest) in heads.get_key_value(&home).into_iter().chain(others) {
            let name = HeadName::Section(*section);
            let Some(stored) = stored_hash(&**self.writer, name)? else {
                continue;
            };
            let open = self.look(*section)?;
            let chain = self.reader.save_chain(*newest)?;
            if open.line.revision_of(*newest).is_some() || chain.contains(&stored) {
                continue;
            }
            ensure(
                open.refused.is_none(),
                Error::NotAllowed,
                "settle the draft",
            )?;
            let saves = open.line.saves();
            let last = saves.iter().rposition(|save| chain.contains(&save.address));
            ensure(
                last.is_some(),
                Error::DoesNotMatchLastSeen,
                "no common save",
            )?;
            let (known, later) = saves.split_at(last.unwrap_or(0).saturating_add(1));
            let last = known.last().ok_or(Error::Missing)?;
            let is_edit = |save: &Arc<Head>| save.access.address == last.access.address;
            ensure(
                later.iter().all(is_edit),
                Error::NotAllowed,
                "access is not an edit",
            )?;
            let draft = open.draft.unwrap_or(stored);
            let value = |save: Hash| Some(save.0.to_vec());
            self.writer
                .set_head(name, value(stored), value(last.address))?;
            self.writer.set_head(
                HeadName::Draft(*section),
                open.draft.and_then(value),
                value(draft),
            )?;
            self.session.points.insert(*section, last.point());
            // A bookmark of a save that only this file accepted would close the section.
            let bookmarks = &mut self.session.bookmarks.by_section;
            let marks = bookmarks.remove(section).unwrap_or_default();
            let is_late = |one: &Bookmark| one.revision > last.save.revision;
            let has_late = marks.iter().any(is_late);
            if !has_late && !marks.is_empty() {
                bookmarks.insert(*section, marks);
            }
            let open = self.look(*section)?;
            self.note(*section, Some(open));
            if has_late {
                self.write_bookmark(*section, home)?;
            }
            drafts.push(*section);
        }
        Ok(drafts)
    }

    /// The changed items that clash now, and the items that are gone. It is empty if one side
    /// does not open.
    fn difference(&self, old: Option<&Arc<Head>>, new: &Arc<Head>) -> (Vec<Id>, Vec<Id>) {
        let rows = || {
            let new = self.contents(new)?;
            let old = old.map(|old| self.contents(old)).transpose()?;
            let open_old =
                |kind, pointer: &Pointer| old.as_ref().ok_or(Error::Missing)?.object(kind, pointer);
            let open_new = |kind, pointer: &Pointer| new.object(kind, pointer);
            let before = old.as_ref().map(Contents::roots).unwrap_or_default();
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
