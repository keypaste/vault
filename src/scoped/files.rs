//! A record names one immutable version of each file. Listing files never loads their parts.
use super::{Group, Id, ObjectKind, Record, SigningKey, Store, Ticket, record::valid_label};
use crate::{INVALID, Result, UNSUPPORTED, model::object};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_FILES: usize = 256;

object! {
    pub(super) struct Attachment {
        name: String,
        ticket: Ticket,
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

pub(super) fn check(files: &[Attachment]) -> Result<()> {
    if files.len() > MAX_FILES {
        return Err(UNSUPPORTED);
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for file in files {
        file.ticket.check()?;
        if file.ticket.kind() != ObjectKind::File
            || !valid_label(&file.name)
            || !ids.insert(file.ticket.id())
            || !names.insert(file.name.as_str())
        {
            return Err(INVALID);
        }
    }
    Ok(())
}

impl Record {
    /// List file ID, version, display name and byte length. Never use the name as a path.
    pub fn attachments(&self) -> impl Iterator<Item = (Id, Id, &str, usize)> {
        self.files().iter().map(|file| {
            let ticket = &file.ticket;
            (
                ticket.id(),
                ticket.version(),
                file.name.as_str(),
                ticket.length(),
            )
        })
    }

    fn file_index(&self, id: Id) -> Result<usize> {
        self.files()
            .iter()
            .position(|file| file.ticket.id() == id)
            .ok_or("broken_file")
    }

    /// Remove this draft's reference. Earlier revisions retain their versions.
    pub fn detach(&mut self, id: Id) -> Result<()> {
        let index = self.file_index(id)?;
        self.files_mut().remove(index);
        Ok(())
    }
}

impl Group {
    /// Stage a new file and return its stable ID. Publish the edited record with put and save.
    pub fn attach(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        record: &mut Record,
        name: &str,
        bytes: &[u8],
    ) -> Result<Id> {
        self.ensure_current(store)?;
        self.writers.check(&signer.writer())?;
        self.ensure_editable(record)?;
        let index = record.files().len();
        if index >= MAX_FILES {
            return Err(UNSUPPORTED);
        }
        let id = Id::random()?;
        if !valid_label(name)
            || record
                .files()
                .iter()
                .any(|file| file.name == name || file.ticket.id() == id)
        {
            return Err(INVALID);
        }
        let layout = Ticket::file_layout(id, bytes.len())?;
        record.files_mut().push(Attachment {
            name: name.to_owned(),
            ticket: layout,
        });
        self.stage_file(store, signer, record, index, bytes)
            .inspect_err(|_| {
                record.files_mut().pop();
            })?;
        Ok(id)
    }

    /// Stage a new version under the same file ID and display name. Return the version ID.
    pub fn replace_file(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        record: &mut Record,
        id: Id,
        bytes: &[u8],
    ) -> Result<Id> {
        self.ensure_current(store)?;
        self.writers.check(&signer.writer())?;
        self.ensure_editable(record)?;
        let index = record.file_index(id)?;
        let layout = Ticket::file_layout(id, bytes.len())?;
        let old = std::mem::replace(&mut record.files_mut()[index].ticket, layout);
        self.stage_file(store, signer, record, index, bytes)
            .inspect_err(|_| record.files_mut()[index].ticket = old)
    }

    // Callers install a size-equivalent ticket before any upload and undo the edit on failure.
    fn stage_file(
        &self,
        store: &dyn Store,
        signer: &SigningKey,
        record: &mut Record,
        index: usize,
        bytes: &[u8],
    ) -> Result<Id> {
        record.check_size()?;
        let id = record.files()[index].ticket.id();
        let ticket = self
            .key
            .stage_version(store, signer, ObjectKind::File, id, bytes)?;
        self.ensure_current(store)?;
        let version = ticket.version();
        record.files_mut()[index].ticket = ticket;
        record.note_file(version);
        Ok(version)
    }

    /// Check which enrolled device signed this exact file version.
    pub fn file_author(&self, store: &dyn Store, record: &Record, id: Id) -> Result<[u8; 32]> {
        self.ensure_current(store)?;
        let ticket = &record.files()[record.file_index(id)?].ticket;
        let author = ticket.verify_author(self.scope())?;
        self.writers.check(&author)?;
        Ok(author)
    }

    /// Authenticate the selected version in full before returning its contents.
    pub fn read_file(
        &self,
        store: &dyn Store,
        record: &Record,
        id: Id,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_current(store)?;
        let file = &record.files()[record.file_index(id)?];
        self.writers.check(&file.ticket.writer())?;
        let bytes = self.key.version_key(&file.ticket)?.read(store)?;
        self.ensure_current(store)?;
        Ok(bytes)
    }
}
