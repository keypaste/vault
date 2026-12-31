//! The name and ticket stored inside a record, independent of file I/O.
use super::{
    metadata::valid_label,
    version::{ObjectKind, Ticket},
};
use std::collections::HashSet;
use vault_base::object;
use vault_base::{INVALID, Result, UNSUPPORTED};
use zeroize::Zeroize;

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
