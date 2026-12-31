//! A local scan with a one-use comparison key. Equality and locations stay sensitive.
use super::{
    envelope::{Id, Scope, Secret},
    group::Group,
    metadata::FieldInfo,
};
use crate::contract::Store;
use std::collections::{BTreeMap, HashSet};
use vault_base::STALE;
use vault_base::{INVALID, Result, UNSUPPORTED};
#[derive(Eq, Ord, PartialEq, PartialOrd, zeroize::ZeroizeOnDrop)]
struct Comparison([u8; 32]);

const MAX_LOCATIONS: usize = 262_144;

unsafe extern "C" {
    fn crypto_auth_hmacsha256(
        out: *mut u8,
        input: *const u8,
        len: u64,
        key: *const u8,
    ) -> std::ffi::c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordLocation {
    pub scope: Scope,
    pub record: Id,
    pub revision: Id,
    pub field: Id,
}

/// Return sets of matching nonempty literal fields, one decrypted record at a time.
/// The host selects password fields by metadata and authorizes the entire scan.
/// Excludes Trash, references and history. A failed scan never returns partial results.
pub fn reused_passwords(
    groups: &[(&Group, &dyn Store)],
    mut select: impl FnMut(&PasswordLocation, &str, &FieldInfo) -> bool,
) -> Result<Vec<Vec<PasswordLocation>>> {
    let key = Secret::random()?;
    let mut seen = HashSet::new();
    let mut matches = BTreeMap::<_, Vec<PasswordLocation>>::new();
    let mut remaining = MAX_LOCATIONS;
    for &(group, store) in groups {
        let scope = group.scope();
        if !seen.insert((scope.owner, scope.vault, scope.group)) {
            return Err(INVALID);
        }
        if store.historical() || group.is_dirty() || group.checkpoint().is_none() {
            return Err(STALE);
        }
        group.require_resolved()?;
        for record in group.records(store, false)? {
            let row = group.read(store, record)?;
            let revision = row.revision().ok_or(INVALID)?;
            for (field, label, info, value) in row.literals() {
                let at = PasswordLocation {
                    scope,
                    record,
                    revision,
                    field,
                };
                if value.is_empty() || !select(&at, label, info) {
                    continue;
                }
                remaining = remaining.checked_sub(1).ok_or(UNSUPPORTED)?;
                let mut tag = Box::new(Comparison([0u8; 32]));
                // SAFETY: libsodium takes a 32-byte key and distinct 32-byte output and reads exactly value.len().
                if unsafe {
                    crypto_auth_hmacsha256(
                        tag.0.as_mut_ptr(),
                        value.as_ptr(),
                        value.len() as u64,
                        key.0.as_ptr(),
                    )
                } != 0
                {
                    return Err("authentication_or_crypto_failed");
                }
                matches.entry(tag).or_default().push(at);
            }
        }
    }
    for &(group, store) in groups {
        group.ensure_current(store)?;
    }
    Ok(matches.into_values().filter(|v| v.len() > 1).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::{
        Record, Search,
        testing::{Memory, keys},
    };

    #[test]
    fn only_current_selected_literals_match_across_groups() -> Result<()> {
        let store = Memory::default();
        let mut groups = vec![];
        for i in 0..2 {
            let (key, writers, writer) = keys()?;
            let mut group = Group::new(key, writers);
            let mut row = Record::new(Search::new("Synthetic"))?;
            let password = row.add_field("Password", b"old")?;
            row.add_field("Note", b"unrelated")?;
            row.add_field("Empty", b"")?;
            group.put(&store, &writer, &row)?;
            group.save(&store, &writer)?;
            let mut next = group.read(&store, row.id())?;
            next.set_value(password, b"sample")?;
            group.attach(&store, &writer, &mut next, "never read", &[i])?;
            group.put(&store, &writer, &next)?;
            group.save(&store, &writer)?;
            groups.push(group);
        }
        let left = (&groups[0], &store as &dyn Store);
        let right = (&groups[1], &store as &dyn Store);
        store.reads.borrow_mut().clear();
        let matched = reused_passwords(&[left, right], |_, name, _| name != "Note")?;
        assert_eq!(store.reads.borrow().len(), 2);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].len(), 2);
        for (at, group) in matched[0].iter().zip(&groups) {
            assert_eq!(at.scope, group.scope());
            assert_eq!(at.revision, group.current(&store, at.record)?);
        }
        assert_eq!(
            reused_passwords(&[left, left], |_, _, _| true),
            Err(INVALID)
        );
        assert_eq!(
            reused_passwords(&[left, right], |at, _, _| {
                store.heads.borrow_mut().remove(&at.scope.group.hex());
                true
            }),
            Err(STALE)
        );
        Ok(())
    }
}
