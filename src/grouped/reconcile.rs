use super::{Base, CodeBook, Files, Group, Store};
use crate::recovery::{COMMIT_UNCERTAIN, STALE};
use crate::{Result, sync};

/// The result of reading a group's published head without publishing any edits.
#[derive(PartialEq, Eq)]
pub enum Refresh {
    /// The published head matches the draft's base, including two absent heads.
    Unchanged,
    /// The draft now includes incoming changes. Local edits still need a commit.
    Updated,
    /// The host must review both copies. The original draft and base are intact.
    Conflicts(Vec<Conflict>),
}

/// Owned conflict metadata. Keep even IDs and assignment names private.
/// Record and assignment conflicts follow [crate::sync::Conflict].
#[derive(PartialEq, Eq)]
pub enum Conflict {
    Record(String),
    History(String),
    Blob(String),
    Project(String),
    Binding {
        vault: String,
        project: String,
        stage: String,
        variable: String,
    },
    Reference {
        vault: String,
        project: String,
        stage: String,
        variable: String,
    },
    Settings(Option<String>),
    Order,
    /// The external file changes need review.
    Files,
    /// The website backup-code sets or use reports need review.
    Codes,
}

impl From<sync::Conflict<'_>> for Conflict {
    fn from(conflict: sync::Conflict<'_>) -> Self {
        match conflict {
            sync::Conflict::Record(id) => Self::Record(id.to_owned()),
            sync::Conflict::History(id) => Self::History(id.to_owned()),
            sync::Conflict::Blob(id) => Self::Blob(id.to_owned()),
            sync::Conflict::Project(id) => Self::Project(id.to_owned()),
            sync::Conflict::Binding(key) => Self::Binding {
                vault: key.vault.to_owned(),
                project: key.project.to_owned(),
                stage: key.stage.to_owned(),
                variable: key.variable.to_owned(),
            },
            sync::Conflict::Reference(key) => Self::Reference {
                vault: key.vault.to_owned(),
                project: key.project.to_owned(),
                stage: key.stage.to_owned(),
                variable: key.variable.to_owned(),
            },
            sync::Conflict::Settings(id) => Self::Settings(id.map(str::to_owned)),
            sync::Conflict::Order => Self::Order,
        }
    }
}

/// A separate, unpublished draft for the target or conflicts requiring host review.
/// Both input groups and their published heads remain unchanged.
#[must_use]
pub enum SavedMerge {
    Merged(Box<Group>),
    Conflicts(Vec<Conflict>),
}

impl Group {
    /// Merge a published descendant into this draft against its last confirmed version.
    /// A missing or unrelated head, including a competing first commit, returns
    /// [STALE]. Resolve any [COMMIT_UNCERTAIN] before refreshing.
    ///
    /// Advances of over 256 commits require manual review of both copies.
    /// A conflict or error leaves this draft unchanged. Keep both copies for
    /// review. Another writer may advance the head again before [Group::commit].
    pub fn refresh(&mut self, store: &dyn Store) -> Result<Refresh> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        let head = store.head(self.id())?;
        if head.as_deref() == self.version() {
            return Ok(Refresh::Unchanged);
        }
        if self.merging {
            return Err(STALE);
        }
        let (Some(older), Some(head)) = (&self.base, head) else {
            return Err(STALE);
        };
        let next = Base::read(store, &self.grant, &head)?;
        if !next.descends_from(store, &self.grant, older)? {
            return Err(STALE);
        }

        let historical = if self.edits.is_some() {
            self.validate()?;
            Some(self.load(store, older.clone())?)
        } else {
            None
        };
        let base = historical.as_ref().unwrap_or(self);
        let incoming = base.load(store, next)?;
        match self.combine(base, &incoming)? {
            SavedMerge::Merged(merged) => {
                *self = *merged;
                Ok(Refresh::Updated)
            }
            SavedMerge::Conflicts(items) => Ok(Refresh::Conflicts(items)),
        }
    }

    fn saved(&self, store: &dyn Store) -> Result<&Base> {
        if self.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        let base = self.base.as_ref().ok_or("unsaved_group")?;
        if self.merging {
            return Err("unsaved_group");
        }
        if self.edits.is_some() {
            // Borrowing an editor, cancelling a prune or resolving a lost reply can leave a clean draft.
            let saved = self.load(store, base.clone())?;
            if self.vault.snapshot.vault != saved.vault.snapshot.vault
                || self.files != saved.files
                || self.codes != saved.codes
            {
                return Err("unsaved_group");
            }
        }
        if store.head(self.id())?.as_deref() != Some(base.head.as_str()) {
            return Err(STALE);
        }
        Ok(base)
    }

    /// Reconcile two independently saved branches after reopening both groups.
    /// Supply the last shared manifest, retained in the source. Verify both
    /// lineages up to 256 commits per side before comparing any changes.
    ///
    /// Review the returned draft. Publish it against the target version with
    /// [Group::commit_from]. Keep the source for any newly referenced file parts.
    /// Before another offline round, both stores must adopt the published merge.
    /// Comparing saved branches across an unshared merge returns [STALE].
    pub fn merge_saved(
        &self,
        source: &dyn Store,
        target: &Group,
        destination: &dyn Store,
        common: &str,
    ) -> Result<SavedMerge> {
        if self.grant != target.grant {
            return Err("wrong_group");
        }
        let left = self.saved(source)?;
        let right = target.saved(destination)?;
        let anchor = Base::read(source, &self.grant, common)?;
        let a = left.branch_after(source, &self.grant, &anchor, true)?;
        let b = right.branch_after(destination, &self.grant, &anchor, true)?;
        if a.is_some() && a == b {
            return Err(STALE);
        }
        let shared = self.load(source, anchor)?;
        let mut result = self.combine(&shared, target)?;
        if let SavedMerge::Merged(draft) = &mut result
            && draft.edits.is_some()
        {
            draft.merging = true;
        }
        Ok(result)
    }

    fn combine(&self, base: &Self, target: &Self) -> Result<SavedMerge> {
        let mut conflicts = Vec::new();
        let vault = match sync::merge(&base.vault, &self.vault, &target.vault)? {
            sync::Merge::Merged(vault) => Some(vault),
            sync::Merge::Conflicts(items) => {
                conflicts.extend(items.into_iter().map(Conflict::from));
                None
            }
        };
        let files = match Files::merge(&base.files, &self.files, &target.files) {
            Ok(files) => Some(files),
            Err("file_conflict") => {
                conflicts.push(Conflict::Files);
                None
            }
            Err(error) => return Err(error),
        };
        let codes = match CodeBook::merge(&base.codes, &self.codes, &target.codes) {
            Ok(codes) => Some(codes),
            Err("code_conflict") => {
                conflicts.push(Conflict::Codes);
                None
            }
            Err(error) => return Err(error),
        };
        let (Some(vault), Some(files), Some(codes)) = (vault, files, codes) else {
            return Ok(SavedMerge::Conflicts(conflicts));
        };

        let published = &target.vault.snapshot.vault;
        let merged = &vault.snapshot.vault;
        let edits =
            (merged != published || files != target.files || codes != target.codes).then(|| {
                merged
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(i, record)| published.records.get(*i) != Some(*record))
                    .map(|(_, record)| record.id.clone())
                    .collect()
            });
        let draft = Self {
            grant: target.grant.clone(),
            vault,
            files,
            codes,
            base: target.base.clone(),
            pending: None,
            edits,
            merging: false,
        };
        draft.validate()?;
        Ok(SavedMerge::Merged(Box::new(draft)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grouped::{Keyring, test_store};

    fn draft() -> Result<(Keyring, Group)> {
        let mut keys = Keyring::new()?;
        let id = keys.add_group("Shared")?;
        let group = Group::new(&keys, &id)?;
        Ok((keys, group))
    }

    #[test]
    fn refresh_keeps_local_edits_unpublished_across_multiple_incoming_commits() -> Result<()> {
        let (_dir, store) = test_store();
        let (keys, mut local) = draft()?;
        let first = local.vault_mut().create_record("First")?;
        let second = local.vault_mut().create_record("Second")?;
        let owner = &first.owner;
        let set = local.codes_mut().issue(owner, &["one", "two"])?;
        let codes = local.codes().inspect(owner)?.codes;
        let [a, b] = [0, 1].map(|i| codes[i].id.to_owned());
        local.commit(&store)?;
        let mut remote = Group::open(&keys, local.id(), &store)?;

        local.vault_mut().retitle(&first, "Local")?;
        local.codes_mut().confirm_use(owner, &set, &a)?;
        remote.vault_mut().retitle(&second, "Remote")?;
        remote.commit(&store)?;
        let file = remote.attach_external(&store, &first, "receipt", b"data")?;
        remote.codes_mut().mark_unknown(owner, &set, &b)?;
        remote.commit(&store)?;

        assert!(local.refresh(&store)? == Refresh::Updated);
        assert_eq!(local.version(), remote.version());
        assert!(local.refresh(&store)? == Refresh::Unchanged);
        let published = Group::open(&keys, local.id(), &store)?;
        assert!(published.vault().target(owner)? == first);
        assert_eq!(published.codes().inspect(owner)?.available, 1);

        local.commit(&store)?;
        let merged = Group::open(&keys, local.id(), &store)?;
        assert_eq!(
            merged.vault().record_by_title("Local")?.0.owner,
            first.owner
        );
        assert_eq!(
            merged.vault().record_by_title("Remote")?.0.owner,
            second.owner
        );
        let codes = merged.codes().inspect(owner)?;
        assert_eq!((codes.used, codes.unknown), (1, 1));
        assert_eq!(
            merged.read_external(&store, owner, &file)?.as_slice(),
            b"data"
        );
        Ok(())
    }

    #[test]
    fn conflicts_across_components_leave_the_entire_draft_intact() -> Result<()> {
        let (_dir, store) = test_store();
        let (keys, mut local) = draft()?;
        let login = local.vault_mut().create_record("Login")?;
        let owner = &login.owner;
        local.commit(&store)?;
        let version = local.version().unwrap().to_owned();
        let mut remote = Group::open(&keys, local.id(), &store)?;
        let file = local.attach_external(&store, &login, "note", b"local")?;
        let set = local.codes_mut().issue(owner, &["one"])?;
        local.vault_mut().retitle(&login, "Local")?;
        remote.attach_external(&store, &login, "note", b"remote")?;
        remote.codes_mut().issue(owner, &["two"])?;
        remote.vault_mut().retitle(&login, "Remote")?;
        remote.commit(&store)?;

        let Refresh::Conflicts(items) = local.refresh(&store)? else {
            panic!("expected conflicts");
        };
        assert!(items.contains(&Conflict::Record(owner.clone())));
        assert!(items.contains(&Conflict::Files));
        assert!(items.contains(&Conflict::Codes));
        assert_eq!(local.version(), Some(version.as_str()));
        assert_eq!(local.vault().record_by_title("Local")?.0.owner, login.owner);
        assert_eq!(local.codes().inspect(owner)?.id, set);
        assert_eq!(
            local.read_external(&store, owner, &file)?.as_slice(),
            b"local"
        );
        assert_eq!(store.head(local.id())?.as_deref(), remote.version());
        Ok(())
    }

    #[test]
    fn refresh_requires_a_shared_base_and_a_descendant_head() -> Result<()> {
        let (_dir, store) = test_store();
        let (keys, mut local) = draft()?;
        assert!(local.refresh(&store)? == Refresh::Unchanged);
        let mut competing = Group::new(&keys, local.id())?;
        local.commit(&store)?;
        assert!(competing.refresh(&store) == Err(STALE));
        assert_eq!(competing.version(), None);
        let mut other = Group::open(&keys, local.id(), &store)?;
        local.vault_mut().create_record("Accepted")?;
        local.commit(&store)?;
        let accepted = local.version().unwrap().to_owned();
        store.compare_exchange(local.id(), local.version(), other.version().unwrap())?;
        assert!(local.refresh(&store) == Err(STALE));
        other.vault_mut().create_record("Different")?;
        other.commit(&store)?;
        other.vault_mut().create_record("Later")?;
        other.commit(&store)?;
        assert!(local.refresh(&store) == Err(STALE));
        assert_eq!(local.version(), Some(accepted.as_str()));
        assert!(local.vault().record_by_title("Accepted").is_ok());
        Ok(())
    }
}
