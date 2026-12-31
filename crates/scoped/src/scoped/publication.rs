//! The host can retain both trusted possibilities before publishing the new head.
use super::{authority::Checkpoint, envelope::Id};
use crate::contract::Store;
use vault_base::{COMMIT_UNCERTAIN, Result, object};

object! {
    /// Save in the host's independent, protected checkpoint store before replacing
    /// a group or root. Serialize competing writes and keep the previous backup pin.
    #[derive(Debug, Copy)]
    pub struct Prepared {
        namespace: Id,
        base: Option<Checkpoint>,
        candidate: Checkpoint,
    }
}

impl Prepared {
    /// Select only an independently recorded possibility. Verify the returned
    /// checkpoint by opening it before advancing the trusted state.
    pub fn observed(&self, store: &dyn Store) -> Result<Option<Checkpoint>> {
        let observed = store.confirmed_head(&self.namespace.hex())?;
        if observed == Some(self.candidate.address()) {
            Ok(Some(self.candidate))
        } else if observed == self.base.map(Checkpoint::address) {
            Ok(self.base)
        } else {
            Err(COMMIT_UNCERTAIN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::{
        Factors, Group, OwnedVault, Record, Search,
        testing::{Memory, keys},
    };
    use std::cell::Cell;
    use vault_base::IO;

    #[test]
    fn prepared_json_requires_named_members_and_allows_an_omitted_base() {
        let namespace = Id::from_bytes([1; 16]).unwrap();
        let candidate = Checkpoint::from_parts([2; 32], [3; 32]);
        let object = serde_json::json!({"namespace": namespace, "candidate": candidate});
        let entry: Prepared = serde_json::from_str(&object.to_string()).unwrap();
        assert_eq!(entry.base, None);
        let array = serde_json::to_vec(&(namespace, entry.base, candidate)).unwrap();
        assert!(serde_json::from_slice::<Prepared>(&array).is_err());
    }

    #[test]
    fn zero_namespace_is_never_a_missing_first_publication() {
        let zero = "00".repeat(16);
        let fields = serde_json::json!({
            "namespace": zero,
            "candidate": Checkpoint::from_parts([2; 32], [3; 32]),
        });
        assert!(serde_json::from_value::<Prepared>(fields).is_err());
        assert!(Id::parse(&zero).is_err());
        assert!(Id::from_bytes([0; 16]).is_err());
    }

    #[test]
    fn failed_journal_never_publishes_and_only_either_exact_checkpoint_can_recover() -> Result<()> {
        let store = Memory::default();
        let (key, writers, signer) = keys()?;
        let mut group = Group::new(key, writers);
        let mut prepared = None;
        assert_eq!(
            group.save_with(&store, &signer, |p| {
                prepared = Some(p);
                Err(IO)
            }),
            Err(IO)
        );
        let uncommitted = prepared.unwrap();
        assert_eq!(uncommitted.observed(&store)?, None);
        let first = group.save(&store, &signer)?;
        assert_eq!(uncommitted.observed(&store), Err(COMMIT_UNCERTAIN));
        let row = Record::new(Search::new("example"))?;
        group.put(&store, &signer, &row)?;
        let other = group.save_with(&store, &signer, |p| {
            assert_eq!(p.observed(&store)?, Some(first));
            prepared = Some(p);
            Ok(())
        })?;
        assert_eq!(prepared.unwrap().observed(&store)?, Some(other));
        Ok(())
    }

    #[test]
    fn a_password_change_journals_both_distinct_writer_keys_before_switching() -> Result<()> {
        let store = Memory::default();
        let prepared = Cell::new(None);
        let journal = |p: Prepared| {
            assert_eq!(p.observed(&store)?, p.base);
            prepared.set(Some(p));
            Ok(())
        };
        let old = Factors::password(b"old invented");
        let new = Factors::password(b"new invented");
        let (mut root, _) = OwnedVault::create(&store, Id::random()?, Id::random()?, &old)?;
        let original = root.publish()?;
        root.journal(&journal);
        let current = root.change_password(&old, &new)?;
        let pair = prepared.get().unwrap();
        assert_eq!(pair.base, Some(original));
        assert_ne!(original.writer(), current.writer());
        assert_eq!(pair.observed(&store)?, Some(current));
        Ok(())
    }
}
