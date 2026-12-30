use std::collections::HashSet;
use std::path::Path;

use crate::model::{Binary, bounded, check_id, check_name, object};
use crate::{INVALID, Result, UNSUPPORTED, crypto, storage};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const KEYRING: &[u8; 8] = b"VLTKEY\x01\x01";
const MAX_GROUPS: usize = 4096;
const MAX_NAME_BYTES: usize = 256;
const UNAVAILABLE: &str = "group_unavailable";

#[derive(Clone, ZeroizeOnDrop, PartialEq, Eq)]
pub(super) struct Grant {
    pub(super) vault_id: String,
    pub(super) group_id: String,
    pub(super) key: [u8; 32],
}

#[derive(Clone)]
struct NamedGrant {
    name: Zeroizing<String>,
    // Keep the key in one allocation when the list grows.
    grant: Box<Grant>,
}

impl NamedGrant {
    fn new(vault_id: &str, group_id: &str, name: &str) -> Self {
        Self {
            name: Zeroizing::new(name.to_owned()),
            grant: Box::new(Grant {
                vault_id: vault_id.to_owned(),
                group_id: group_id.to_owned(),
                key: [0; 32],
            }),
        }
    }
}

object! {
    #[derive(ZeroizeOnDrop)]
    struct StoredGroup {
        id: String,
        name: String,
        key: Binary,
    }
}

object! {
    struct StoredKeyring {
        vault_id: String,
        #[serde(deserialize_with = "bounded::<MAX_GROUPS, _, _>")]
        groups: Vec<StoredGroup>,
    }
}

fn check_label(name: &str) -> Result<()> {
    if name.len() > MAX_NAME_BYTES {
        return Err(UNSUPPORTED);
    }
    check_name(name)
}

impl StoredKeyring {
    fn validate(&self) -> Result<()> {
        if self.groups.len() > MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        check_id(&self.vault_id)?;
        let mut ids = HashSet::from([self.vault_id.as_str()]);
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        for group in &self.groups {
            check_id(&group.id)?;
            check_label(&group.name)?;
            let key = group.key.as_bytes();
            if !ids.insert(group.id.as_str())
                || !names.insert(group.name.as_str())
                || key.len() != 32
                || key == [0; 32]
                || !keys.insert(key)
            {
                return Err(INVALID);
            }
        }
        Ok(())
    }
}

/// Unlocked access to the listed groups of one logical vault.
/// Every included key allows both reading and writing its group.
pub struct Keyring {
    vault_id: String,
    groups: Vec<NamedGrant>,
}

impl Keyring {
    /// Start an empty keyring with a random logical vault ID.
    pub fn new() -> Result<Self> {
        crypto::init()?;
        Ok(Self {
            vault_id: crypto::identifier(),
            groups: Vec::new(),
        })
    }

    /// The logical vault ID is shared by every subset.
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Create a fresh ID and independent key for one of up to 4,096 groups.
    /// Names must be unique by exact spelling and fit in 256 UTF-8 bytes.
    pub fn add_group(&mut self, name: &str) -> Result<String> {
        if self.groups.len() >= MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        check_label(name)?;
        if self.groups().any(|(_, existing)| existing == name) {
            return Err(INVALID);
        }
        let id = crypto::identifier();
        let mut group = NamedGrant::new(&self.vault_id, &id, name);
        crypto::random(&mut group.grant.key);
        if id == self.vault_id
            || group.grant.key == [0; 32]
            || self.groups.iter().any(|existing| {
                existing.grant.group_id == id || existing.grant.key == group.grant.key
            })
        {
            return Err(INVALID);
        }
        self.groups.push(group);
        Ok(id)
    }

    /// List the group IDs and names in stored order.
    pub fn groups(&self) -> impl Iterator<Item = (&str, &str)> {
        self.groups
            .iter()
            .map(|group| (group.grant.group_id.as_str(), group.name.as_str()))
    }

    /// Copy exactly the selected groups, preserving their stored order.
    /// Every ID must occur once in the selection and belong to this keyring.
    pub fn subset(&self, group_ids: &[&str]) -> Result<Self> {
        if group_ids.is_empty() {
            return Err(INVALID);
        }
        if group_ids.len() > MAX_GROUPS {
            return Err(UNSUPPORTED);
        }
        let mut selected = HashSet::with_capacity(group_ids.len());
        for &id in group_ids {
            check_id(id)?;
            if !selected.insert(id) {
                return Err(INVALID);
            }
        }
        let groups: Vec<_> = self
            .groups
            .iter()
            .filter(|group| selected.contains(group.grant.group_id.as_str()))
            .cloned()
            .collect();
        if groups.len() != selected.len() {
            return Err(UNAVAILABLE);
        }
        Ok(Self {
            vault_id: self.vault_id.clone(),
            groups,
        })
    }

    pub(super) fn same_grants(&self, other: &Self) -> bool {
        self.vault_id == other.vault_id
            && self.groups.len() == other.groups.len()
            && self
                .groups
                .iter()
                .zip(&other.groups)
                .all(|(a, b)| a.grant == b.grant && a.name.as_str() == b.name.as_str())
    }

    pub(super) fn grant(&self, group_id: &str) -> Result<&Grant> {
        self.groups
            .iter()
            .find(|group| group.grant.group_id == group_id)
            .map(|group| group.grant.as_ref())
            .ok_or(UNAVAILABLE)
    }

    /// Encrypt and verify a new file. Existing copies retain their keys and passwords.
    pub fn save_as(&self, path: &Path, password: &[u8]) -> Result<()> {
        self.save_with(path, password, KEYRING)
    }

    /// Authenticate and validate all grants using the exact nonempty password bytes.
    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        Self::open_with(path, password, KEYRING)
    }

    fn stored(&self) -> StoredKeyring {
        StoredKeyring {
            vault_id: self.vault_id.clone(),
            groups: self
                .groups
                .iter()
                .map(|group| StoredGroup {
                    id: group.grant.group_id.clone(),
                    name: group.name.to_string(),
                    key: Binary::from(group.grant.key.as_slice()),
                })
                .collect(),
        }
    }

    pub(super) fn save_with(&self, path: &Path, password: &[u8], prefix: &[u8; 8]) -> Result<()> {
        let stored = self.stored();
        stored.validate()?;
        storage::save_new(path, &stored, prefix, password, || None, |_| Ok(()))
    }

    pub(super) fn open_with(path: &Path, password: &[u8], prefix: &[u8; 8]) -> Result<Self> {
        crypto::init()?;
        let (stored, _, _) = storage::load::<StoredKeyring, _>(path, prefix, password, |_| Ok(()))?;
        stored.validate()?;
        let groups = stored
            .groups
            .iter()
            .map(|entry| {
                let mut group = NamedGrant::new(&stored.vault_id, &entry.id, &entry.name);
                group.grant.key.copy_from_slice(entry.key.as_bytes());
                group
            })
            .collect();
        Ok(Self {
            vault_id: stored.vault_id,
            groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn selection_is_exact_and_cannot_expand_a_subset() -> Result<()> {
        let mut all = Keyring::new()?;
        let first = all.add_group("Shop")?;
        let other = all.add_group("shop")?;
        assert!(all.grant(&first)?.key != all.grant(&other)?.key);
        assert_eq!(all.add_group("Shop"), Err(INVALID));
        assert_eq!(all.add_group(" \t"), Err(INVALID));
        assert_eq!(all.add_group(&"é".repeat(129)), Err(UNSUPPORTED));
        assert_eq!(all.groups().count(), 2);
        assert!(matches!(all.subset(&[]), Err(INVALID)));
        assert!(matches!(all.subset(&[&first, &first]), Err(INVALID)));
        let one = all.subset(&[&first])?;
        assert_eq!(one.groups().collect::<Vec<_>>(), [(first.as_str(), "Shop")]);
        assert!(matches!(one.subset(&[&first, &other]), Err(UNAVAILABLE)));
        assert!(matches!(one.grant(&other), Err(UNAVAILABLE)));
        let stored = one.stored();
        assert_eq!(stored.groups.len(), 1);
        assert_eq!(stored.groups[0].id, first);
        assert!(stored.groups[0].key.as_bytes() == all.grant(&first)?.key);
        Ok(())
    }

    #[test]
    fn stored_grants_reject_collisions_and_malformed_values() -> Result<()> {
        let mut ring = Keyring::new()?;
        ring.add_group("A")?;
        ring.add_group("B")?;
        let mut stored = ring.stored();
        let (a, b) = stored.groups.split_at_mut(1);
        b[0].key = a[0].key.clone();
        assert_eq!(stored.validate(), Err(INVALID));
        for key in [&[1; 31][..], &[0; 32], &[1; 33]] {
            stored.groups[1].key = Binary::from(key);
            assert_eq!(stored.validate(), Err(INVALID));
        }
        let mut stored = ring.stored();
        stored.groups[1].name = "A".into();
        assert_eq!(stored.validate(), Err(INVALID));
        stored.groups[1].name = "\n".into();
        assert_eq!(stored.validate(), Err(INVALID));
        stored.groups[1].name = "B".into();
        for id in [
            stored.groups[0].id.clone(),
            stored.vault_id.clone(),
            "Z".repeat(32),
        ] {
            stored.groups[1].id = id;
            assert_eq!(stored.validate(), Err(INVALID));
        }
        Ok(())
    }

    #[test]
    fn decoder_retains_only_one_excess_group_to_signal_overflow() {
        let group = r#"{"id":"id","name":"name","key":""}"#;
        let entries = vec![group; MAX_GROUPS + 3].join(",");
        let json = format!(r#"{{"vault_id":"id","groups":[{entries}]}}"#);
        let stored: StoredKeyring = serde_json::from_str(&json).unwrap();
        assert_eq!(stored.groups.len(), MAX_GROUPS + 1);
        assert_eq!(stored.validate(), Err(UNSUPPORTED));
    }

    #[test]
    fn stored_objects_require_exact_members() {
        for bad in [
            r#"["id",[]]"#,
            r#"{"vault_id":"id","groups":[],"\u0067roups":[]}"#,
            r#"{"vault_id":"id","groups":[["id","name",""]]}"#,
            r#"{"vault_id":"id","groups":[{"id":"id","name":"name"}]}"#,
            r#"{"vault_id":"id","groups":[{"id":"id","name":"name","key":"","extra":0}]}"#,
            r#"{"vault_id":"id","groups":[{"id":"id","name":"name","key":"AB=="}]}"#,
        ] {
            assert!(serde_json::from_str::<StoredKeyring>(bad).is_err());
        }
    }

    #[test]
    fn encrypted_subset_reopens_under_its_own_password_and_format() -> Result<()> {
        let mut all = Keyring::new()?;
        let shared = all.add_group("Shared")?;
        let private = all.add_group("Private")?;
        let dir = std::env::temp_dir().join(format!("vault-test-{}", all.vault_id()));
        crate::platform::create_test_dir(&dir);
        let path = dir.join("subset");
        let password = b"synthetic\x00\xff";
        let subset = all.subset(&[&shared])?;
        assert_eq!(subset.save_as(&path, b""), Err("empty_password"));
        subset.save_as(&path, password)?;
        assert_eq!(all.save_as(&path, password), Err("output_exists"));
        assert!(matches!(
            crate::Vault::open(&path, password),
            Err(UNSUPPORTED)
        ));
        assert!(matches!(
            Keyring::open(&path, b"synthetic"),
            Err("authentication_or_crypto_failed")
        ));
        let reopened = Keyring::open(&path, password)?;
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        assert_eq!(reopened.vault_id(), all.vault_id());
        assert!(reopened.groups().eq(subset.groups()));
        assert!(reopened.grant(&shared)?.key == all.grant(&shared)?.key);
        assert!(matches!(reopened.grant(&private), Err(UNAVAILABLE)));
        Ok(())
    }
}
