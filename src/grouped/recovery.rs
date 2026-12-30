use super::Keyring;
use crate::{INVALID, Result, crypto, model::check_id, recovery::COMMIT_UNCERTAIN};
use std::path::Path;
use zeroize::Zeroizing;

const RECOVERY: &[u8; 8] = b"VLTRCV\x01\x01";

/// A secret for one recovery kit. Anyone with both can read and write every
/// enrolled group. Dropping the key wipes its allocation. The host must protect
/// and clear any copies it makes.
pub struct RecoveryKey(Box<Zeroizing<[u8; 32]>>);

impl RecoveryKey {
    /// Generate a fresh random key before each enrollment.
    pub fn generate() -> Result<Self> {
        crypto::init()?;
        let mut key = Box::new(Zeroizing::new([0; 32]));
        crypto::random(key.as_mut_slice());
        if **key == [0; 32] {
            return Err(INVALID);
        }
        Ok(Self(key))
    }

    /// Import the exact 32 bytes saved at enrollment. Never use a passphrase here.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 || bytes == [0; 32] {
            return Err(INVALID);
        }
        let mut key = Box::new(Zeroizing::new([0; 32]));
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    /// Borrow the raw secret for separate, protected storage.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Keyring {
    /// Write and reopen a new encrypted kit containing exactly the selected grants.
    /// First store a fresh [RecoveryKey] separately and retain a trusted copy of
    /// [Self::vault_id]. This keeps the key available if the response is lost.
    ///
    /// The kit holds the vault ID and selected group IDs, names and keys.
    /// Back up encrypted objects and approved versions independently.
    /// Later grants require a new enrollment.
    /// On [COMMIT_UNCERTAIN] the kit was published but could not be confirmed.
    pub fn enroll_recovery(&self, group_ids: &[&str], kit: &Path, key: &RecoveryKey) -> Result<()> {
        let selected = self.subset(group_ids)?;
        selected.save_with(kit, key.expose(), RECOVERY)?;
        let reopened = Self::open_kit(kit, key, self.vault_id()).map_err(|_| COMMIT_UNCERTAIN)?;
        if !reopened.same_grants(&selected) {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(())
    }

    fn open_kit(kit: &Path, key: &RecoveryKey, expected_vault_id: &str) -> Result<Self> {
        check_id(expected_vault_id)?;
        let recovered = Self::open_with(kit, key.expose(), RECOVERY)?;
        if recovered.vault_id() != expected_vault_id {
            return Err("wrong_vault");
        }
        if recovered.groups().next().is_none() {
            return Err(INVALID);
        }
        Ok(recovered)
    }

    /// Recover the enrolled grants into a fresh keyring file under a new password.
    /// Supply the vault ID from an independent trusted record. It identifies the
    /// vault but cannot detect an older kit for the same vault.
    ///
    /// Recovery leaves all previous keyrings and kits usable. It neither rotates
    /// group keys nor restores missing objects.
    pub fn recover(
        kit: &Path,
        key: &RecoveryKey,
        expected_vault_id: &str,
        destination: &Path,
        new_password: &[u8],
    ) -> Result<Self> {
        if new_password.is_empty() {
            return Err("empty_password");
        }
        let recovered = Self::open_kit(kit, key, expected_vault_id)?;
        recovered.save_as(destination, new_password)?;
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UNSUPPORTED;
    use std::fs;

    #[test]
    fn import_requires_exact_nonzero_key_material() -> Result<()> {
        for bytes in [&[1; 31][..], &[1; 33], &[0; 32]] {
            assert!(matches!(RecoveryKey::from_bytes(bytes), Err(INVALID)));
        }
        let key = RecoveryKey::generate()?;
        let imported = RecoveryKey::from_bytes(key.expose())?;
        assert!(key.expose() == imported.expose());
        assert!(key.expose() != RecoveryKey::generate()?.expose());
        Ok(())
    }

    #[test]
    fn only_enrolled_grants_survive_recovery() -> Result<()> {
        let mut all = Keyring::new()?;
        let first = all.add_group("First")?;
        let private = all.add_group("Private")?;
        let last = all.add_group("Last")?;
        let dir = std::env::temp_dir().join(format!("vault-kit-{}", all.vault_id()));
        crate::platform::create_test_dir(&dir);
        let kit = dir.join("kit");
        let destination = dir.join("recovered");
        let key = RecoveryKey::generate()?;
        let stored = RecoveryKey::from_bytes(key.expose())?;
        let id = all.vault_id().to_owned();
        let selected = all.subset(&[&last, &first])?;
        assert_eq!(all.enroll_recovery(&[], &kit, &key), Err(INVALID));
        assert_eq!(
            selected.enroll_recovery(&[&first, &private], &kit, &key),
            Err("group_unavailable")
        );
        assert!(!kit.exists());
        all.enroll_recovery(&[&last, &first], &kit, &key)?;
        assert_eq!(
            all.enroll_recovery(&[&private], &kit, &key),
            Err("output_exists")
        );
        drop(all);
        drop(key);

        let password = b"synthetic replacement";
        let recovered = Keyring::recover(&kit, &stored, &id, &destination, password)?;
        let reopened = Keyring::open(&destination, password)?;
        for ring in [&recovered, &reopened] {
            assert_eq!(ring.vault_id(), id);
            assert!(ring.groups().eq(selected.groups()));
            for group in [&first, &last] {
                assert!(ring.grant(group)?.key == selected.grant(group)?.key);
            }
            assert!(matches!(ring.grant(&private), Err("group_unavailable")));
        }
        assert!(matches!(
            Keyring::recover(&kit, &stored, &id, &destination, b"different"),
            Err("output_exists")
        ));
        fs::remove_file(destination).unwrap();
        fs::remove_file(kit).unwrap();
        fs::remove_dir(dir).unwrap();
        Ok(())
    }

    #[test]
    fn failed_recovery_never_publishes_a_keyring() -> Result<()> {
        let mut ring = Keyring::new()?;
        let group = ring.add_group("Synthetic")?;
        let id = ring.vault_id();
        let dir = std::env::temp_dir().join(format!("vault-kit-{id}"));
        crate::platform::create_test_dir(&dir);
        let kit = dir.join("kit");
        let ordinary = dir.join("ordinary");
        let destination = dir.join("recovered");
        let key = RecoveryKey::generate()?;
        ring.enroll_recovery(&[&group], &kit, &key)?;
        ring.save_as(&ordinary, key.expose())?;
        assert!(matches!(
            Keyring::open(&kit, key.expose()),
            Err(UNSUPPORTED)
        ));
        let recover = |path: &Path, key: &RecoveryKey, expected: &str, password: &[u8]| {
            Keyring::recover(path, key, expected, &destination, password)
        };
        let password = b"new";
        assert!(matches!(
            recover(&ordinary, &key, id, password),
            Err(UNSUPPORTED)
        ));
        assert!(matches!(
            recover(&kit, &key, id, b""),
            Err("empty_password")
        ));
        assert!(matches!(
            recover(&kit, &RecoveryKey::generate()?, id, password),
            Err("authentication_or_crypto_failed")
        ));
        assert!(matches!(
            recover(&kit, &key, Keyring::new()?.vault_id(), password),
            Err("wrong_vault")
        ));
        let mut bytes = fs::read(&kit).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&kit, bytes).unwrap();
        assert!(matches!(
            recover(&kit, &key, id, password),
            Err("authentication_or_crypto_failed")
        ));
        assert!(!destination.exists());
        fs::remove_file(ordinary).unwrap();
        fs::remove_file(kit).unwrap();
        fs::remove_dir(dir).unwrap();
        Ok(())
    }
}
