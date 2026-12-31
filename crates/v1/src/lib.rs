//! Use synthetic data pending production review.
//!
//! A trusted host owns an unlocked v1 vault.
//!
//! Opening authenticates and validates the entire snapshot. Edits are in memory until
//! [`Vault::save_as`] publishes a fresh file or [`recovery::LocalVault::commit`] saves
//! local changes and keeps the previous file as a backup. Passwords are borrowed for
//! each operation. A host is responsible for its copies of passwords and revealed data.

pub mod batch;
mod catalog;
pub mod history;
pub mod index;
mod inspect;
mod model;
mod operations;
pub mod recovery;
#[cfg(test)]
mod shop;
mod storage;
#[cfg(test)]
#[path = "../../../tests/support/test_dir.rs"]
mod test_dir;
mod vault;

pub use catalog::{AttachmentBytes, BindingKey, BindingTarget, FieldKind, FieldValue};
pub use inspect::Inspection;
pub use model::Target;
pub use operations::{Edit, FILE_TOO_LARGE, Lookup};
pub use vault::{Review, Vault};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use vault_base::{Result, crypto};

    #[test]
    fn reopened_reviews_distinguish_the_expected_target_and_selection() -> Result<()> {
        let mut vault = Vault::new()?;
        let first = vault.create_record("Draft")?;
        vault.retitle(&first, "Revised")?;
        let middle = vault.target(&first.owner)?;
        vault.retitle(&middle, "Final")?;
        let current = vault.target(&first.owner)?;
        let other = vault.create_record("Separate")?;
        vault.retitle(&other, "Another revision")?;
        let separate = vault.target(&other.owner)?;

        let dir = std::env::temp_dir().join(format!("vault-test-{}", vault.id()));
        crate::test_dir::create_test_dir(&dir);
        let password = b"synthetic review";
        for (target, selected, expected) in [
            (&current, &first.current, true),
            (&current, &middle.current, false),
            (&separate, &other.current, false),
        ] {
            let path = dir.join(selected);
            vault.review(target, selected)?.save_as(&path, password)?;
            let receipt = Review::open(&path, password)?;
            fs::remove_file(path).unwrap();
            assert!(receipt.target() == target);
            assert_eq!(receipt.selected(), selected);
            assert_eq!(
                receipt.target() == &current && receipt.selected() == first.current,
                expected
            );
        }
        fs::remove_dir(dir).unwrap();
        Ok(())
    }

    #[test]
    fn password_change_preserves_the_authenticated_source_and_identity() -> Result<()> {
        let vault = Vault::new()?;
        let dir = std::env::temp_dir().join(format!("vault-test-{}", vault.id()));
        crate::test_dir::create_test_dir(&dir);
        let original = dir.join("original");
        let changed = dir.join("changed");
        let old = b"synthetic\x00\xff\n";
        let new = b" new synthetic ";
        assert_eq!(vault.save_as(&original, b""), Err("empty_password"));
        assert!(!original.exists());
        let digest = vault.save_identified(&original, old, crypto::fingerprint)?;
        let bytes = fs::read(&original).unwrap();
        assert_eq!(digest, crypto::fingerprint(&bytes)?);
        assert_eq!(
            Vault::change_password(&original, b"synthetic", &changed, new),
            Err("authentication_or_crypto_failed")
        );
        assert!(!changed.exists());
        Vault::change_password(&original, old, &changed, new)?;
        assert_eq!(fs::read(&original).unwrap(), bytes);
        let (reopened, read_digest) = Vault::open_identified(&changed, new, crypto::fingerprint)?;
        assert_eq!(
            read_digest,
            crypto::fingerprint(&fs::read(&changed).unwrap())?
        );
        assert_ne!(read_digest, digest);
        assert_eq!(reopened.id(), vault.id());
        assert!(reopened.snapshot.vault == vault.snapshot.vault);
        assert!(matches!(
            Vault::open(&changed, old),
            Err("authentication_or_crypto_failed")
        ));
        reopened.lock();
        fs::remove_file(changed).unwrap();
        fs::remove_file(original).unwrap();
        fs::remove_dir(dir).unwrap();
        Ok(())
    }
}
