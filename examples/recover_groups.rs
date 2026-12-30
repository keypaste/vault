//! Run with `cargo run --frozen --features grouped-experiment --example recover_groups`.
//! Synthetic data only. On Windows use a private temporary directory with restricted access.
mod grouped_support;
use std::path::Path;
use vault::grouped::{DirectoryStore, Group, Keyring, RecoveryKey};
use vault::{FieldKind, INVALID, Result};

fn main() -> Result<()> {
    grouped_support::run(demonstrate)?;
    println!("Recovered the latest Shop token. The Personal group stayed locked.");
    Ok(())
}

fn demonstrate(dir: &Path, mut keys: Keyring) -> Result<()> {
    let store = DirectoryStore::open(dir)?;
    let shop = keys.add_group("Shop")?;
    let personal = keys.add_group("Personal")?;
    keys.save_as(&dir.join("original"), b"synthetic old password")?;

    let mut work = Group::new(&keys, &shop)?;
    let account = work.vault_mut().create_record("Payments")?;
    work.commit(&store)?;
    let mut private = Group::new(&keys, &personal)?;
    private.vault_mut().create_record("Mail")?;
    private.commit(&store)?;

    // Memory stands in for separate protected storage of the key and trusted vault ID.
    let key = RecoveryKey::generate()?;
    let vault_id = keys.vault_id().to_owned();
    let kit = dir.join("kit");
    keys.enroll_recovery(&[&shop], &kit, &key)?;

    // The kit grants access to later commits. Keep the approved version independently.
    work.vault_mut()
        .add_field(&account, FieldKind::Secret, "Token", "synthetic-token")?;
    let approved = work.commit(&store)?.version;
    drop((work, private, keys, store));

    // Simulate a fresh device with the old password forgotten and the encrypted store intact.
    let destination = dir.join("replacement");
    let password = b"synthetic new password";
    Keyring::recover(&kit, &key, &vault_id, &destination, password)?;
    drop(key);
    let recovered = Keyring::open(&destination, password)?;
    let store = DirectoryStore::open(dir)?;
    let group = Group::open_pinned(&recovered, &shop, &store, &approved)?;
    let (account, mut fields) = group.vault().record_by_title("Payments")?;
    let token = fields.find(|field| field.label == "Token").ok_or(INVALID)?;
    if group.vault().field_value(&account, token.id)?.expose() != "synthetic-token" {
        return Err("unexpected_token");
    }
    match Group::open(&recovered, &personal, &store) {
        Err("group_unavailable") => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err("unexpected_group_access"),
    }
}
