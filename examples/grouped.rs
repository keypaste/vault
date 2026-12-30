//! Two simulated devices, one local provider, synthetic records only.
mod grouped_support;
use std::path::Path;
use vault::{
    BindingKey, Edit, FieldKind, Result,
    grouped::{Conflict, DirectoryStore, Group, Keyring, Refresh},
    recovery::STALE,
};

fn main() -> Result<()> {
    grouped_support::run(demonstrate)
}

fn demonstrate(dir: &Path, mut keys: Keyring) -> Result<()> {
    let store = DirectoryStore::open(dir)?;
    let shop = keys.add_group("Shop")?;
    let private = keys.add_group("Personal")?;
    let mut laptop = Group::new(&keys, &shop)?;
    let payments = laptop.vault_mut().create_record("Payments")?;
    let field =
        laptop
            .vault_mut()
            .add_field(&payments, FieldKind::Secret, "Token", "synthetic-first")?;
    let payments = laptop.vault().target(&payments.owner)?;
    let mail = laptop.vault_mut().create_record("Mail")?;
    let project = laptop.vault_mut().create_project("Store")?;
    let binding = BindingKey {
        vault: &shop,
        project: &project,
        stage: "dev",
        variable: "TOKEN",
    };
    laptop.vault_mut().bind(binding, &payments, &field)?;
    let file = laptop.attach_external(&store, &mail, "instructions.txt", b"synthetic note")?;
    let set = laptop
        .codes_mut()
        .issue(&mail.owner, &["example-a", "example-b"])?;
    let start = laptop.commit(&store)?;

    // Simulate a second device that holds only the Shop grant.
    let limited = keys.subset(&[&shop])?;
    let other = DirectoryStore::open(dir)?;
    assert!(matches!(
        Group::open(&limited, &private, &other),
        Err("group_unavailable")
    ));
    let mut tablet = Group::open_pinned(&limited, &shop, &other, &start.version)?;
    let code = tablet.codes().inspect(&mail.owner)?.codes[0].id.to_owned();
    assert_eq!(
        tablet.codes().select(&mail.owner, &set, &code)?,
        "example-a"
    );
    // The synthetic website accepted this code.
    tablet.codes_mut().confirm_use(&mail.owner, &set, &code)?;
    tablet.vault_mut().retitle(&mail, "Shop mail")?;
    laptop
        .vault_mut()
        .edit(&payments, &field, Edit::Rename("API token"))?;
    let delta = laptop.commit(&store)?;
    assert_eq!((delta.changed_records, delta.written_objects), (1, 2));
    println!(
        "Renaming a field uploaded one record and one manifest ({} bytes) plus the head.",
        delta.written_bytes
    );

    // The tablet reconnects. Review conflicts before attempting another save.
    assert_eq!(tablet.commit(&other), Err(STALE));
    assert!(tablet.refresh(&other)? == Refresh::Updated);
    let merged = tablet.commit(&other)?;
    assert_eq!(merged.changed_records, 1);
    assert!(laptop.refresh(&store)? == Refresh::Updated);
    assert_eq!(
        laptop.vault().lookup(&project, "dev", "TOKEN")?.field_id,
        field
    );
    assert_eq!(
        laptop.vault().record_by_title("Shop mail")?.0.owner,
        mail.owner
    );
    assert_eq!(laptop.codes().inspect(&mail.owner)?.used, 1);
    assert_eq!(
        laptop.read_external(&store, &mail.owner, &file)?.as_slice(),
        b"synthetic note"
    );
    println!(
        "Both edits survived. The reference resolves, the code stays used and the file opens."
    );

    let current = laptop.vault().target(&payments.owner)?;
    laptop
        .vault_mut()
        .edit(&current, &field, Edit::Rotate("synthetic-left"))?;
    tablet
        .vault_mut()
        .edit(&current, &field, Edit::Rotate("synthetic-right"))?;
    laptop.commit(&store)?;
    assert!(tablet.refresh(&other)? == Refresh::Conflicts(vec![Conflict::Record(payments.owner)]));
    assert_eq!(tablet.version(), Some(merged.version.as_str()));
    println!("Competing rotations require review. The tablet's unsaved draft is intact.");
    Ok(())
}
