//! Run with `cargo run --release --frozen --example merge`. Uses only the public Shop fixture.
use std::{env, fs, path::Path};
use vault::sync::{Conflict, Merge, merge};
use vault::{Edit, INVALID, IO, Result, Vault};

const PASSWORD: &[u8] = b"public-test-only-vault-01";

fn main() -> Result<()> {
    // Both copies start at this exact authenticated snapshot.
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("example/Shop.vault");
    let base = Vault::open(&file, PASSWORD)?;
    let mut local = Vault::open(&file, PASSWORD)?;
    let mut incoming = Vault::open(&file, PASSWORD)?;

    // Shop has one project. Its dev and prod variables point to separate records.
    let metadata = serde_json::to_value(base.inspect()).map_err(|_| INVALID)?;
    let project = metadata["projects"][0]["id"].as_str().ok_or(INVALID)?;
    let dev = base.lookup(project, "dev", "PAYMENTS_KEY")?;
    let prod = base.lookup(project, "prod", "PAYMENTS_KEY")?;
    let dev_target = base.target(dev.owner)?;
    let prod_target = base.target(prod.owner)?;
    local.edit(&dev_target, dev.field_id, Edit::Rotate("synthetic-dev"))?;
    incoming.edit(&prod_target, prod.field_id, Edit::Rotate("synthetic-prod"))?;

    let Merge::Merged(draft) = merge(&base, &local, &incoming)? else {
        return Err("unexpected_conflict");
    };
    let expected = local.target(dev.owner)?;
    let path = env::temp_dir().join(format!("vault-merge-{}.vault", expected.current));
    draft.save_as(&path, PASSWORD)?;
    let reopened = Vault::open(&path, PASSWORD);
    fs::remove_file(path).map_err(|_| IO)?;
    let reopened = reopened?;
    assert!(reopened.target(dev.owner)? == expected);
    assert!(reopened.target(prod.owner)? == incoming.target(prod.owner)?);
    println!("Reopened a merged file with both independent revisions.");

    // Start again from the original branches, with a competing change to dev.
    incoming.edit(&dev_target, dev.field_id, Edit::Rotate("synthetic-other"))?;
    let Merge::Conflicts(items) = merge(&base, &local, &incoming)? else {
        return Err("expected_conflict");
    };
    assert!(items == [Conflict::Record(dev.owner)]);
    println!("The competing edits require review. No second file was written.");
    Ok(())
}
