# Review and remove retained revisions

Use synthetic data only. An unlocked vault contains earlier values and file bytes, including deleted fields. A trusted host can select a historical revision by record and revision IDs from `vault.inspect()`. Times can coincide. A field or attachment ID selects content only within the chosen revision.

A record can retain 256 revisions alongside its current one. An edit that would add another returns `history_full`. The owner decides whether to remove any of them. Nothing expires automatically.

```rust
use vault::{Edit, Result, Vault};

fn main() -> Result<()> {
    let mut vault = Vault::new()?;
    let first = vault.create_record("Notes")?;
    let file = vault.attach(&first, "notes.bin", b"draft")?;
    let old = vault.target(&first.owner)?;
    vault.edit(&old, &file, Edit::File(b"final"))?;
    let current = vault.target(&first.owner)?;

    let prior = vault.historical(&current, &old.current)?;
    assert_eq!(prior.attachment_bytes(&file)?.expose(), b"draft");
    let review = vault.review_prune(&current, &[&old.current])?;
    assert!(review.target() == &current);
    assert!(review.selected().map(|row| row.id()).eq([old.current.as_str()]));
    assert_eq!(review.remaining(), 1);
    assert_eq!(review.released_bytes(), 5);

    // In an application, apply only after the owner approves these effects.
    review.apply();
    assert_eq!(vault.attachment_bytes(&current, &file)?.expose(), b"final");
    Ok(())
}
```

`historical` reads a retained revision even when changes to field identities prevent whole-record restore. Call `field_value(id)?.expose()` or `attachment_bytes(id)?.expose()` on that revision only when disclosure is authorized. The host is responsible for any copies.

`review_prune` checks the vault, record and current revision. An empty selection, duplicate, current ID or missing historical ID rejects the entire selection with `invalid_selection`. Check the target and every row in `selected()` before applying. `released_blobs()` lists only blobs losing their last reference across all records and revisions. `released_bytes()` counts raw file bytes once per released blob. The encrypted file size also depends on metadata and encoding.

The review borrows the whole draft exclusively. The host can read the selected revisions through it. Drop the review to cancel. Applying consumes the review, preserves the current target and leaves other history and bindings intact.

Review again after reopening. Another writer with the password can change content under the same IDs. The application is responsible for obtaining approval for the actual revisions shown.

## Save the result

The change is in memory until a verified save. Use `vault.save_as(path, password)` for a fresh copy. With a local editor use `editor.vault_mut().review_prune(...)` and, after approval and application, `editor.commit(backup_path, password)`. The draft borrow cannot prevent another writer from changing the file. If the commit reports a stale snapshot, reopen and review again.

Earlier files and backups can still contain removed data. A restore receipt cannot reconstruct a removed revision. It remains usable wherever the reviewed current and historical revisions and their referenced bytes still match.
