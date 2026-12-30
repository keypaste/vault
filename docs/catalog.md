# Records, attachments and project bindings

Use synthetic data only. A trusted host can inspect record and project IDs through the serializable metadata view. The application controls authorization and delivery.

## Repair an assignment from Rust

A binding selects a field by record ID, field ID and kind. Renaming a field or rotating its value preserves that identity. Deleting or replacing it leaves the old assignment available for review. Reusing a label cannot reconnect it.

```rust
use vault::{BindingKey, Edit, FieldKind, Result, Vault};

fn main() -> Result<()> {
    let mut vault = Vault::new()?;
    let record = vault.create_record("Deployment")?;
    let token = vault.add_field(&record, FieldKind::Secret, "Token", "synthetic-a")?;
    let project = vault.create_project("Build")?;
    let key = BindingKey {
        vault: &record.vault,
        project: &project,
        stage: "dev",
        variable: "TOKEN",
    };
    let selected = vault.target(&record.owner)?;
    vault.bind(key, &selected, &token)?;
    vault.edit(&selected, &token, Edit::Delete)?;
    assert_eq!(vault.lookup(&project, "dev", "TOKEN").err(), Some("broken_field"));

    let old = vault.binding_target(key)?;
    let current = vault.target(&record.owner)?;
    let new_id = vault.add_field(&current, FieldKind::Secret, "Token", "synthetic-b")?;
    let updated = vault.target(&record.owner)?;
    vault.rebind(key, &old, &updated, &new_id)?;
    assert_eq!(vault.lookup(&project, "dev", "TOKEN")?.field_id, new_id);
    vault.lock();
    Ok(())
}
```

Keep the reviewed target while deciding on an edit. A stale revision fails. After a successful record edit, `target` returns the new revision. `bind` refuses an occupied key. `rebind` and `unbind` compare all three parts of the previous assignment. Rebinding pins the chosen current field's kind, which may differ from the old kind. Unbinding removes only the assignment. These checks compare the supplied snapshot and cannot detect other copies or a change that returned to the same assignment.

## Reading and saving

- `serde_json::to_value(vault.inspect())` gives a Rust host the metadata view, including history and broken bindings. Opaque settings are preserved without exposing them.
- `vault.record_by_title(title)?` returns a target and an iterator over field IDs, labels and kinds in stored order. It matches only exact current titles. No match returns `missing_title` and multiple matches return `ambiguous_title`. Keep the target and copy the chosen field ID before editing.
- `vault.field_value(&target, field_id)?.expose()` borrows the exact current string. `vault.attachment_bytes(&target, id)?.expose()` borrows the exact current bytes. The host controls any further copies.
- Use `vault.historical(&target, revision_id)?` to read a retained revision. See [history review](history.md) before removing revisions. Whole-record restore requires the same field identities and kinds in both revisions.
- The example works in memory. To persist edits, call `vault.save_as(path, password_bytes)?` before `lock()`. Saving checks the full encoded size including retained history. A failed save leaves the in-memory edits available and the source file intact.
