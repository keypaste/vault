# Atomic field batches

Use synthetic data only. A batch changes a single record in memory. A failed step or a size limit leaves the whole snapshot unchanged. Save or commit the vault separately to persist a successful batch.

`Vault::create_record_with_fields` creates one revision with no history. An empty input creates an empty record. `Vault::edit_fields` checks the vault, record and current revision in the supplied target. A successful edit moves the previous revision into history once. An empty edit fails with `invalid_data`.

Use a batch when the changes belong to one revision. Use separate edits when the owner needs to revisit intermediate states. Adding 50 fields individually to an empty record retains 50 earlier revisions with 1,225 field copies between them. Adding all 50 in one batch retains only the original empty revision. Both paths preserve any history that already existed.

```rust
use vault::{FieldKind, Result, Vault};
use vault::batch::{FieldEdit, NewField};

fn main() -> Result<()> {
    let mut vault = Vault::new()?;
    let first = vault.create_record_with_fields("Deployment", &[
        NewField { kind: FieldKind::Secret, label: "Token", value: "synthetic-a" },
        NewField { kind: FieldKind::Text, label: "Host", value: "example.invalid" },
    ])?;
    let token = &first.new_ids[0];
    let host = &first.new_ids[1];
    let next = vault.edit_fields(&first.target, &[
        FieldEdit::Rotate { id: token, value: "synthetic-b" },
        FieldEdit::Rename { id: host, label: "Server" },
    ])?;
    let review = vault.review(&next.target, &first.target.current)?;
    vault.restore(&review)?;
    vault.lock();
    Ok(())
}
```

Steps run in order. Each label must be unique at that step. You can rename and rotate the same field together. A later rotation wins, even when the final value matches the original. A rename to the same label fails. After a deletion or replacement, referring to the old ID again fails the batch.

`new_ids` contains one ID for each addition or replacement in input order. A replacement keeps its label and kind. Bindings to removed IDs stay broken until explicitly repaired. Reviewed restore requires the same field identities and kinds in both revisions.

Each step allows up to 256 current fields. A record can retain 256 prior revisions. The engine never prunes history automatically.

The 8 MiB limit applies to the encoded snapshot. History, escaped strings and base64 data all count. The first batch after opening the vault or making a different kind of edit counts the whole snapshot. Consecutive batches reuse that count and measure only the new record or revision. Only final field values are copied into the new revision. The caller owns the original inputs.
