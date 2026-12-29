# Merge offline vault copies

Use synthetic data only. Run `cargo run --release --frozen --example merge` from the repository root. The [Rust example](../examples/merge.rs) opens the public Shop fixture three times, edits separate records, saves and reopens a temporary file, then removes it. A second attempt changes the same record on both sides and reports a conflict.

## Host workflow

1. Keep the last encrypted snapshot accepted by both sides as the shared base. Authenticate the base and each copy with `Vault::open` and its own password. The copies can also include unsaved edits. Use the actual shared base. A matching vault ID cannot prove ancestry, freshness or approval. Anyone with a password can rewrite a snapshot or replay an old one.
2. Call `vault::sync::merge(&base, &local, &incoming)?`. The function borrows all three unlocked vaults. It never edits a source, publishes a file or contacts another device.
3. On `Merge::Merged(draft)`, review the result and call `draft.save_as(fresh_path, password)?`. This draft is detached from any [local editor](recovery.md) and carries no local file version. Keep the originals until both sides accept the saved file. Use that file as the next shared base.
4. On `Merge::Conflicts(items)`, there is no draft. Keep both copies and the base. Show the affected records or assignments to an authorized reviewer. The conflicts borrow IDs or exact binding keys. Protect that metadata too. Record and file conflicts can prevent later binding checks, so review again after resolving them.

For divergent records, compare both revisions and their history, including attachments. The host can replay approved edits against a chosen copy using current targets. Keep the other copy for its original revisions. Replaying a value creates a new revision and cannot transfer the other branch's history. To [prune history](history.md), first agree on a single snapshot, review the removals there and establish a fresh shared base afterward.

## What can merge

- A record is one unit. Separate records merge. Identical changes count once. A longer revision chain must retain the shorter chain intact, including its current revision. Bringing a deleted field or attachment ID back after a gap requires review. Independent edits to different fields of one record conflict. Times, titles and labels never decide which value to keep.
- Every base record must retain its ID, the exact base revisions in their original order and every blob they reference. Removing a base revision or changing its content or attachment bytes causes a conflict. A merge cannot detect a revision absent from all three inputs, such as an edit made and pruned between snapshots.
- Each assignment uses the exact project ID, stage and variable. Separate keys merge independently, including removals. Different edits to one key conflict. Deleting or replacing a field can leave its existing bindings broken for repair. A merge refuses to reconnect a broken assignment or break a newly selected target. A rotation keeps the field ID, so the assignment follows its new value.
- Project titles can change independently of bindings. Removing a project, changing opaque settings on an existing object or adding different owners under the same ID causes a conflict. New owners retain all their settings.
- Existing rows keep their order. Additions append in each side's order. When either side's next addition can come first, the smaller ID or exact binding key comes first. Incompatible orders conflict.

A different vault returns `wrong_vault`. Invalid input or output returns `invalid_data`. Unsupported features, array limits and the complete 8 MiB encoded size are checked on all three inputs and the merged result. Exceeding these limits returns `unsupported_format_or_limit`. No error returns a partial draft. The host handles transport, access control, conflict decisions and coordination between writers.
