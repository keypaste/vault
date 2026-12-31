# Opening a saved vault and refreshing a field

Use invented data in a trusted process pending [security review](../SECURITY.md). The [C header](../bindings/c/include/vault.h) adds `vlt_open_file` and `vlt_refresh` to ABI 1. Existing signatures, buffer sizes and status codes stay the same. Older ABI 1 libraries lack these exports. Check for both symbols or ship the matching library.

## Choose the store explicitly

Use `vlt_open` for a private directory and `vlt_open_file` for a [single package](package-format.md) in a private directory. Both open one password-protected group in an existing private vault. The host supplies the owner, vault and group IDs and an independently retained root checkpoint. A copy paired with its own old checkpoint can still authenticate. Keep the latest accepted checkpoint separate from the store.

Opening a package through this bridge checks every packet’s digest. Saving an edit replaces the complete file and retains earlier encrypted objects. Allow room for the replacement and keep the whole file private. Both stores use the same [journal and recovery procedure](scoped.md#surviving-an-interruption).

## Recheck a saved selection

1. Use `vlt_find` for an initial, unambiguous choice. Keep its selection in trusted host storage. A selection identifies a particular revision of a literal field.
2. If another writer saved changes, lock the obsolete handle and reopen against the independently accepted checkpoint. Refresh cannot advance a handle to a different root.
3. Call `vlt_refresh(handle, saved, current)` with separate selection buffers. It checks the owner, vault and group, then looks up the current record and field by ID. A rename preserves the target. A replacement that reuses a name has a different ID. Failure clears the output. Never retry by name.
4. On success only the revision can differ. Review permission for the current field before accepting it. The old revision must be nonzero, but refresh neither reads it nor proves ancestry. A successful refresh conveys no authority to use a new value. Policies that depend on names or their history need separate checks through the Rust API.
5. Pass the accepted selection to `vlt_read` or `vlt_edit`. Both still require the exact current revision. An edit blocks refresh until saved or discarded. After a successful `vlt_save`, keep the returned checkpoint and the edit’s new selection.

Refresh rejects missing or trashed targets, conflicting revisions, references and stale handles. It exposes no historical views. A caller that needs an older version must use the Rust history API.

An empty password is a valid value. A zero-capacity `vlt_read` with a null output pointer returns `VLT_OK` and a length of zero for that value. A nonempty value returns `VLT_SMALL` and the required length. Always check the status before interpreting the length.

## Save a literal edit

`vlt_edit` replaces one field's bytes. It clears that field's supplier and supply time even if the replacement bytes are identical. Search terms are declared separately. Changing `UserName` leaves the previous search username in place, so a lookup by the new value can miss the record. Use the Rust API to change the field and its search terms together.

Serialize writers and pass a journal callback to every `vlt_save`. A clean save returns the current pin without invoking the callback. For an edit, persist the base and candidate pins together in one atomic operation in protected storage separate from the vault. Return zero only after that operation succeeds. A refusal returns `VLT_JOURNAL` and leaves the edit ready to retry.

On `VLT_UNCERTAIN`, keep both journaled pins and call `vlt_lock`. Reopen the same store and group against the retained pins. Only accept a pin that reopens successfully. The base means the old revision remains current. The candidate means the edit was published. If neither opens, keep the journal and investigate before writing again.

## Check the bridge

Run `python3 -I -B bindings/c/tests/check.py` from the repository root with cached Rust dependencies, a C11 compiler and .NET 10. The [fixture](../bindings/c/tests/support/fixture.rs) makes a [CompactLogin](compact-login.md) directory and copies the same saved catalog to a package. The [C probe](../bindings/c/tests/probe.c) checks field identity, refusals and reading an empty password after a save and reopen. The [.NET probe](../bindings/c/tests/dotnet/Program.cs) checks clean saves, a declined journal, retry and stale handles. After reopening, it checks a saved selection and its original password bytes in the other group. The runner checks the saved catalog prefix, predecessor and retained packets in both stores.

Run `cargo test --frozen -p vault-ffi --lib` for the [recovery check](../bindings/c/src/state/recovery.rs). It simulates a lost reply before and after publication in each store and checks the reopened revision and its history. The synthetic journals and simulated failures cannot establish power-loss durability or how a deployed host protects checkpoints and enforces permissions.
