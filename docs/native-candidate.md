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

## Check the bridge

Run `python3 -I -B bindings/c/tests/check.py` from the repository root with cached Rust dependencies, a C11 compiler and .NET 10. The [fixture](../bindings/c/tests/support/fixture.rs) makes a [CompactLogin](compact-login.md) directory and copies the same saved catalog to a package. The [C probe](../bindings/c/tests/probe.c) checks field identity and refusal cases. The [.NET probe](../bindings/c/tests/dotnet/Program.cs) tests a declined journal, retry, stale handles and reopening. Its journal is a test file. These checks cannot establish how a deployed host protects checkpoints or enforces permissions.
