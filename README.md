# Keypaste Vault

**Experimental. Use synthetic data only.** This Rust library has had no production security assessment. Read the [security boundaries](SECURITY.md) before integrating it.

The optional `scoped-experiment` feature adds [independently locked groups](docs/scoped.md), signed versions and offline merges. It uses a [separate format](docs/scoped-format.md) and requires libsodium with X-Wing support. A [native interface](docs/scoped.md#native-interface) lets a trusted host access one group at a time.

The default [v1 format](FORMAT.md) stores a complete snapshot in one file. It contains records, typed fields, retained revisions, attachments, project references and opaque settings. A project binding identifies a field by record ID, field ID and kind. Renaming a field preserves its bindings. Replacing or deleting it leaves an explicit broken reference for the application to repair.

## Integrate the v1 engine

The default branch is `main`. Check out the revision you intend to use in a directory named `vault`. From a sibling Rust project, add the package as a local Cargo dependency. For a reproducible build, pin the reviewed revision in the host project. The library links the system installation of libsodium. Set `SODIUM_LIB_DIR` to use a specific library directory. The checked configuration is Apple Silicon macOS, Rust 1.99.1 and Homebrew libsodium 1.0.22 under `/opt/homebrew/lib`.

```toml
[dependencies]
vault = { path = "../vault" }
```

If the host uses `serde_json::to_value(vault.inspect())` to browse metadata, add `serde_json = "1"` to its own dependencies.

The [integration test](tests/host.rs) calls the public API as an external Rust consumer. It creates a file, opens it in another session, resolves a field, edits it and verifies a backup. The [record guide](docs/catalog.md) includes a runnable binding repair.

| Responsibility | Where it belongs |
|---|---|
| File bytes, identity rules and required validation | [v1 specification](FORMAT.md) |
| Authentication of file contents, record edits, binding resolution and verified writes | [Rust library](src/lib.rs) |
| Coordinating saves in a trusted local directory and reopening a reviewed backup | [Local recovery](docs/recovery.md) |
| Password entry, user identity, permissions, recipient selection, secret delivery, project execution, audit policy and sync | Integrating application |

An unlocked `Vault` gives the host access to the full snapshot. Keep it inside trusted code. Treat names and field contents as data. A binding describes a relationship and confers no permission. The v1 package exposes a Rust API. A v1 host using another language supplies its own binding and controls object lifetime and memory ownership.

## Open, edit and save

1. Use `Vault::new()` for an empty in-memory snapshot or `Vault::open(path, password)` for an authenticated file. The caller supplies exact nonempty password bytes.
2. Inspect metadata with `vault.inspect()` and retain the reviewed record's `Target`. Use current IDs for edits. Read values and bytes only when the application has authorized it.
3. Call `vault.save_as(path, password)` with a fresh destination. The engine checks the full encoded size, encrypts with a fresh salt and nonce, synchronizes the temporary file, compares the bytes and authenticates the read-back before linking the new name.
4. For an existing file shared by cooperating local editors, use `LocalVault::open` before making changes. Edit its draft and call `commit` with a fresh backup path. Follow the [recovery guide](docs/recovery.md) if a save is refused or its outcome is uncertain.
5. Call `lock()` or drop the unlocked object. The host remains responsible for any copies of plaintext.

The 8 MiB plaintext limit includes JSON overhead, history and encoded attachments. Ordinary in-memory edits can exceed the final file limit. Keep the last confirmed file so the host can reopen it and replay smaller edits. `Vault::change_password` writes a fresh copy. Older files, backups and receipts still open with their original passwords.

## Choose an operation

| Task | Rust API | Effect |
|---|---|---|
| Import a record with its initial fields | [`create_record_with_fields`](docs/batch.md) | Creates one current revision with no empty predecessor. |
| Change several fields on one record | [`edit_fields`](docs/batch.md) | Checks the complete result, then applies every change together and retains one prior revision. A refusal leaves the draft unchanged. |
| Resolve project variables | [`lookup` or `binding_index`](docs/index.md) | Use a direct lookup for occasional queries. Build an optional in-memory index for repeated reads of one snapshot. |
| Examine an older version | [`historical`](docs/history.md) | Reads a selected revision and its attachments without restoring it. |
| Make room at the 256-revision history limit | [`review_prune`](docs/history.md) | Shows the exact versions and attachment bytes affected. Only `apply()` removes them. Dropping the review cancels the change. |

These operations leave the v1 format unchanged. A successful edit still needs a verified save. The host chooses when to save and which versions to keep.

## Exact restore after restart

`Vault::review` captures a record's current and selected historical revisions and referenced bytes. Save the encrypted receipt with `Review::save_as`. After reopening with `Review::open`, compare `target()` and `selected()` with the choice retained by the host. A different valid receipt can select a different restore. Ask for a fresh review if the choice differs.

`Vault::restore` rechecks content and identity before making a new current revision. This implementation requires matching field IDs and kinds across the two revisions. Removing the selected revision invalidates that restore. Save the changed vault separately. A receipt cannot prove human approval.

## Verify

With the installed toolchain, libsodium and locked dependencies already in the Cargo cache, run these checks from the repository root. On a new machine, fetch the locked dependencies once with `cargo fetch --locked`.

```sh
cargo fmt --all -- --check
cargo clippy --frozen --release --all-targets -- -D warnings
cargo test --frozen --release -- --test-threads=1
cargo build --frozen --release --lib
```

For the optional engine, see the [scoped checks](docs/scoped.md), [KeePass exchange test](docs/scoped.md#keepass-exchange) and [C and .NET probes](docs/scoped.md#native-interface).

The default suite covers the [v1 test vectors](vectors/README.md), an existing [synthetic example](example/Shop.vault), record identity, batch failure, history removal, lookup equivalence, exact restores, interrupted commits and competing editors. Rerun it after changing the decoder, writer, edit rules or persistence protocol. A passing run cannot establish power-loss durability or the safety of an integrating application.

Run `cargo bench --frozen --bench lookup` to compare direct and indexed reads. Include construction time and additional memory when deciding whether to build an index.

## License

The engine, specification, documentation and synthetic fixtures use the [MIT License](LICENSE). Dependencies retain their own licenses.
