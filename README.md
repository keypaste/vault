# Keypaste Vault

**Experimental. Use synthetic data only.** This Rust library reads and writes portable encrypted [v1 vaults](FORMAT.md). It has had no production security assessment. Read the [security boundaries](SECURITY.md) before integrating it.

One file contains records, typed fields, retained revisions, attachments, project references and opaque settings. A project binding identifies a field by record ID, field ID and kind. Renaming a field preserves its bindings. Replacing or deleting it leaves an explicit broken reference for the application to repair.

## Integrate the engine

Check out the `vault-engine` branch in a directory named `vault`. From a sibling Rust project, add the package as a local Cargo dependency. For a reproducible build, pin the reviewed revision in the host project. The library targets Unix and links the system installation of libsodium. The checked configuration is Apple Silicon macOS, Rust 1.99.1 and Homebrew libsodium 1.0.22 under `/opt/homebrew/lib`.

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

An unlocked `Vault` gives the host access to the full snapshot. Keep it inside trusted code. Treat names and field contents as data. A binding describes a relationship and confers no permission. The package exposes a Rust API. A host using another language supplies its own binding and controls object lifetime and memory ownership.

## Open, edit and save

1. Use `Vault::new()` for an empty in-memory snapshot or `Vault::open(path, password)` for an authenticated file. The caller supplies exact nonempty password bytes.
2. Inspect metadata with `vault.inspect()` and retain the reviewed record's `Target`. Use current IDs for edits. Read values and bytes only when the application has authorized it.
3. Call `vault.save_as(path, password)` with a fresh destination. The engine checks the full encoded size, encrypts with a fresh salt and nonce, synchronizes the temporary file, compares the bytes and authenticates the read-back before linking the new name.
4. For an existing file shared by cooperating local editors, use `LocalVault::open` before making changes. Edit its draft and call `commit` with a fresh backup path. Follow the [recovery guide](docs/recovery.md) if a save is refused or its outcome is uncertain.
5. Call `lock()` or drop the unlocked object. The host remains responsible for any copies of plaintext.

The 8 MiB plaintext limit includes JSON overhead, history and encoded attachments. In-memory edits can exceed the final file limit. Keep the last confirmed file so the host can reopen it and replay smaller edits. `Vault::change_password` writes a fresh copy. Older files, backups and receipts still open with their original passwords.

## Exact restore after restart

`Vault::review` captures a record's current and selected historical revisions and referenced bytes. Save the encrypted receipt with `Review::save_as`. After reopening with `Review::open`, compare `target()` and `selected()` with the choice retained by the host. A different valid receipt can select a different restore. Ask for a fresh review if the choice differs.

`Vault::restore` rechecks content and identity before making a new current revision. History browsing exposes metadata. This implementation requires matching field IDs and kinds across the two revisions. Save the changed vault separately. A receipt cannot prove human approval.

## Verify

With the installed toolchain, libsodium and locked dependencies already in the Cargo cache, run these checks from the repository root. On a new machine, fetch the locked dependencies once with `cargo fetch --locked`.

```sh
cargo fmt --all -- --check
cargo clippy --frozen --release --all-targets -- -D warnings
cargo test --frozen --release -- --test-threads=1
cargo build --frozen --release --lib
```

The suite covers the [v1 test vectors](vectors/README.md), an existing [synthetic example](example/Shop.vault), record identity, exact restores, interrupted commits and competing editors. Rerun it after changing the decoder, writer, edit rules or persistence protocol. A passing run cannot establish power-loss durability or the safety of an integrating application.

## License

The engine, specification, documentation and synthetic fixtures use the [MIT License](LICENSE). Dependencies retain their own licenses.
