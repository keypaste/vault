# Keypaste Vault

**Experimental. Use synthetic data only.** This Rust library reads and writes portable encrypted [v1 vaults](FORMAT.md). It has had no production security assessment. Read the [security boundaries](SECURITY.md) before integrating it.

One file contains records, typed fields, retained revisions, attachments, project references and opaque settings. A project binding identifies a field by record ID, field ID and kind. Renaming a field preserves its bindings. Replacing or deleting it leaves an explicit broken reference for the application to repair.

## Explore the engine

[Follow a token through the engine](docs/architecture.md) · [Open the offline explorer](docs/explorer.html) · [Compare performance](docs/performance.md)

Open `docs/explorer.html` from a local checkout to try the illustrated scenarios. The page uses invented examples. It reads no vault files and needs no server.

```mermaid
flowchart LR
    A["Trusted host"] --> B["v1 snapshot"]
    A --> C["Compact experiment"]
    A --> D["Grouped experiment"]
    B --> E["One encrypted file"]
    C --> F["One compressed or raw file"]
    D --> G["Selected group keys"]
    G --> H["Versioned encrypted objects"]
```

| Choose | Use it for | Cost |
|---|---|---|
| [v1](FORMAT.md) · default | One portable snapshot shared by a single audience | Each save writes the whole file. |
| [Compact](docs/compact.md) · `compact-experiment` | Testing smaller snapshots with the same record model | A separate encoding and whole-file saves. |
| [Grouped](docs/grouped.md) · `grouped-experiment` | Separate audiences, changed-record transfers, external files, website backup codes and emergency access | Many objects, retained versions and host-managed grants. The included provider is local. |

## Integrate the engine

Check out the revision you intend to use in a directory named `vault`. From a sibling Rust project, add the package as a local Cargo dependency. Pin the reviewed revision in the host project for reproducible builds.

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
| Combining two edited copies with a shared base and identifying conflicts | [Offline merge](docs/sync.md) |
| Password entry, user identity, permissions, recipient selection, secret delivery, project execution, audit policy, transport and conflict decisions | Integrating application |

An unlocked `Vault` gives the host access to the full snapshot. Keep it inside trusted code. Treat names and field contents as data. A binding describes a relationship and confers no permission. The package exposes a Rust API. A host using another language supplies its own binding and controls object lifetime and memory ownership.

## Desktop build

Use stable Rust with Cargo, a native linker and [libsodium](https://doc.libsodium.org/installation). The same v1 files work across the desktop builds. The host supplies the native library for its target architecture.

| Target | Setup |
|---|---|
| macOS | Install libsodium through Homebrew. The build also searches `/opt/homebrew/lib` on macOS. |
| Linux | Install the development package for libsodium, such as `libsodium-dev` on Ubuntu. |
| Windows x64 with MSVC | Install the Visual C++ build tools and [vcpkg](https://vcpkg.io/en/package/libsodium.html). Run `vcpkg install libsodium:x64-windows` in classic mode and use the PowerShell settings below. |

For Windows, set `VCPKG_ROOT` to your vcpkg installation. These settings tell the linker where to find `libsodium.lib` and the loader where to find `libsodium.dll` for the current shell.

```powershell
$root = Join-Path $env:VCPKG_ROOT 'installed/x64-windows'
$env:SODIUM_LIB_DIR = Join-Path $root 'lib'
$env:PATH = "$(Join-Path $root 'bin');$env:PATH"
```

For a custom installation, set `SODIUM_LIB_DIR` to the directory containing the native link library. The host must also make its trusted runtime library available. See [filesystem requirements](docs/recovery.md#filesystem-requirements) before choosing where to store files.

## Open, edit and save

1. Use `Vault::new()` for an empty in-memory snapshot or `Vault::open(path, password)` for an authenticated file. The caller supplies exact nonempty password bytes.
2. Inspect metadata with `vault.inspect()` and retain the reviewed record's `Target`. Use current IDs for edits. Read values and bytes only when the application has authorized it.
3. Call `vault.save_as(path, password)` with a fresh destination. The engine checks the full encoded size, encrypts with a fresh salt and nonce, synchronizes the temporary file, compares the bytes and authenticates the read-back before publishing the new file.
4. For an existing file shared by cooperating local editors, use `LocalVault::open` before making changes. Edit its draft and call `commit` with a fresh backup path. Follow the [recovery guide](docs/recovery.md) if a save is refused or its outcome is uncertain.
5. Call `lock()` or drop the unlocked object. The host remains responsible for any copies of plaintext.

The 8 MiB plaintext limit includes JSON overhead, history and encoded attachments. Ordinary in-memory edits can exceed the final file limit. Keep the last confirmed file so the host can reopen it and replay smaller edits. `Vault::change_password` writes a fresh copy. Older files, backups and receipts still open with their original passwords.

## Choose an operation

| Task | Rust API | Effect |
|---|---|---|
| Import a record with its initial fields | [`create_record_with_fields`](docs/batch.md) | Creates one current revision with no empty predecessor. |
| Change several fields on one record | [`edit_fields`](docs/batch.md) | Checks the complete result, then applies every change together and retains one prior revision. A refusal leaves the draft unchanged. |
| Find a record by title | [`record_by_title` or `title_index`](docs/index.md#find-records-by-title) | Select one exact current title. Duplicate titles require a different way to identify the record. |
| Resolve project variables | [`lookup` or `binding_index`](docs/index.md#resolve-project-variables) | Look up an assignment by project ID, stage and variable. |
| Examine an older version | [`historical`](docs/history.md) | Reads a selected revision and its attachments without restoring it. |
| Make room at the 256-revision history limit | [`review_prune`](docs/history.md) | Shows the exact versions and attachment bytes affected. Only `apply()` removes them. Dropping the review cancels the change. |
| Combine offline edits | [`sync::merge`](docs/sync.md) | Returns a separate draft or explicit conflicts. Concurrent edits to the same record can require review. The three inputs stay intact. |

These operations leave the v1 format unchanged. A successful edit still needs a verified save. The host chooses when to save and which versions to keep.

## Exact restore after restart

`Vault::review` captures a record's current and selected historical revisions and referenced bytes. Save the encrypted receipt with `Review::save_as`. After reopening with `Review::open`, compare `target()` and `selected()` with the choice retained by the host. A different valid receipt can select a different restore. Ask for a fresh review if the choice differs.

`Vault::restore` rechecks content and identity before making a new current revision. This implementation requires matching field IDs and kinds across the two revisions. Removing the selected revision invalidates that restore. Save the changed vault separately. A receipt cannot prove human approval.

## Verify

Run these checks from the repository root after [desktop setup](#desktop-build). On a new machine, fetch the locked dependencies once with `cargo fetch --locked`. Windows filesystem tests require permission to create symbolic links.

```sh
cargo fmt --all -- --check
cargo clippy --frozen --release --all-targets -- -D warnings
cargo test --frozen --release -- --test-threads=1
cargo build --frozen --release --lib
cargo run --frozen --release --example merge
```

The suite covers the [v1 test vectors](vectors/README.md), an existing [synthetic example](example/Shop.vault), record identity, batch failure, history removal, lookup equivalence, exact restores, interrupted commits and competing editors. Rerun it after changing the decoder, writer, edit rules or persistence protocol. A passing run cannot establish power-loss durability or the safety of an integrating application.

The [merge example](examples/merge.rs) combines separate development and production edits, reopens the result and checks a competing edit. [Desktop checks](.github/workflows/desktop.yml) run the public vectors, recovery tests and example on Linux and Windows for the test branch.

Run `cargo bench --frozen --bench lookup` to compare direct and indexed reads. Include construction time and additional memory when deciding whether to build an index. For end-to-end reads and edits, see the [KeePassXC comparison](docs/performance.md).

The optional [compact file experiment](docs/compact.md) measures conversion of existing files and creation of new records separately. It uses a distinct file header and Rust type. Leave `compact-experiment` disabled for v1 integration.

To try the [grouped experiment](docs/grouped.md), run these additional checks. The new feature leaves the default dependency selection and file format unchanged.

```sh
cargo clippy --frozen --release --all-features --all-targets -- -D warnings
cargo test --frozen --release --all-features -- --test-threads=1
cargo run --frozen --release --features grouped-experiment --example grouped
cargo run --frozen --release --features grouped-experiment --example recover_groups
```

## License

The engine, specification, documentation and synthetic fixtures use the [MIT License](LICENSE). Dependencies retain their own licenses.
