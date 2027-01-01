# Keypaste Vault

Vault is a standalone Rust library. Choose the format you need. You can read, edit and back up a local vault without an app account, network client or server. The optional [sync examples](sync/README.md) use the same library.

**[Explore the vault](docs/vault-guide.html)** · Open the guide in a browser from a local checkout. Follow a field from a project to a record, inspect its encoded bytes and see what changes after an edit or restore. The guide works offline.

**[Compare saves from 1 to 10 million fields](docs/save-report.html)** · Open this offline report to inspect local saves, record width, history, optional sync, memory, CPU and writes. Download the complete metric summaries as CSV.

**[Review the scoped CBOR candidate](docs/candidate-review.md)** · Read the [byte contract](docs/compact-login.md), open the [two test packages](vectors/compact/README.md) or run a [two-writer example](docs/scoped-workflow.md) that separates using a secret from revealing it.

**Use synthetic data only.** The format tests establish compatibility within the [tested cases](docs/scoped-conformance.md). The implementation still needs [independent security review](SECURITY.md) before use with real secrets.

| Format | What opens together | Rust feature |
| --- | --- | --- |
| [Indexed group draft](docs/indexed.md) | A signed root, then only the requested path and record. [Incremental file saves](docs/log-store.md) preserve old versions. | `scoped` |
| [Scoped CBOR candidate](docs/compact-login.md) | Current index pages of one group, then selected versions on demand. Eligible logins have shorter bodies. Each version keeps its signature. | `scoped` |
| [Scoped 5 draft](docs/scoped5-format.md) | Encrypted current pages in one group, then individual CBOR records on demand. A page stores each writer key once. | `scoped` |
| [CBOR record experiment](docs/cbor-records.md) | Paged index with compact CBOR record bodies in newly created experimental vaults | `scoped` |
| [Scoped 4 draft](docs/paged-format.md) | Current pages in a selected group, then individual records and their history on demand | `scoped` |
| [Scoped vault, version 3](docs/scoped-format.md) | A selected group’s encrypted index, then the requested record or file version | `scoped` |
| [v1 snapshot](FORMAT.md) | One complete file, including retained history and attachments | Default |

[Follow a read or save through the engine](docs/architecture.md) to see how the v1 and scoped implementations fit behind the public Rust API. The indexed draft currently uses Rust directly. Existing native bindings keep their previous formats.

## Try an incremental save

The [indexed example](examples/indexed_vector.rs) changes one record while preserving its unrelated neighbor. Follow the [independent read check](docs/indexed.md#independent-read-check) to run it offline with the dependencies installed. The profile is opt-in. It leaves existing v1, scoped and package files unchanged.

A normal save checks the changed path. Unrelated damage can surface on a later read. Check the full contents before trusting a backup. See the [measurement method](tools/metrics/indexed/README.md) for the exact work included in each timer.

## Build this branch

The `scoped` feature uses [Keypaste CBOR](https://github.com/keypaste/cbor#why-this-cbor). This is a serialization library. Cargo pins the codec to a reviewed commit and fetches it with the other locked dependencies. Run `cargo fetch --locked` once before using the offline commands below. The library also needs libsodium.

Use the [candidate](docs/compact-login.md#creating-a-test-vault) in a directly editable [single file](docs/package-format.md) or a directory. The [save and copy example](docs/package-format.md#measuring-and-reducing-growth) measures package growth with and without a retained merge base. The earlier [Scoped 5 comparison with JSON and KeePassXC](docs/scoped5-performance.md) reports that draft's file sizes, memory, CPU and timings.

The [storage comparison](docs/size-lab.md) shows what each edit costs, how to restore a smaller [sequential backup](docs/package-format.md#sequential-backup) and which guarantees change when a single signature covers a whole collection.

## Integrate the scoped engine

Scoped version 3 is the stable wire contract for independently locked groups, signed versions, offline merges and private catalogs. See the [engine guide](docs/scoped.md), [reusable files](vectors/scoped/README.md) and [native interface](docs/scoped.md#native-interface). Existing `scoped-experiment` builds select the same implementation. The scoped reader detects the signed group and catalog formats on open. The v1 snapshot reader has a separate entry point.

New private vaults default to Scoped 3. Choose `Format::CompactLogin` with `OwnedVault::create_with_format` to try the candidate. Opening a file never migrates it. An [explicit conversion](docs/scoped.md#converting-an-owned-vault-to-compactlogin) writes a separate private store and starts new ancestry.

Use a reviewed checkout and a trusted installation of libsodium with X-Wing support. From a sibling Rust project, enable the feature explicitly.

```toml
[dependencies]
vault = { path = "../vault", features = ["scoped"] }
```

The [runnable example](examples/scoped_conformance.rs) shows how to create, save, reopen, inspect and edit an invented vault. Its adjacent identity file is test data. An application protects its accepted checkpoint separately and decides who may use or reveal a value.

## Integrate the v1 engine

The default branch is `main`. Check out the revision you intend to use in a directory named `vault`. From a sibling Rust project, add the package as a local Cargo dependency. For a reproducible build, pin the reviewed revision in the host project. The library links the system installation of libsodium. Set `SODIUM_LIB_DIR` to use a specific library directory. The [verification guide](docs/scoped-conformance.md) describes the desktop builds.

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

Run the [scoped verification suite](docs/scoped-conformance.md) for the cross-language checks, native interface, recovery and optional KeePass exchange. The [paged checks](docs/scoped-conformance.md#checking-the-paged-drafts) cover the draft formats. See [platform coverage](docs/scoped-conformance.md#platform-coverage) for what ran natively, under emulation or only as a build.

The default suite checks [dependency direction](docs/architecture.md#check-a-change) and covers the [v1 test vectors](vectors/README.md), an existing [synthetic example](example/Shop.vault), record identity, batch failure, history removal, lookup equivalence, exact restores, interrupted commits and competing editors. Rerun it after changing the decoder, writer, edit rules or persistence protocol. A passing run cannot establish power-loss durability or the safety of an integrating application.

Use [Scoped 3 JSON as the baseline](docs/scoped-performance.md) for the Scoped 4 draft. Run `cargo bench --frozen --features scoped --bench scoped` for encrypted group operations. The comparison also gives commands to isolate encoding and measure bytes written.

The separate `cargo bench --frozen --bench lookup` compares direct and indexed reads within v1. Include construction time and additional memory when deciding whether to build an index.

## License

The engine, specification, documentation and synthetic fixtures use the [MIT License](LICENSE). Dependencies retain their own licenses.
