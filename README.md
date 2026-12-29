# Keypaste Vault

**Experimental. Use synthetic data only.** The Rust command, examples and test tools use the public password `public-test-only-vault-01`. Anyone with a copy can read or rewrite these files. Keep real passwords, recovery codes, personal notes and documents out of this prototype.

Keypaste Vault is a standalone Rust implementation of a portable, encrypted vault. One file holds records, field identities, revisions, project references, attachment bytes and optional settings. The [v1 file format](FORMAT.md) and [interoperability vectors](vectors/README.md) let other developers implement readers and writers.

A project variable points to a field by ID. Renaming the field preserves that link. Replacing it with a new field leaves the old link broken, even if the label stays the same. A reader can preserve these relationships without running projects.

## Build and run

The tested platform is Apple Silicon macOS with Rust 1.99.1, rustfmt, Clippy and Homebrew libsodium 1.0.22. The executable uses Unix file operations and needs libsodium at build time and runtime. The example Python tools use Python 3.9 or later and the same library through separate bindings.

From the repository root, fetch the locked dependencies once if they are missing from your Cargo cache.

```sh
cargo fetch --locked
```

The build script then works offline. It checks formatting, runs Clippy and release tests, and installs the executable in `bin/vault` after all checks pass.

```sh
./build.sh
./bin/vault demo
./bin/vault inspect example/Shop.vault
./bin/vault --help
```

The demo creates a synthetic Shop vault. Development and staging share a field, while production has a separate field with the same label. It checks a rename, a replacement and a restore. Inspection lists metadata including titles, labels and IDs. It omits field values, file bytes and opaque settings.

## Try a verified copy

Each output needs a fresh path on a local filesystem that supports hard links. The source stays in place.

```sh
work=$(mktemp -d)
./bin/vault create "$work/Shop.vault"
./bin/vault copy "$work/Shop.vault" "$work/Copy.vault"
./bin/vault inspect "$work/Copy.vault"
```

Use the IDs from `inspect` with the command forms in `--help`. A successful edit creates a fresh revision and retains the displaced revision in history. A refusal exits with a nonzero status and writes a short reason to standard error.

| Command | Behavior |
|---|---|
| `lookup` | Resolve an exact project, stage and variable to its field identity. |
| `rename` | Change the label while preserving the field ID and value. |
| `rotate` | Change the value while preserving the field ID. |
| `replace` | Assign a new field ID and value. Old references remain broken. |
| `delete` | Remove the field from the current revision. |
| `file` | Replace attachment bytes and preserve earlier versions. |
| `review`, `restore` | Record a historical selection, then recheck it before restoring. |

`rotate` and `replace` read exact UTF-8 bytes from standard input. A trailing newline becomes part of the value. `file` reads binary input. The command creates a fixed example and edits existing snapshots. It has no interactive password entry, general record creation interface, project launcher or sync service.

## Exact restore after restart

`review` writes a separate encrypted receipt tied to the vault, record, current revision, selected revision and referenced file bytes. `restore` opens both files and checks that evidence again. A matching timestamp alone cannot select a version. Reordered blob tables and unrelated history can survive the check. Changed reviewed content, a changed destination or a changed field identity prevents restoration.

A receipt is local application state. It cannot establish human approval, and an entire older snapshot can be replayed. The public test password also allows receipt forgery.

## Interoperability and measurements

The [independent Python reader](peer.py) checks decoded contents and tests edits across fresh processes. Its default library path is `/opt/homebrew/lib/libsodium.dylib`. Set `VAULT_SODIUM` to an absolute library path when needed. The Rust executable links libsodium separately.

```sh
python3 -I -B peer_demo.py
python3 -I -B engine_check.py ./bin/vault example/Shop.vault
python3 -I -B measure.py small
python3 -I -B measure.py single --copy
python3 -I -B measure.py many --lookup
```

Run the interoperability check after changes to parsing, storage, edits, review logic or fixtures. It checks known files, reference behavior, stale inputs, retained files, exact restores and refusal paths. Supply a trusted previous executable as a final argument to exchange review receipts in both directions.

The [benchmark](measure.py) excludes one warm-up and measures six fresh processes per build. It reports elapsed time, CPU time, peak resident memory and output bytes. Use `--baseline PATH` to alternate two trusted executables on identical synthetic inputs and `--csv` for individual samples. The `single`, `four` and `dense` workloads each add 40,000 fields across different numbers of revisions. Compare builds on the same workload. Short local measurements do not establish performance on other machines.

## File handling and limits

Each write uses a fresh salt and nonce. The engine synchronizes a temporary file, compares its encrypted bytes with the intended output, authenticates and decrypts the read-back, then compares the plaintext before publishing a new name. A full snapshot rewrite is required. The 8 MiB plaintext limit includes history, encoded attachments and JSON overhead. The engine refuses oversized output without silently discarding history.

This draft has had no production security assessment. It does not address crash recovery, competing editors or reliable removal of every transient plaintext copy. A single vault has one audience with access to all its contents.

## License

The engine, specification, tools and synthetic fixtures are available under the [MIT License](LICENSE). Dependencies retain their own licenses.
