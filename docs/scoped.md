# Scoped vault engine

**Synthetic data only pending independent security review.** A trusted host can unlock selected groups, query a local index and read a particular revision. See the [stable version 3 specification](scoped-format.md), [opt-in CBOR candidate](compact-login.md) and [test guide](scoped-conformance.md). The [two-writer example](scoped-workflow.md) demonstrates how the host separates use from disclosure.

Enable `scoped` for the [Rust API](../crates/scoped/src/scoped.rs). The older `scoped-experiment` name remains an alias. Neither feature changes the default snapshot entry points. For a focused check run `cargo test --frozen -p vault-scoped --lib scoped:: -- --test-threads=1`.

## Converting an owned vault to CompactLogin

Use `root.migrate_to_compact(destination, &factors, retain)` for a saved Scoped 3, Scoped 4, CBOR records or Scoped 5 **private catalog**. Use a fresh private file or directory. The [conversion](../crates/scoped/src/scoped/owned/migration.rs) copies the saved state, including Trash, unresolved alternatives, history and attachments. It starts new ancestry. Standalone groups with independently enrolled writers need a different migration agreement. This operation leaves them alone.

1. Save drafts, reconcile other copies, suspend writes and record the trusted source checkpoint. Keep a separate backup. A historical view cannot migrate directly.
2. The engine verifies the original, stages the new objects and checks all reachable versions before returning a draft. It retains owner, vault, group, record, field and file IDs. File versions and byte-identical records keep their keys, IDs and proofs. Changed record encodings get fresh version IDs, keys and signatures. The callback receives the [signed pairs](#keeping-writer-evidence) for these changes. A callback error stops conversion.
3. Install `journal` on the draft. Keep the original checkpoint separately. The destination is new, so its `Prepared.base` is absent. Recheck the source before calling `publish`. A later change to the source cannot automatically invalidate a detached draft in another store.
4. Verify the published copy by reopening it with its new checkpoint, inspecting each group and checking the retained contents. The [on-disk test](../tests/paged.rs) exercises both directions. Start replacement replicas from this same checkpoint. Keep the original until recovery and the changeover are confirmed.

Conversion keeps the group generations, factors and signing identity. It cannot revoke access. After a failed attempt, resolve any uncertain publication and use a fresh destination for a retry. Staged packets can remain in a directory or on a file handle.

## Trying Scoped 5

Use the [build instructions](../README.md#build-this-branch) and a fresh private store with invented data. Use the [format table](scoped5-format.md#selecting-a-profile) to check which components a reader must support.

| Goal | Rust API |
| --- | --- |
| Stage a new private catalog and its first group | `OwnedVault::create_with_format(store, owner, vault, &factors, Format::Scoped5)` returns the draft and group ID. Install the [journal](#surviving-an-interruption) and call `publish()`. |
| Start one independently managed group | `Group::with_format(key, writers, Format::Scoped5)` uses the host's key and enrolled writers. |
| Identify a saved format | Call `format()` on the authenticated catalog or group. `has_cbor_records()` covers all [profiles with CBOR bodies](scoped5-format.md#selecting-a-profile). |
| Edit, copy, rotate or merge | Use the same operations as the other paged drafts. Preserve each accepted checkpoint externally. Merge only within a single format and common ancestry. |

The [restart test](../tests/paged_restart.rs) provides a complete example for both stores. The default constructors still select Scoped 3. No existing vault is converted to Scoped 5 automatically or by `migrate_to_paged`.

## Trying Scoped 4

Start with the [build instructions](../README.md#build-this-branch). The [Scoped 4 draft](paged-format.md) keeps current indexes and per-record history on separate encrypted pages. File containers and group formats can be chosen independently. Both stores accept every scoped profile. Each requires a separately trusted checkpoint.

| Goal | Rust call or procedure |
| --- | --- |
| Create a private vault | Open a private directory with `DirectoryStore::open` or a path in one with `FileStore::open`. Call `OwnedVault::create_paged`, install a journal and call `publish`. |
| Create a standalone group | Call `Group::new_paged` with an existing group key and enrolled writers. The host retains key material and protects checkpoints. |
| Open or edit an existing store | Use `OwnedVault::open` and `unlock` or `Group::open` with the expected checkpoint. Inspect `is_paged()`. The ordinary constructors continue to create Scoped 3. |
| Check room for another edit | `group.capacity(store, id)` reports remaining record, version, current-row byte and list limits. Optional group budgets apply to all paged profiles. An arbitrary future merge may still exceed them. |
| Make a recovery copy | `root.copy_to(destination, factors)` transfers the current catalog and all reachable content to a fresh store of either type. Previous group roots can be absent. |
| Make an editable replica | `root.copy_replica_to(destination, factors, base)` also transfers the supplied base catalog and verified group paths. Retain that base pin separately. Use it in `merge_saved` after editing. |
| Convert a saved Scoped 3 vault | Merge outstanding edits, then call `root.migrate_to_paged(destination, factors)` in a fresh private store. Install the journal on the returned draft and call `publish`. Verify it before making replicas. This starts new ancestry and leaves the source untouched. |

The [public API examples in tests](../tests/paged.rs) edit both types directly. The [restart test](../tests/paged_restart.rs) runs independent processes and persists synthetic pins for the next phase. Its test files provide no protection for trusted state in a real application.

With dependencies cached and libsodium available, run these checks from the engine checkout.

```sh
cargo test --frozen --all-features --test paged --test paged_restart -- --test-threads=1
cargo test --frozen -p vault-scoped --all-features --lib -- scoped::paged scoped::group::paged_tests store::package::tests scoped::owned::portable --test-threads=1
cargo run --frozen --features scoped --example paged_cost
```

The [Scoped 3 JSON and Scoped 4 CBOR comparison](scoped-performance.md) separates encoding from paging, then measures encrypted opens, edits, memory and storage costs.

## What travels

| Layer | Data and responsibility |
| --- | --- |
| Shared group | Encrypted index, records, field relationships, files, history and signed versions. Other readers of the group can see its portable contents. |
| Private storage | The personal envelope, local signing identity, protected group grants and recovery checkpoints belong to their holder. A backup is sensitive even if all objects are encrypted. |
| Host | Chooses authorized writers and recipients, screens incoming data, distinguishes use from disclosure, decides when to unlock or lock, presents choices and protects its journal. |
| Optional exchange adapter | Performs a conversion requested by a trusted host. The core engine does not launch a process or access a service. |

Never place permissions, account preferences, telemetry, session state or application keys in shared metadata. Fields can contain arbitrary bytes. Hosts must filter input according to their own schema. The library cannot infer the meaning of a string. A device signature proves which signing key was used. Hardware identity and enrollment are outside this format.

## Boundaries

- Independently retain the owner, vault and group identities, current generation, approved writers and last accepted checkpoint. The object store alone cannot prove freshness. A signature identifies a signing key. The host determines who controls it and whether it is trusted.
- `PersonalKey::create` enrolls a fresh personal key. Keep its protected envelope and each locally wrapped group key and signing seed out of the shared object store. Supply every enrolled factor on unlock. A key file is an exact byte string. The hardware callback must return a repeatable secret response to the supplied challenge. Treat a recorded response like a key.
- Open the desired signer before passing the personal key by value to `Session::unlock_selected`. It installs all selected grants or none. The session does not retain the personal key. A failed batch leaves existing groups alone. Locking discards drafts and invalidates the handle. Check for pending publication before discarding a draft. A trusted host must release other copies, including opened grants, hardware replies and returned values.
- Search terms are deliberately visible to the whole group on unlock. Supply safe names and sites only. A version key opens every field of its record or one complete file. Use separate records for different audiences. A field link never follows a name to a replacement. Bind use to a reviewed ID and revision with `Group::with_value`. Direct reads include history and Trash.
- Each saved update commits to its predecessor, writer enrollment and exact contents. Each version also identifies its signing key. Call `author` or `file_author` to verify it. On-demand reads leave unrelated damage undiscovered. Run `check_all` separately to inspect record and file versions. Fetch ciphertext into local storage ahead of use if per-record requests would reveal sensitive activity.

## Portable content

Records carry metadata, fields in order and separately loaded attachments. Folders, project definitions and environments are records with IDs. A project item may hold its own data. A definition can name variables through references to fields. An environment points to a definition and can select variables by ID. A reference requires an explicit group, record and optional field. Hosts check one hop at a time. No link grants permission or executes a workflow. The [two-writer example](scoped-workflow.md) checks both links before each use.

A rename keeps the field ID. A replacement gets a fresh one. Retained spellings survive removal and restoration so the host can recognize restricted fields. Creator and supplier descriptions are claims by a writer. Call `set_value` only for an explicit replacement. It clears the previous supplier and reference even when the bytes match. Restore keeps selected values and attachments while retaining known field spellings. A known external field ID mismatch or lost reservation stops restore with `external_id_conflict`. When `names_withheld` is true, restoring an active external ID whose current binding cannot be confirmed stops with `external_id_history_withheld`. Neither refusal changes the current record.

## KeePass exchange

Enable `keepass-exchange` for the [adapter](../crates/scoped/src/scoped/exchange.rs). The desktop integration requires a trusted absolute path to `keepassxc-cli` and a private local working directory. The example automatically accepts both previews for its public fixture only.

```sh
cargo build --features keepass-exchange --example scoped_exchange
KEEPASSXC_CLI=/absolute/path/to/keepassxc-cli python3 -I -B tools/check_scoped_exchange.py target/debug/examples/scoped_exchange
```

1. `KeePassXC::read` opens a password-protected KDBX through the installed CLI. Use `Input::screened` to reject private application data, including older revisions, before importing. The direct `preview` path assumes pre-screened input. Inspect the report, then stage those same borrowed bytes into a new group. Save with a trusted signing key. The importer signs the new versions.
2. For export, inspect `Export::preview` on a saved group. It checks all revisions, files, the folder tree and the output size. Only after review, pass that plan to `KeePassXC::write_new`. On Unix the CLI receives XML through a pipe and passwords through standard input. It reopens the staged database before creating the destination with a hard link. Existing files are never overwritten. Other platforms need a host-supplied XML sink. Discard all partial sink output on failure.
3. The independent checker reopens both KDBX files with KeePassXC and compares folders, parent relationships, Trash, item IDs, current and historical fields, protection flags, timestamps, active expiry, tag sets and attachment bytes. This verifies the fixture. A successful CLI reopen alone only checks readability.

KDBX conversion is a whole-file operation for KeePassXC. Plaintext XML exists in memory during import. The Rust exporter walks one record and at most one attachment at a time. Neither the external CLI nor parser temporaries carry a memory-erasure guarantee. The fixture generator writes invented XML in a private temporary directory. The CLI adapter accepts nonempty UTF-8 passwords of at most 4,096 bytes without line breaks or NUL. Hardware and key-file enrollment for the scoped vault are independent of this adapter.

The adapter retains entry and folder UUIDs. New field, file and revision identities cannot be inferred from names or dates. KeePass text references stay literal. Application-specific types, field relationships, earlier spellings, provenance and signatures do not travel through standard KeePass XML. Read both reports for the full set of changes. Unsupported content, including binary-valued text, ambiguous titles and folder history, stops export. Preserve the source.

Preview limits XML and cumulative decoded attachments to 32 MiB each, the encrypted scratch store to 128 MiB, XML nodes to 500,000, folders to 64 levels and file occurrences to 4,096. These limits bound parser, decompression and traversal work. Preview also renders the outgoing form to a counting sink so compressed inputs cannot silently exceed the exit limit.

## Readers and rotation

Create an `OwnedVault` on a private store for a single local writer. Its signed catalog publishes the encrypted personal key, wrapped signer and owned group grants together. It shows opaque identifiers, generations and group count to the local storage provider. Keep that catalog private. Publish a separately keyed group to a different audience through the group API. Track root and group checkpoints independently of storage, including the writer who signed each.

`change_password` enrolls a fresh personal key and signer, renews every owned group and encrypts the retained revisions and files under fresh keys. It commits through a single root update. Close older sessions and persist the returned checkpoint. Separately held shared grants remain valid. If the host uses `retain_shared`, show `UnchangedGrant::WARNING` to the user. **Old copies can still open future changes in that shared group until its owner replaces the group key.** No rotation recalls plaintext already seen or changes passwords at other services.

For each change of readership, create a fresh generation with `Group::rotate`. The default disclosure copies live records, excluding Trash, historical versions and former names. `names_withheld` signals incomplete identity history. Refuse decisions that depend on missing spellings. To include older data, select exact revisions and confirm their file versions, or explicitly choose all. Renewed revisions have fresh version IDs and signatures from the renewing writer. Keep old pins and grants separately for existing readers who need `Archive` access. A reader who has a generation key can open everything ever encrypted for that generation, including prior revisions if copies survive.

Save the new wrapped grant before committing the change. Verify the approved recipient and signing key separately. `Rotation::for_device` releases a signed, versioned X-Wing envelope for the committed checkpoint. This profile accepts one device transfer method and rejects unknown methods. It requires libsodium with X-Wing support. Signatures remain Ed25519. Recovery and personal unlock material still require independent protection.

`reused_passwords` compares selected nonempty current literals with a fresh, temporary HMAC-SHA-256 key. It retains locations and comparison tags for at most 262,144 fields to bound memory. The host selects fields, authorizes the scan and protects its results. No tag is persisted. Changes, damage or overflows abort the scan.

### Keeping writer evidence

For a full renewal, use `Group::rotate_all_with` or `OwnedVault::change_password_with` to observe each old and new signed ticket. The engine reports each record revision and each distinct file version within that record. A callback error stops publication. The simpler calls still work when the host keeps the old archive instead. Selective disclosure deliberately leaves this history behind.

1. Protect each `Renewal` pair, both scopes and the record ID in a private host transaction. A ticket contains an encrypted version key and sensitive identifiers. Keep the evidence within its original audience.
2. Bind the transaction to the trusted source and candidate checkpoints. Use the publication journal and confirm which head became durable. Discard uncommitted pairs on a definite refusal. Keep both possibilities for an uncertain save.
3. Check each ticket with `Ticket::verify_author` and that generation’s independent writer enrollment. Each signature authenticates one encrypted version. The host vouches for the pairing. Neither signature certifies that two plaintexts are equal or identifies the person who typed the value.

To check the original record or file directly, use `Archive::author` or `Archive::file_author` with the prior grant, writer list, checkpoint and encrypted archive. A retained ticket can verify its signature after those decryption keys are gone. It cannot restore a missing file.

## Surviving an interruption

For an editable package, follow the [file publication and predecessor procedure](package-format.md#reading-and-publishing). The application must retain independent pins and journal changes with either store.

Use a dedicated private directory on a local filesystem with atomic rename, cooperating writers and working flushes. Immutable encrypted objects reach disk before their references. `DirectoryStore` then publishes the old head as a read-only backup and flushes that change before replacing the current head. The first creation has no predecessor. A failed save can leave unused objects, temporary ciphertext or a backup equal to the current head. A backup shares immutable objects with the live store and cannot repair disk loss.

1. Serialize writers to the same namespace. Independently protect the last accepted checkpoint, previous backup pin, relevant grants and the pair of possible checkpoints in `Prepared`. Install `OwnedVault::journal` after each open. Direct group and session writes use `save_with` and rotations use `publish_with`. Persist the pair atomically before returning success from the callback. If the callback fails, the engine leaves the published head alone. Shorter calls without a journal require an equivalent host guarantee.
2. After interruption or an uncertain result, keep both possibilities until `Prepared::observed` confirms durable visibility and the exact published checkpoint reopens. It can report absence for an interrupted first creation. Other heads require investigation. Providers must implement `confirmed_head` if ordinary reads can see a change before it becomes durable. Choose a checkpoint from the independently trusted set. Never trust whichever head storage happens to supply.
3. Inspect `DirectoryStore::backup` with the corresponding trusted pin and factors. It is historical even when it matches the current head. Treat previously recorded usage of one-time values as potentially incomplete. To migrate or make a separate backup, use `OwnedVault::copy_to` with a fresh private destination. Verify the copy by reopening it with the independently transferred owner, vault ID, root checkpoint and factors. It includes the private signing identity, all current groups, retained history, Trash and attachments. The copy excludes drafts and unrelated older catalogs. Enroll a distinct signing identity for a new collaborating device.
4. The [restart checks](scoped-conformance.md#recovery) cover interrupted publication and opening a portable copy after removal of the source. Real power loss and disk controller behavior remain unverified.

## Combining saved copies

Keep an independently trusted common checkpoint and the signed history needed to reach it. `Group::merge_saved` validates the local and incoming group checkpoints using the same generation and writer enrollment. Both stores must be local. Either store can supply an intact base index. A missing side branch is acceptable if a verified path reaches the base. Missing required content, damage along a checked path, an unrelated lineage or a stale head stops the merge. The receiver stages immutable ciphertext, verifies every retained version and file, and returns a review. Inspect it before saving. The source head stays put. Use `copy_replica_to` when moving a branch that must later merge. A recovery copy can omit intermediate roots or the common base.

`OwnedVault::merge_saved` combines private copies of one local signing identity. Keep the personal envelope, wrapped signing seed and existing group wrappers byte-identical. Rewrapping an unchanged key with a new nonce can make two readable copies ineligible for this merge. It publishes all owned groups through one root after a single factor check. An added group can be present on just one side. A divergent addition with the same ID needs a common checkpoint of its own. Use independently enrolled keys and the group API for collaboration between different writers.

- A change on just one side survives. The engine combines revisions by ID and retains signatures and files. A missing base row is an error. A deletion is a new signed version in Trash.
- Competing changes, including an edit against Trash, keep every competing version. The order of inputs produces the same record state. Random nonces, the publishing writer and parent order can change the resulting ciphertext. No device clock selects a winner.
- Inspect `conflicts` separately from search and ordinary listings. Only explicit version reads can open those choices. `resolve_conflict` takes the exact reviewed list and the selected ID, then creates a new signed revision with the alternatives retained in history. Use `resolve_retiring` with exactly the ambiguous external field IDs that need retirement. Include an ID absent on the chosen version when the other versions disagree on its binding or retirement. A name already retired on the choice stays retired. An omitted name with a single meaning is automatically reserved. Exclude both from the request. Limits can prevent a choice from being saved. Keep the originals. Full key replacement preserves unresolved versions. Selective disclosure and KeePass export require resolution first.
- `review` reports broken links and references to another group, which the host can check separately after unlocking it. No reference follows a matching name to a replacement.

The merge bounds each ancestry walk at 1,024 indexes and 64 MiB of index packets. It tracks at most 262,144 object addresses and separately reviews at most 262,144 links per group. Resolution collects at most 64 MiB of former names and external identity metadata from other choices. These bounds limit work and memory from long histories or wide merges. An over-limit operation fails without truncating history.

## Native interface

`cargo build --frozen -p vault-ffi` builds the optional shared library. The [C header](../bindings/c/include/vault.h) specifies all sizes, return codes and byte ordering. The core Rust crate does not depend on a managed runtime. Use the bridge only inside a trusted host. An in-process handle prevents accidental use after locking. It is never an authorization boundary.

ABI 1 opens one password-protected group in a private directory or single file. Pass independently retained IDs and the exact root checkpoint. Use `vlt_find` for a unique initial selection, `vlt_read` for one saved literal and `vlt_edit` to stage a replacement against that exact selection. The [native guide](native-candidate.md) covers the added `vlt_open_file` and `vlt_refresh` symbols and how to check for them. The host reviews permissions on a changed revision. A failed lookup never authorizes a fallback by name. The Rust APIs support other factors and richer operations.

`vlt_save` asks the host's synchronous journal callback to retain both pins before publication. After success use the returned pin and the new selection. Lock any stale handles. A declined journal leaves the draft open for retry. A pending result requires recovery using the protected journal. `vlt_lock` discards a draft. An operation in progress returns busy to a concurrent caller. The bridge admits one password derivation at a time and at most 128 open groups to bound outstanding keys and index memory.

Clear successful outputs with `vlt_clear`. Keep passwords and revealed values out of immutable strings. The host controls copies made by marshalling, logs and the managed runtime. C and Rust callers must honor the buffer validity, size and non-overlap contract for the entire call.

Run the [native probes](scoped-conformance.md#running-the-checks) on macOS, Linux or Windows. The C and .NET tests call the same Rust library against both fresh data and a copy of an older synthetic database. The managed test checks journal contents and call order. Its temporary file is a test double for protected host storage. It provides no assurance about a deployed application's journal, permissions or hardware.
