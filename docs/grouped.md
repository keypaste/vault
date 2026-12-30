# Grouped vault experiment

**Use synthetic data only.** This optional Rust feature studies what happens when a vault has several audiences. Its storage layout is experimental. It leaves the [v1 file](../FORMAT.md) and [compact experiment](compact.md) unchanged.

Start with the [illustrated tour](architecture.md) or open the [interactive guide](explorer.html) locally. With the [desktop prerequisites](../README.md#desktop-build) and locked dependencies installed, run the examples from the repository root.

```sh
cargo run --release --frozen --features grouped-experiment --example grouped
cargo run --release --frozen --features grouped-experiment --example recover_groups
cargo test --release --frozen --all-features -- --test-threads=1
```

The [first example](../examples/grouped.rs) simulates two devices using one local directory. A tablet can edit Shop and cannot open Personal. The devices change different records and reconnect. An assignment survives a field rename. An external file still opens. A second round changes the same secret on both devices and requires review. The [recovery example](../examples/recover_groups.rs) reopens Shop after losing the old password.

## Choose the boundary first

Use a group only when everyone with its key can see **all records, files and retained history** and can author new versions of them. Separate groups have independent random keys and independent publication points. Project assignments resolve only within a group. Split data with different audiences before granting access.

| Handle | What it does |
|---|---|
| `Keyring` | Names one logical vault. `add_group` creates a grant. `subset` copies only the requested grants in stored order. `save_as` writes a new password-protected file. |
| `Group` | Opens one grant. Its ID is also the inner vault ID used by record targets. `vault()` reads the record model. `vault_mut()` offers checked record edits. `codes_mut()` edits website codes. |
| `Store` | Keeps immutable encrypted objects and one published version pointer per group. `DirectoryStore` needs an existing trusted private directory. Use mode 0700 on Unix and restrict the directory ACL on Windows. |
| Host | Protects keys, obtains user approval, identifies recipients, transports data and decides which versions to trust. The host also controls backup retention, file destinations, authorization and audit. |

Keep unlocked handles and group keys inside trusted code. To let a tool *use* a value without reading it, the host must perform the authorized operation and control the result. A field ID or successful lookup supplies no permission. Passing an unlocked group to the tool discloses its entire contents.

## Open and publish

1. Initialize a draft with `Group::new` for an unpublished grant. For an existing group, `open` accepts the provider's current head. `open_pinned` requires the head to equal an independently retained manifest ID. A valid old version can authenticate. Keep trusted versions apart from the provider.
2. Opening verifies the manifest and all record, catalog, file-index and code-book objects before returning the group. External file parts load only when requested. A fresh group open takes one head read and N + 4 object reads for N records.
3. Edit through the two editors. A record edit retains the same identity and history rules as [v1](../FORMAT.md#portable-edits). The editors keep the draft attached to its base. An application can still export `vault()` as v1. This exports the inner model, omitting external files, code sets, grants and group versions.
4. `commit` validates the draft and uploads changed components. Every new object is read back, authenticated and compared with its source. A single-record edit writes the record including its history and a full new manifest. The last step conditionally replaces the head. A clean commit checks the head and writes nothing.
5. Keep the returned `version` independently. `Commit` counts changed records, uploaded objects and their byte lengths. The head and parts uploaded during `attach_external` are separate. [Measurements](performance.md#grouped-storage) include the head.

A commit is atomic for **one group**. Failure can leave encrypted objects that the head never referenced. There is no automatic deletion. Detaching a file or pruning history changes the new version. Earlier manifests, backups and existing grants still work.

## Respond to a failed save

| Event | What the host can do |
|---|---|
| `stale_snapshot` | Keep the local draft. `refresh` checks that the remote version descends from the last confirmed base, then performs a three-way merge. It follows at most 256 commits. An unrelated, older or missing head requires separate review. |
| `Refresh::Updated` | Review the combined draft and commit it. Another writer may have advanced the head during review. |
| `Refresh::Conflicts` | Keep both copies. The draft and its base remain unchanged. Compare the conflicting records, assignments, files or code reports. The engine never selects a winner by time. |
| `commit_uncertain` | Retain the draft and `pending_version()`. Once the provider has finished processing the request, `resolve_commit` checks for publication, including an acknowledged descendant. A false result means the candidate was absent on the verified path. If resolution fails, preserve the uncertainty. |
| Missing external part | Leave that file unavailable. Restore the exact encrypted part from another verified copy and retry. The rest of the group remains readable. |

The store must serialize head changes, preserve accepted objects and report uncertainty for any publication whose outcome is unknown. Local directory locking coordinates cooperating writers on that machine. An independently mirrored directory cannot provide that guarantee across devices. Pending state lives in the unlocked session. Closing the process loses unpublished edits and any unresolved candidate held only in memory.

## Merge saved copies after restart

Use `refresh` while one device holds unsaved edits against a published base. If both devices committed independently, their heads can be siblings. `refresh` refuses to guess which branch wins.

1. Retain the last common manifest ID and its objects. Reopen each saved branch with its own provider and independently trusted head. Use fresh, unchanged group handles. Finish any uncertain publication first.
2. Call `source.merge_saved(&source_store, &target, &target_store, &common)`. Both grants must agree. Each checked path must reach the supplied version within 256 steps. If both paths share a later child, the supplied version is too old. An incorrect base leaves both stores alone.
3. Inspect the returned `SavedMerge`. Conflicts leave both original groups untouched. A merged draft is relative to the target. Its file index can reference parts held only by the source. Keep both stores available for review.
4. Only after approval, call `draft.commit_from(&source_store, &target_store)`. The engine verifies parts already staged on the target, copies missing parts from the source and changes the target head only if the version still matches. Transfer totals include copied parts. On a stale target, repeat the comparison. Missing source parts prevent publication.

The new manifest has the **target** as its single parent. The source stays intact. Before the next offline round, preserve any later edits, distribute the reviewed result to both devices and pin the same accepted version. A saved merge that would cross an earlier unshared merge fails as stale. This prevents a removed file from returning when a device repeats a comparison against an outdated base. There is no background transport, durable outbox, automatic second-device update or atomic write across stores.

The [restart tests](../src/grouped/restart_tests.rs) save a file and two independent code reports in separate processes, reopen and merge, then verify the result again. A second round checks that removing an imported file survives the next merge. They also cover a wrong common version, conflicts, a missing file part and a destination that advanced after review.

## Two recovery mechanisms

**Website backup codes** belong to a login's stable record ID. `issue` installs the first set. `inspect` returns counts, states and IDs. `select` reveals one available code and leaves its state unchanged. Confirm use only after the site accepts it. If the result is uncertain, call `mark_unknown`. Save the changed group. An unknown code can later be confirmed used. The engine cannot make a website request and a local save atomic.

`replace` needs the current set ID and rejects values repeated from that set. It creates fresh IDs and retires the previous set. Reports on different codes can merge. Two independent uses of the same code or a use competing with replacement require review. Restoring a record leaves usage intact. `open_revision` reads a specified historical manifest and marks its available codes unknown in the draft.

**Vault access** requires preparation. Generate a `RecoveryKey` and use `enroll_recovery` with the selected groups. Protect the 32-byte key separately from the encrypted kit. Record the vault ID and trusted versions independently. `Keyring::recover` checks the kit and vault identity, then writes a new keyring at a fresh path using a new password. It can open later versions protected by the enrolled keys when their objects survive.

Losing the password without another grant or a usable kit and key leaves no recovery route here. A kit contains keys, so it cannot recreate missing data. Adding groups requires fresh enrollment. Changing a password, deleting a local keyring or recovering a group leaves previously issued keys usable. A new reader receives access to older versions under the same key.

## Storage layout

The [grouped module](../src/grouped.rs) implements this draft. Integer fields in the manifest use big-endian order. All hex strings use lowercase ASCII. Every JSON object has the specified fields. Reject duplicate, missing or unknown members and validate values before use.

### Keyring and emergency kit

Both use the [v1 envelope](../FORMAT.md#envelope) and [encryption profile](../FORMAT.md#encryption-profile-1). Replace the first six bytes with `VLTKEY` for a keyring or `VLTRCV` for a kit. Keep the two version and profile bytes `01 01`. The kit uses the raw recovery key as the input to the same password derivation.

The body holds `vault_id` and `groups`. Each group has `id`, `name` and `key`. Vault and group IDs are distinct 16-byte values rendered as 32 hex digits. Keys are distinct nonzero random 32-byte values in padded standard Base64. Allow at most 4,096 groups and 256 UTF-8 bytes per name. Names follow v1 name rules and are unique by exact spelling. A kit must contain a grant.

### Objects and head

`<group-id>.head` contains exactly the 64 hex digits of the latest encrypted manifest's SHA-256 address. Each `<address>.object` is named by SHA-256 over all its stored bytes. The provider can observe names, sizes, access timing, head changes and object reuse.

| Offset | Bytes | Stored value |
|---:|---:|---|
| 0 | 8 | ASCII `VLTOBJ` followed by hex `01 01` |
| 8 | 24 | Fresh random nonce |
| 32 | 1 to 8,388,608 | XChaCha20-Poly1305 ciphertext under the group key |
| End − 16 | 16 | Authentication tag |

The associated data concatenates the eight prefix bytes, one kind byte, and the logical vault and group IDs as 32 ASCII bytes each. The expected slot determines the kind. Check the address and authenticate before decoding.

| Kind | Plaintext |
|---:|---|
| 1 | Binary manifest below |
| 2 | v1 document with the group ID and an empty `records` array. Projects, embedded blobs and opaque settings remain here. |
| 3 | A single v1 record, including current revision, history and extras |
| 4 | File index JSON |
| 5 | One nonempty external file part, up to 1 MiB |
| 6 | Website code book JSON |

### Manifest

A descriptor contains a 32-byte ciphertext address, a four-byte unsigned plaintext length and a 32-byte SHA-256 digest of the exact plaintext. Both hashes use raw bytes. The plaintext digest stays inside the encrypted manifest.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | ASCII `GMF` and hex `01` |
| 4 | 8 | Unsigned sequence. Start at one and advance by one per published successor. |
| 12 | 32 | Previous manifest address. Use 32 zero bytes for the first version. |
| 44 | 2 | High bit `0x8000` marks a saved-copy merge. The low 15 bits hold record count N, at most 4,096. The first version must have the high bit clear. |
| 46 | 204 | Three descriptors, in order for catalog, file index and code book |
| 250 | 84 × N | Ordered rows, each with a raw 16-byte record ID and its descriptor |

Require exactly 250 + 84 × N bytes. Reject duplicate IDs, invalid lengths and record IDs that disagree with their decoded objects. Catalog length plus record lengths plus one comma between adjacent records must fit 8 MiB. Rebuild and validate the full v1 document. The [byte fixture and rejection cases](../src/grouped/manifest/codec.rs) exercise the layout independently of the writer.

### External file index and website code book

The [file index](../src/grouped/files.rs) has an `entries` array ordered by `owner` then `name`. Each entry holds the record ID `owner`, independent file `id`, display `name`, byte `length`, full SHA-256 `digest` as 32 JSON byte integers and ordered `parts` as object addresses. Names are unique per owner and fit 256 UTF-8 bytes. Allow at most 1,024 files of up to 64 MiB each. Divide into 1 MiB parts with only the last allowed to be shorter. Empty files have no parts. Verify the exact total and digest before returning any bytes.

The [code book](../src/grouped/codes.rs) has a `sets` array ordered by login `owner`. Each set has `owner`, a fresh `id` and ordered `codes`. Each code has an `id`, padded Base64 `value` holding UTF-8 bytes, and `state`. The state is `"available"`, `{"used":"<event-id>"}` or `{"unknown":"<event-id>"}`. A report receives a fresh event ID. Use 32 hex digits for all IDs. Require one set per participating login, 1 to 256 distinct values per set, up to 256 bytes per value and 16,384 codes per group. Each object must also fit the plaintext limit.
