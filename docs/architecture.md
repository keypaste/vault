# Engine architecture

The vault library validates, opens and saves encrypted data. The host chooses who may use a secret, protects accepted checkpoints and decides where copies travel. A storage provider holds bytes and publishes a head, the address of the current version.

## Start at the caller

Each arrow points to a direct code dependency. The diagram shows how a caller reaches the library and its CBOR codec. The test tools sit outside this graph.

```mermaid
flowchart TD
    Host["Host application"]
    Sync["vault-sync<br/>Optional adapter"]
    Rust["vault<br/>Public Rust API"]
    Native["vault-ffi<br/>Native ABI"]
    V1["vault-v1<br/>Whole snapshots"]
    Scoped["vault-scoped<br/>Groups and revisions"]
    Base["vault-base<br/>Shared primitives"]
    Codec["keypaste-cbor<br/>Deterministic CBOR"]
    Host --> Rust
    Host --> Sync
    Sync --> Rust
    Sync --> Base
    Rust --> V1
    Rust --> Scoped
    Rust --> Base
    Native --> Scoped
    Native --> Base
    V1 --> Base
    Scoped --> Base
    Scoped --> Codec
```

- Rust applications import [`vault`](../src/lib.rs). The default API exposes v1. The `scoped` feature adds the group API. Existing imports, including `vault::recovery` and `vault::scoped`, stay at this entry point.
- The [native boundary](../bindings/c/src/lib.rs) checks buffers and maps errors. [Handle state](../bindings/c/src/state.rs) owns the open group. Building the native library requires only the scoped engine and shared primitives from this workspace.
- The v1 and scoped crates use [shared primitives](../crates/base/src/lib.rs) for bounded serialization, transient buffers, password-based encryption, staging and platform operations. Each owns its file headers, validation and publication rules. Neither imports the other.
- The [optional sync client](../sync/README.md) lives in its own Cargo workspace. It calls Vault and the shared primitives. Local engine users need no HTTP, account or database code. A service can implement the [request protocol](../sync/server/wire.md) without linking the engine.

## Where a format change belongs

For catalog profiles the [signed header](../crates/scoped/src/scoped/format.rs) selects the catalog, index and record encoding together. The host picks a profile on creation or requests an [explicit conversion](scoped.md#converting-an-owned-vault-to-compactlogin) into a fresh store. A reader authenticates the stored choice before using its contents. The [native interface](native-candidate.md) and Rust library share that decision for the formats they both expose. The Rust-only [indexed profile](indexed.md) has its own signed group root and no catalog. Choosing a file layout by itself does not change a group’s format.

| Responsibility | Implementation | Boundary |
| --- | --- | --- |
| Trust and publication | [Owned vault](../crates/scoped/src/scoped/owned.rs) | Checks the pinned digest and signature. Publishes groups together. |
| Catalog invariants | [Catalog](../crates/scoped/src/scoped/catalog.rs) | Checks ownership, generation, writer, grant order and limits across encodings. |
| Catalog bytes | [Catalog wire codec](../crates/scoped/src/scoped/wire/catalog.rs) | Maps grants to the selected JSON or CBOR layout. Never selects a trusted writer. |
| Record shape | [Login eligibility](../crates/scoped/src/scoped/wire/body/login.rs) | Selects a lossless short form only inside the compact profile. Both encoding and decoding use the same decision. |
| Page encoding | [Page codec](../crates/scoped/src/scoped/paged/codec.rs) and [writer table](../crates/scoped/src/scoped/paged/writers.rs) | Replaces repeated writer keys inside one page and restores them before verification. |
| Primitive encoding | [Keypaste CBOR](https://github.com/keypaste/cbor) | Checks deterministic scalar and container representations. It has no vault or store dependency. |

Format logic stays above the generic codec. The [layer map](../tools/architecture/dependencies.rs) limits direct CBOR imports to the encoding modules. Schema validation and measurements run outside the library. The explicit [compression study build](compact-login.md#bounded-compression) adds bounded Zstandard frames in `vault-base`. Ordinary builds omit the module and reject compressed profiles.

## Follow one indexed edit

1. The host supplies an independently trusted checkpoint, writer list and group key. [IndexedGroup](../crates/scoped/src/scoped/indexed.rs) authenticates the root. Each record ID selects one path of [encrypted nodes](../crates/scoped/src/scoped/indexed/tree.rs). The existing record reader verifies the chosen revision. Text search still visits all index pages.
2. The [edit path](../crates/scoped/src/scoped/indexed/changes.rs) stages the new signed version, history and replacement path. The [verifier](../crates/scoped/src/scoped/indexed/audit.rs) checks the change against its accepted predecessor. The host records both possible heads before publication.
3. [LogStore](log-store.md) appends packets and lookup pages, checks the append and changes the active slot. A directory can implement the same store contract. Storage sees packet addresses and bytes. The engine checks their signed meaning.
4. A host may now [synchronize](../sync/README.md) the encrypted change. It can instead stay offline. The independent host receipt and the signed vault root have different jobs. The host remembers which version it accepted and the root authenticates its contents.
5. Before trusting a backup, inspect the reopened storage and all reachable data at the selected checkpoint. Review unresolved conflicts and links separately. An incremental save can succeed with unrelated damage that this full check will detect.

The [offline measurements](save-report.html) show the cost of each step and the effect of record width, total field count and prior edits.

## Follow a scoped read

1. A caller supplies a [store](../crates/scoped/src/contract.rs), a group key, trusted writers and an accepted checkpoint. [Group loading](../crates/scoped/src/scoped/group/load.rs) authenticates the update, selects its format and checks the index before returning the group.
2. A [paged index](../crates/scoped/src/scoped/paged/read.rs) opens the current index pages for this group. The engine retains search terms and record references. [Search](../crates/scoped/src/scoped/group.rs) can use these without opening each record body.
3. [Reading a revision](../crates/scoped/src/scoped/group/read.rs) checks the head and writer, opens the selected version and passes the authenticated format to the [record decoder](../crates/scoped/src/scoped/wire.rs). An older version can require history pages. A file requires a separate read.
4. [History and inspection](../crates/scoped/src/scoped/history.rs) and [merging](../crates/scoped/src/scoped/merge.rs) build on those operations. Full verification intentionally visits every referenced version.

The vault defines [tickets](../crates/scoped/src/scoped/version/cbor.rs), [record bodies](compact-login.md#reading-and-writing) and the [signed profile](scoped5-format.md#selecting-a-profile). Changing the meaning of existing bytes requires a distinct signed format.

## Follow a save

| Operation | Who owns it | What must hold |
| --- | --- | --- |
| Create a v1 snapshot | [v1 storage](../crates/v1/src/storage.rs) | Verify the staged file and refuse to overwrite another file. |
| Replace a local snapshot | [v1 recovery](../crates/v1/src/recovery.rs) | Recheck the original and backup before replacement. |
| Publish a group | [Group publication](../crates/scoped/src/scoped/group/publish.rs) | Prepare a signed update and publish only against the expected head. |
| Save one indexed group | [Indexed publication](../crates/scoped/src/scoped/indexed/changes.rs) | Verify the new versions and changed path against an accepted predecessor. Persist the proposed checkpoint before changing the head. |
| Publish a private catalog | [Owned vault](../crates/scoped/src/scoped/owned.rs) | Keep the group grants and checkpoints consistent under the owner's published head. |
| Convert a saved profile | [Migration](../crates/scoped/src/scoped/owned/migration.rs) | Verify the copy, start new ancestry and expose pairs of changed tickets to the host. |
| Change the group generation | [Rotation](../crates/scoped/src/scoped/rotation.rs) | Limit disclosure to the selected contents. A host retaining [writer evidence](scoped.md#keeping-writer-evidence) protects it separately. |
| Reduce a package | [Saved-copy logic](../crates/scoped/src/scoped/owned/portable.rs) | Stage from an accepted checkpoint. A [copy with a merge base](package-format.md#measuring-and-reducing-growth) preserves the ancestry that later merges need. |
| Persist scoped objects | [Directory](../crates/scoped/src/store/directory.rs), [package](../crates/scoped/src/store/package.rs) or [log](../crates/scoped/src/store/log.rs) | All implement the store contract. A directory adds changed objects. A package writes a verified replacement. A log appends changes for one namespace. |

Group operations depend on the store contract. Its implementations share [local locking and directory checks](../crates/scoped/src/store/common.rs). [Directory and package backups](../crates/scoped/src/store/backup.rs) and [log backups](log-store.md) provide read-only views of a predecessor. The storage code never needs a decrypted record. A [sequential backup](package-format.md#sequential-backup) streams committed packets and rebuilds the package index below the store contract.

The [signed collection](size-lab.md#signed-collection) is a separate example. It consumes the engine’s ID and encryption primitives. The engine never calls the example. The study build shares one bounded compression primitive between the two experiments.

## Check a change

Run `cargo test --frozen -p vault-architecture` for the dependency checks alone. Both the default test command and the [workspace suite](scoped-conformance.md#running-the-checks) include them.

The [layer map](../tools/architecture/dependencies.rs) checks Cargo dependencies, limits the public Rust roots to modules and reexports, and assigns each production module a place. Its [source check](../tools/architecture/source.rs) reads Rust syntax across feature and platform branches. It checks imports, explicit paths, direct calls on `self` and named inherent methods. A new module must have an explicit place in the map.

A reviewer still needs to trace calls through local variables, traits, callbacks and generated code. The checks do not expand macros or resolve Rust types. Use the [format and recovery checks](scoped-conformance.md#what-to-check) for changes that could affect bytes or behavior. Native platform tests are needed for operating system guarantees.
