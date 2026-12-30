# Follow a token change through Vault

**Experimental. Use synthetic data only.** The application calling this Rust library is the *host*. It decides who can unlock data, which values to reveal and where to send them. Read the [security boundaries](../SECURITY.md) before integration.

The Store project gets its `TOKEN` variable from a record called Payments. What happens when the token changes? Follow the diagrams or open the [interactive explorer](explorer.html) locally in a browser.

## Open and save a snapshot

```mermaid
flowchart TD
    A["Encrypted v1 file"] -->|Open and validate| B["Unlocked snapshot"]
    B -->|Edit Payments| C["Draft in memory"]
    C -->|Vault save_as| D["Fresh v1 file"]
    C -->|LocalVault commit| E["Updated file and backup"]
```

Opening a [v1 file](../FORMAT.md#decrypted-document) authenticates and validates the whole snapshot. The host can read every record, including history. Edits stay in memory until saved.

* [`Vault::save_as`](../src/lib.rs) encrypts the whole draft, verifies it by reading it back and publishes a fresh file. History and encoded attachments can push a draft over the 8 MiB plaintext limit.
* To replace a local file, open [`LocalVault`](recovery.md#save-an-edit) **before editing**. Its commit checks the starting version and backs up the original first. If the outcome is uncertain, [inspect both files](recovery.md#after-a-refusal-or-interruption).

The optional [compact experiment](compact.md) compresses whole snapshots when that saves space. Its separate format preserves every ID on conversion. New compact records can reconstruct initial field and revision IDs when opened.

## Follow a project reference

```mermaid
flowchart TD
    A["Project, stage and variable"] --> B["Binding"]
    B -->|Record ID| C["Payments"]
    C --> D["Current revision"]
    D --> E["Token field"]
    B -->|Field ID and kind| E
    C --> F["Earlier revisions"]
```

A *binding* maps a project ID, stage and variable name to a record ID, field ID and expected kind. [Lookup](index.md#resolve-project-variables) returns metadata. The host authorizes and reads the value separately.

Renaming the field or rotating the token keeps the field ID. The project still points to the current token. Replacing or deleting the field breaks the link. Reusing the label cannot [repair the binding](catalog.md#repair-an-assignment-from-rust).

An edit checks the current revision and moves it into [history](history.md). A [batch of field changes](batch.md) makes one revision. To undo a rotation, review the older revision and [restore it](../README.md#exact-restore-after-restart) as a **new** current revision. Restore rechecks both revisions and their attachment bytes. Field IDs and kinds must match. Save the result.

## Give a second device access to one group

The optional [grouped experiment](grouped.md) lets the host keep Shop and Personal separate. A *keyring* holds the names, IDs and keys for the groups it can open.

```mermaid
flowchart TD
    A["Laptop keyring"] --> B["Personal key"]
    A --> C["Shop key"]
    D["Tablet keyring"] --> C
    B --> E["Personal group"]
    C --> F["Shop group"]
```

The host delivers a [subset](../src/grouped/access.rs) with only the Shop key to the tablet. Both devices can read and write Shop. Only the laptop holds the Personal key. Changing a keyring password leaves existing keys usable.

## See what a grouped commit writes

The local [`DirectoryStore`](../src/grouped/store.rs) keeps immutable encrypted objects. Each group has its own *head*, a pointer to the published *manifest*. This list identifies every record and related object in that version.

```mermaid
flowchart TD
    H["Shop head"] --> N["New manifest"]
    N -->|Parent| P["Previous manifest"]
    P --> A["Old Payments record"]
    P --> B["Unchanged Mail record"]
    N --> B
    N --> C["New Payments record with history"]
```

Changing only the token field writes **two objects**. One holds the updated Payments record with all its retained history. The other is the new manifest, which links to its parent. Both manifests point to the same Mail object. The [commit code](../src/grouped/manifest.rs) still checks every record.

Opening Shop loads every record, the catalog of projects, embedded attachments and settings, the external file index and the website code book. A missing record prevents opening the group. External file contents load separately.

The store changes the head only if it still matches the starting version. A failed attempt can leave unpublished objects. On `commit_uncertain`, keep the draft. Once the store has finished processing the request, call `resolve_commit` before another commit or refresh. An unrelated head can leave the outcome unresolved.

## Files, website codes and emergency access

* **External files** follow the record ID across revisions. [Attaching a file](../src/grouped/files.rs) stores encrypted parts of up to 1 MiB each. Commit the group to publish the index change. A file with a missing part can still appear in the list. Reading it fails before returning any bytes.
* **Website backup codes** belong to a login. [Selecting a code](../src/grouped/codes.rs) reveals it. Mark it used if the website accepts it or unknown if the outcome is uncertain, then commit. Restoring the login leaves these statuses alone. Opening an older group with `open_revision` marks available codes unknown because someone may have used them since.
* **An emergency kit** restores access to enrolled groups. The [recovery example](../examples/recover_groups.rs) uses the kit, a separately protected recovery key and a trusted vault ID to create a new keyring. It can open later Shop edits if the objects survive. Keep independent backups of the encrypted objects. An older head can still authenticate, so retain the approved version independently and use `open_pinned` to require that exact head.

## When two devices edit Shop

```mermaid
flowchart TD
    A["Shared version"] --> B["Laptop edits Payments"]
    A --> C["Tablet edits Mail"]
    B --> D["Laptop commits"]
    D --> E["Tablet refreshes"]
    C --> E
    E --> F["Combined draft"]
    F --> G["Tablet commits"]
```

In the [local example](../examples/grouped.rs), both devices start from the same version. The laptop commits first, so the tablet's commit fails as stale. [Refresh](../src/grouped/reconcile.rs) checks that the new head descends from the shared version and combines the separate edits in memory. The tablet still has to commit. The host supplies any transport between devices.

If both devices independently change different fields of Payments, the record conflicts. File changes and code use can also conflict. Refresh leaves the original draft intact for the host to review alongside the published version. For separate **v1 files**, the host supplies the common base and both edited snapshots to [`sync::merge`](sync.md) and saves the reviewed result separately.

### What if both devices saved and restarted?

```mermaid
flowchart TD
    A["Last common version A"] --> B["Laptop saved B"]
    A --> C["Tablet saved C"]
    B --> D["Reopen and compare both histories"]
    C --> D
    D -->|Conflict| E["Keep B and C for review"]
    D -->|Independent edits| F["Review the merged draft"]
    F -->|Approve and check C again| G["Publish on the tablet"]
```

[Saved-copy merge](grouped.md#merge-saved-copies-after-restart) verifies the last common version and returns a separate draft. The laptop can supply file parts missing on the tablet. Publication leaves the laptop's copy intact. Before another independent round, the host must bring both devices to the accepted version. The engine rejects a comparison across a merge they have yet to share.

## What the measurements show

In the [file benchmarks](performance.md#a-measured-run), creating 1,000 logins in compact format gave the smallest file after one edit. Read and edit times still included starting a process and unlocking the file. The [lookup benchmarks](index.md#measure-a-read-session) isolate repeated reads after unlocking.

The [grouped measurements](performance.md#grouped-storage) track bytes, time and memory for one edit. A device already holding the previous version fetches just the new manifest and changed record in that case. The manifest grows with the record count, so the same two objects can cost more in a larger group. The [million-login benchmark](performance.md#scaling-to-a-million-logins) shows how much work a host saves by opening just the authorized group it needs.
