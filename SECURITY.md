# Security boundaries

**Use synthetic data only.** The Scoped version 3 byte contract is stable. The [CBOR candidate](docs/candidate-review.md) has a separate review scope. The engine and its native interface have had no independent production security assessment. The [conformance results](docs/scoped-conformance.md) cover specific interoperating implementations and files.

## Scoped groups

- Protect trusted checkpoints, writer enrollment and recipient identities outside the object store. A valid signature on an old checkpoint cannot establish freshness. The private catalog reveals identifiers, grant counts and generations. Keep the catalog, factor material, local wrappers and publication journal out of shared storage.
- Unlocking a group reveals its search terms. A group key can open the retained versions in that generation. A record version key exposes all fields in that revision. Releasing a key or a plaintext copy cannot be undone by locking a session. The host must enforce who may use a value and who may read it.
- Keep backups and the means to open them separately. Rotation protects a new generation. It cannot invalidate an old copy or recover a forgotten factor. Previously authorized readers keep access to any unchanged shared groups.
- On-demand reads leave unrelated content unchecked. Run a full inspection when checking a backup or accepting a copy. Review the [host responsibilities](docs/scoped.md#boundaries) and [interrupted write procedure](docs/scoped.md#surviving-an-interruption).
- [X-Wing](https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation) applies to the device transfer. The index, version and transfer signatures use [Ed25519](https://doc.libsodium.org/public-key_cryptography/public-key_signatures). This format makes no claim of end-to-end post-quantum protection.

## Indexed groups and optional sync

The [indexed draft](docs/indexed.md) authenticates the changed path on each save. Use the [log inspection and group checks](docs/log-store.md#using-the-file) together before trusting a backup. Old and abandoned writes can remain in the file. The [independent reader](docs/indexed.md#independent-read-check) covers a limited fixture. The older desktop conformance results do not establish portability for this draft.

The [optional sync example](sync/README.md) relies on a host for identity, authorizations and independent rollback protection. A replacement writer needs a fresh sign-in and a separate [owner kit](sync/client/identity.md). The service cannot enforce a sign-in for offline copies held with their matching grants and keys. The examples use disposable identities and storage.

## v1 snapshots

- The v1 password unlocks one complete snapshot, including history, deleted values retained there, attachments and opaque settings. Anyone with it can rewrite IDs or replay an older valid file. The [synthetic fixtures](vectors/README.md) use a public test password.
- Keep the unlocked object, passwords and all revealed values inside the trusted application. The application authenticates users, obtains approval, isolates untrusted code and decides which operation or disclosure is allowed. A successful lookup cannot establish authority.
- File names, sizes and envelope versions are visible. Inspection exposes metadata, including labels and history. Keep sensitive content out of names. The engine clears selected buffers. Temporary copies, host allocations, crash reports and logs need separate handling.
- Apply disclosure rules to historical values and attachments as well as current ones. [Removing history](docs/history.md) changes the draft. Earlier files, backups and other sessions can still hold removed data, even after saving or changing the password.
- A restore receipt identifies content and can be forged by someone with its password. The host must obtain approval for the exact operation and selection.
- Use a trusted private local directory and a trusted installation of libsodium. A fresh-path write requires hard links. The [cooperative save protocol](docs/recovery.md) depends on local locking, rename and synchronization. Other writers, a compromised account, untrusted directories and network filesystems fall outside its guarantees.

## Review before deployment

Record the exact revision, dependency lockfile, toolchain, target OS, filesystem and loaded native library. Run the [verification suite](README.md#verify) with synthetic inputs. Obtain an independent assessment of the applicable [scoped](docs/scoped-format.md) or [snapshot](FORMAT.md) protocol and implementation. Include enrollment, cryptographic library integration, input limits, failure handling, buffer lifetimes, history and reference preservation, and the files surviving a refused or interrupted write. Recheck fixes on the intended build.

Review the actual host separately, including its language boundary, approval flow, plaintext handling, backup retention and recovery procedures. Track untested conditions and reproducible failures alongside successful retests.
