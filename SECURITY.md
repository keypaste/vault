# Security boundaries

**Experimental. Use synthetic data only.** This implementation has had no independent production security assessment.

## Trust and exposure

- The password unlocks one complete snapshot, including history, deleted values retained there, attachments and opaque settings. Anyone with it can rewrite IDs or replay an older valid file. The [synthetic fixtures](vectors/README.md) use a public test password.
- Keep the unlocked object, passwords and all revealed values inside the trusted application. The application authenticates users, obtains approval, isolates untrusted code and decides which operation or disclosure is allowed. A successful lookup cannot establish authority.
- File names, sizes and envelope versions are visible. Inspection exposes metadata, including labels and history. Keep sensitive content out of names. The engine clears selected buffers. Temporary copies, host allocations, crash reports and logs need separate handling.
- Apply disclosure rules to historical values and attachments as well as current ones. [Removing history](docs/history.md) changes the draft. Earlier files, backups and other sessions can still hold removed data, even after saving or changing the password.
- A restore receipt identifies content and can be forged by someone with its password. The host must obtain approval for the exact operation and selection.
- The optional [compact experiment](docs/compact.md#files-and-trust) adds compression and predictable initial IDs for new records. Review its length exposure and buffer lifetimes separately.
- The optional [grouped experiment](docs/grouped.md) uses one persistent key per group. A key grants access to every retained version it protects and permits authoring changes. Subsets and emergency kits copy keys. Protect every copy. Password changes do not withdraw previous grants. Keep keys and trusted head IDs separate from object storage.
- A provider can withhold data or replay an old valid head. Pin independently approved versions, retain the actual shared base and keep backups of every required part. The local provider assumes a trusted directory and cooperating writers. It cannot enforce user permissions, identify a writer or guarantee freshness across devices.
- Use a trusted private local directory and a trusted installation of libsodium. Follow the [filesystem requirements](docs/recovery.md#filesystem-requirements) for your platform. Windows files inherit directory access controls. Other writers, a compromised account, untrusted directories and network filesystems fall outside the cooperative save guarantees.
- [Offline merge](docs/sync.md) requires the actual shared base. Authenticate all three copies and keep the base and both inputs until the result has been reviewed, saved and accepted by both sides. An unlocked merge holds multiple snapshots in memory. Protect conflict metadata and each copy accordingly.

## Review before deployment

Record the exact revision, dependency lockfile, toolchain, target OS, filesystem and loaded native library. Run the [verification suite](README.md#verify) with synthetic inputs. Check the [encryption profile](FORMAT.md), input limits, failure handling, buffer lifetimes, history and reference preservation, and the files surviving a refused or interrupted write.

Review the actual host separately, including its language boundary, approval flow, plaintext handling, backup retention and recovery procedures. Track untested conditions and reproducible failures alongside successful retests.
