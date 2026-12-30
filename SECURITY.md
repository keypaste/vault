# Security boundaries

**Experimental. Use synthetic data only.** This implementation has had no independent production security assessment.

For scoped groups, review the [separate trust and storage boundaries](docs/scoped.md#boundaries). A record key exposes every field in that version. The host controls access to individual values.

## Trust and exposure

- The v1 password unlocks one complete snapshot, including history, deleted values retained there, attachments and opaque settings. Anyone with it can rewrite IDs or replay an older valid file. The [synthetic fixtures](vectors/README.md) use a public test password.
- Keep the unlocked object, passwords and all revealed values inside the trusted application. The application authenticates users, obtains approval, isolates untrusted code and decides which operation or disclosure is allowed. A successful lookup cannot establish authority.
- File names, sizes and envelope versions are visible. Inspection exposes metadata, including labels and history. Keep sensitive content out of names. The engine clears selected buffers. Temporary copies, host allocations, crash reports and logs need separate handling.
- Apply disclosure rules to historical values and attachments as well as current ones. [Removing history](docs/history.md) changes the draft. Earlier files, backups and other sessions can still hold removed data, even after saving or changing the password.
- A restore receipt identifies content and can be forged by someone with its password. The host must obtain approval for the exact operation and selection.
- Use a trusted private local directory and a trusted installation of libsodium. A fresh-path write requires hard links. The [cooperative save protocol](docs/recovery.md) depends on local locking, rename and synchronization. Other writers, a compromised account, untrusted directories and network filesystems fall outside its guarantees.

## Review before deployment

Record the exact revision, dependency lockfile, toolchain, target OS, filesystem and loaded native library. Run the [verification suite](README.md#verify) with synthetic inputs. Check the [encryption profile](FORMAT.md), input limits, failure handling, buffer lifetimes, history and reference preservation, and the files surviving a refused or interrupted write.

Review the actual host separately, including its language boundary, approval flow, plaintext handling, backup retention and recovery procedures. Track untested conditions and reproducible failures alongside successful retests.
