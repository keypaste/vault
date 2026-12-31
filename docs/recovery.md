# Local saves and backup recovery

**Experimental. Use synthetic data only.** A trusted Rust host can use `vault::recovery::LocalVault` to replace one existing snapshot while keeping an independent encrypted copy of the previous file. Ordinary `Vault::save_as` still requires a fresh output.

Use a stable private directory on a local filesystem with hard links, advisory directory locks, atomic rename and directory synchronization. Every editor replacing the original must cooperate. Keep the directory and its ancestors under trusted control. Other programs, sync services, network filesystems and a hostile process running as the same user can defeat these assumptions.

The [host integration test](../tests/host.rs) demonstrates a verified edit and backup. The [interruption tests](../crates/v1/src/recovery/tests.rs) exercise two competing editors and check the surviving files after a process exits.

## Save an edit

1. Call `LocalVault::open(path, password)`. The editor authenticates a regular file with one hard link. It resolves the parent directory and refuses a symbolic link at the file name.
2. Inspect `editor.vault()` and edit through `editor.vault_mut()`. No lock is held while you decide. `editor.version()` returns the SHA-256 of the last confirmed encrypted file as lowercase hex. In-memory edits leave this value unchanged.
3. Call `editor.commit(backup_path, password)` with the current password and a fresh backup path in the same directory. Relative paths use the working directory at the time of each call. On success, the editor now tracks the new file version.

The commit waits for an exclusive lock on the directory. This serializes cooperating saves across file replacement, including saves to other vaults in that directory. The editor reauthenticates the source, checks the vault ID and confirms that the file and draft share the version originally opened. An unrelated edit or a fresh encoding of the same document can make another editor stale.

The writer stages and verifies fresh encryption in that directory. It writes a separate copy of the authenticated original bytes and checks the copy byte for byte. Both files are synchronized, then the directory is synchronized. The editor rechecks the backup, staged version and source before replacing the source by rename. It synchronizes the directory again before releasing the lock. New files request owner-only read and write access. Replacement changes the file identity and does not preserve custom permissions or extended attributes.

## Recover a reviewed file

Open the chosen backup with `LocalVault::open(backup_path, password)`. Review its vault ID, records and any content needed for the decision. Save `review.version().to_owned()` in trusted host state **before editing**. The digest identifies the exact bytes reviewed. It cannot prove approval, establish age or detect replay of those same bytes.

After a restart, call `vault::recovery::recover(backup_path, &version, fresh_path, password)`. The function authenticates and validates the backup again, checks the retained digest and writes a verified independent copy to a fresh path. It never selects by name or time, replaces the current file or removes a backup. Inspect the recovered file before choosing which version to use.

**Backups retain their passwords.** A later password change leaves earlier files readable under their original passwords, including deleted values and retained history. The host owns retention decisions. Copies on the same disk cannot protect against losing that disk.

## After a refusal or interruption

| Result | What to check |
|---|---|
| `stale_snapshot` | A version check failed. Reopen the current file, compare changes and decide which edits still apply. There is no automatic merge. |
| `unsafe_file` | Check the file type and link count. Do not follow an alias to force replacement. |
| `output_exists` | The requested new path is occupied. Keep it intact and choose another path. |
| `copy_uncertain` | The new copy was linked but its final link count or directory synchronization could not be confirmed. Inspect it. During a commit this happens before replacement. |
| `commit_uncertain` | Replacement was attempted. Inspect both the current file and the backup. This editor refuses further commits. Reopen the chosen version before continuing. |

Other commit refusals happen before replacement. Edits remain available in memory and a completed backup can remain on disk. After a process interruption, inspect the current file and known backup paths independently. An interrupted write can leave encrypted `.vault-*.pending` or `.vault-*.replacement` files. A pending file can be incomplete or share a hard link with a published copy. Keep uncertain files until you have verified the version you need. The engine never promotes leftovers automatically.

The recovery tests interrupt real processes after staging, after backing up and after rename. They check the surviving files and probe the lock from another process. These checks cannot establish how a filesystem or storage device behaves during power loss.
