# Measure a read and a login edit

This comparison measures the cost of starting a process and completing one operation on an encrypted file. It uses the public Vault API and the installed KeePassXC CLI. For repeated reads inside an already unlocked Vault, see [binding lookup](index.md#measure-a-read-session).

## A measured run before direct title lookup

This run used commit `46dad82`. The helper then searched a JSON copy of all the inspection metadata. The current helper borrows field metadata directly.

These are medians of three samples on Apple Silicon macOS with Vault 0.1.0, Rust 1.99.1 in release mode, libsodium 1.0.22 and KeePassXC 2.7.12. The [different password settings and file encodings](#what-the-comparison-can-establish) matter when interpreting these numbers.

| Logins | Program | Operation | Wall (ms) | CPU (ms) | Peak RSS (MiB) | File (bytes) |
|---:|---|---|---:|---:|---:|---:|
| | Vault | Version | 2.13 | 1.60 | 1.69 | |
| | KeePassXC | Version | 16.56 | 14.38 | 22.52 | |
| 10 | Vault | Read | 44.85 | 44.24 | 66.03 | 4,288 |
| 10 | KeePassXC | Read | 25.89 | 23.28 | 25.02 | 2,270 |
| 10 | Vault | Edit | 93.89 | 88.14 | 66.27 | 4,622 |
| 10 | KeePassXC | Edit | 33.84 | 31.12 | 25.34 | 2,670 |
| 1,000 | Vault | Read | 47.58 | 46.95 | 66.03 | 412,168 |
| 1,000 | KeePassXC | Read | 47.28 | 44.42 | 29.70 | 60,158 |
| 1,000 | Vault | Edit | 96.16 | 91.82 | 69.95 | 412,502 |
| 1,000 | KeePassXC | Edit | 72.71 | 69.83 | 30.14 | 60,286 |

Read times at 1,000 logins were close. KeePassXC completed both edits sooner and used less memory and storage. Vault derives one key to open the input and another for the fresh output. Each derivation uses a 64 MiB work area. The measurements include both derivations on edits.

## Reproduce the comparison

Use Linux or macOS, Python 3.9 or later, KeePassXC with its CLI, and the [Rust build prerequisites](../README.md). Run from the repository root with the locked dependencies cached.

```sh
cargo build --frozen --release --example bench_vault
python3 tools/compare.py
```

If the CLI is outside your search path, pass `--keepassxc /path/to/keepassxc-cli`. On macOS the application bundle usually contains `/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli`. Pass `--vault /path/to/bench_vault` for a nonstandard build location. The driver uses three samples per operation by default. Use `--samples 1` to check the setup quickly.

The [Linux check](../.github/workflows/desktop.yml) uses one sample to verify the fixtures and results. It has no performance threshold. Collect repeated measurements on the same machine for timing comparisons.

The [driver](../tools/compare.py) generates 10 and 1,000 distinct synthetic logins. Each has a title, a username and a reproducible 24-character password. It imports the same data through KeePassXC XML and Vault field batches. The [Rust helper](../examples/bench_vault.rs) accepts only the public test key. Passwords travel over standard input. A private temporary directory holds the plaintext fixture and encrypted files and is removed on exit. Never supply real data.

## What each row measures

- **Version** runs `--version` to show the cost of launching each executable and printing its version. Each executable has already run once. This gives context for a short operation, so the driver leaves the full launch cost in the read and edit times.
- **Read** opens the original file and returns the password of the last login by title. The Rust helper uses `record_by_title` to borrow the matching field metadata. KeePassXC uses `show`.
- **Edit** opens the same starting data, changes that password and saves. Vault uses `save_as` to write a fresh file, including its synchronization and authenticated read-back. KeePassXC uses `edit` on a fresh copy made before timing. Both retain one prior login. Neither workload includes a separate application backup or a sync operation.

Every sample starts a new process. The driver alternates program order between rounds. It checks the original files and reopens every edited file to compare all current logins and retained versions. Setup, copies and these independent checks run outside the timer. The operating system can cache files and executable pages.

The driver reports the median of each column. Wall time runs from process launch through exit. CPU time adds user and system time for the child. Both are in milliseconds. Peak resident memory comes from `wait4` for that child, converted from bytes on macOS or KiB on Linux to MiB. It includes the executable, libraries and working memory. The script adds no counters from the Python process. Process startup can influence the reported peak, especially for small workloads. File size is the length in bytes of the original file for a read and of the saved file for an edit. Compression, generated identifiers and metadata can change the size between runs.

## What the comparison can establish

[Vault v1](../FORMAT.md#encryption-profile-1) uses uncompressed JSON, Argon2id with two passes and 64 MiB for password derivation, and XChaCha20-Poly1305. KeePassXC 2.7.12 on the measured system produced gzip-compressed KDBX 3.1 with AES-256 and AES-KDF at 1,000,000 rounds for both `import` and `db-create`. The CLI offered no choice of derivation algorithm. The driver reads the version and compression from the generated header and the cipher and derivation settings from `db-info`. It checks the settings again on the last edit.

The results describe those defaults, programs and workloads. Derivation cost, memory requirements, metadata, compression and save guarantees differ. The comparison cannot establish equivalent security, isolate file format speed or predict the behavior of KDBX 4, a GUI session or a vault with attachments and extensive history. Small differences across a few samples can reflect other activity on the machine.
