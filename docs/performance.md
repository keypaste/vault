# Measure a read and a login edit

This comparison measures one operation on an encrypted file in a newly started process. It uses the public Vault API and the installed KeePassXC CLI. For repeated reads inside an unlocked vault, see [title and binding lookups](index.md#measure-a-read-session).

## A measured run

**New compact records saved space.** After one edit at 1,000 logins, the native compact file was 28.8% smaller than the KDBX file. Converting an existing v1 file cut its size by 77.9% while preserving the IDs, leaving it 50.5% larger than KDBX. The 4,000 random record, revision and field IDs in the original fixture occupy 64,000 bytes in the compact table alone.

**KeePassXC edited faster and used less peak memory** at both sizes. With 1,000 logins, median read times ranged from 49.57 to 55.14 ms. The [different password settings](#what-the-comparison-can-establish) matter when interpreting these results.

These are medians of eight samples on Apple Silicon running macOS 26.6, with Vault 0.1.0 built in release mode using Rust 1.99.1, libsodium 1.0.22 and KeePassXC 2.7.12. **Vault** uses v1. **Converted** and **Native** use the same [experimental compact format](compact.md). Converted starts from the exact v1 fixture. Native creates the same logins with reconstructible initial IDs. Creation and conversion take place outside the timed operations.

| Logins | Program | Operation | Wall (ms) | CPU (ms) | Peak RSS (MiB) | File (bytes) |
|---:|---|---|---:|---:|---:|---:|
|  | Vault | Version | 1.58 | 1.16 | 1.72 |  |
|  | Compact | Version | 1.44 | 1.05 | 1.70 |  |
|  | KeePassXC | Version | 15.81 | 13.69 | 22.61 |  |
| 10 | Vault | Read | 46.13 | 45.38 | 66.06 | 4,288 |
| 10 | Converted | Read | 46.78 | 45.90 | 66.05 | 1,231 |
| 10 | Native | Read | 47.90 | 46.92 | 66.05 | 755 |
| 10 | KeePassXC | Read | 26.96 | 23.94 | 25.11 | 2,158 |
| 10 | Vault | Edit | 95.14 | 89.91 | 66.23 | 4,622 |
| 10 | Converted | Edit | 97.35 | 92.20 | 66.27 | 1,320 |
| 10 | Native | Edit | 98.10 | 92.52 | 66.30 | 812 |
| 10 | KeePassXC | Edit | 35.68 | 32.63 | 25.40 | 2,758 |
| 1,000 | Vault | Read | 50.83 | 49.35 | 66.06 | 412,168 |
| 1,000 | Converted | Read | 49.57 | 48.24 | 66.05 | 91,079 |
| 1,000 | Native | Read | 55.14 | 53.00 | 66.05 | 43,084 |
| 1,000 | KeePassXC | Read | 52.46 | 48.59 | 29.90 | 60,094 |
| 1,000 | Vault | Edit | 107.08 | 99.98 | 66.89 | 412,502 |
| 1,000 | Converted | Edit | 103.44 | 97.58 | 67.02 | 91,167 |
| 1,000 | Native | Edit | 106.36 | 100.13 | 67.00 | 43,145 |
| 1,000 | KeePassXC | Edit | 81.09 | 76.41 | 30.35 | 60,590 |

## Compact ID processing

The writer now reuses what it knows about [initial IDs](compact.md#how-the-experiment-stores-a-snapshot). On the same edited 1,000-login native file, compact encoding used 1.46 ms of CPU on `2325a22` and 0.76 ms with the change. ID strings in the original unlocked file reserved 128,000 bytes, down from 224,000. The string capacities exclude allocation overhead and other parts of the vault.

These are separate diagnostic measurements. A temporary probe encoded an authenticated document in memory, including projection and compression. It excluded key derivation and disk access. The CPU figures are medians of three runs, each taking the median of seven four-encode batches and dividing by four. Both builds produced matching digests of the expanded document and packed body.

Full edits showed a small memory saving and no consistent speedup. In 16 paired edits of the same native file, peak resident memory fell in 15 pairs, with a median reduction of 0.14 MiB. Elapsed time fell in seven pairs. Six rounds rotated the two builds and KeePassXC through all orders. Ten further rounds alternated the two builds alone. Each build reopened the other's output and checked the current and previous logins. The optional title index stays off for these single queries.

## What changed in v1

The helper formerly copied the metadata of every record and historical revision into a JSON tree. The direct [title lookup](catalog.md#reading-and-saving) scans current titles for a unique exact match and borrows the selected fields. It leaves the file format, revision checks and encryption profile unchanged.

These earlier measurements compare commit `46dad82` on the left with the introduction of direct title lookup on the right. Both used the same v1 input files. After one untimed round, five rounds alternated launch order. The earlier executable reopened and checked each edited output. File sizes stayed identical. Compare each pair within this run because system load differed from the four-way run.

| Logins | Task | Wall (ms) | CPU (ms) | Peak RSS (MiB) |
|---:|---|---:|---:|---:|
| 10 | Read | 50.83 → 50.36 | 50.06 → 49.66 | 66.05 → 66.06 |
| 10 | Edit | 105.48 → 103.02 | 100.90 → 97.95 | 66.27 → 66.25 |
| 1,000 | Read | 52.86 → 51.27 | 51.82 → 50.12 | 66.05 → 66.06 |
| 1,000 | Edit | 106.39 → 104.50 | 100.53 → 100.30 | 69.97 → 66.89 |

The consistent change was a 3.08 MiB reduction in peak resident memory for the larger edit. The 64 MiB password work area still dominates peak memory. In a separate three-sample timing probe of the earlier build at 1,000 logins, key derivation accounted for a median 91.9% of read CPU and 93.8% of edit CPU. The two derivations per edit had a combined median wall time of 83.8 ms. The median time for the old title lookup was 0.72 ms. These diagnostic timings include instrumentation. Small differences in end-to-end timing can reflect other activity on the machine.

## Reproduce the comparison

Use Linux or macOS, Python 3.9 or later, KeePassXC with its CLI and the [Rust build prerequisites](../README.md#desktop-build). Run from the repository root with locked dependencies cached. For the default two-program comparison, run the following commands.

```sh
cargo build --frozen --release --example bench_vault
python3 -I -B tools/compare.py
```

To include both compact cases and give all four inputs the same number of turns in each position, use a multiple of four samples.

```sh
cargo build --frozen --release --features compact-experiment --example bench_vault --example bench_compact
python3 -I -B tools/compare.py --compact --samples 8
```

If the CLI is outside your search path, pass `--keepassxc /path/to/keepassxc-cli`. On macOS the application bundle usually contains `/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli`. Use `--vault /path/to/bench_vault` and `--compact /path/to/bench_compact` for nonstandard build locations. The driver defaults to three samples per operation. Use `--samples 1` to check the setup quickly.

The [Linux check](../.github/workflows/desktop.yml) uses one sample to verify the default fixtures and results. It has no performance threshold. Collect repeated measurements on the same machine for timing comparisons.

The [driver](../tools/compare.py) generates 10 and 1,000 distinct synthetic logins. Each has a title, a username and a reproducible 24-character password. It imports the same data through KeePassXC XML and Vault field batches. The [shared Rust helper](../examples/benchmark/mod.rs) accepts only the public test key. Passwords travel over standard input. A private temporary directory holds the plaintext fixture and encrypted files and is removed on exit. Never supply real data.

## What each row measures

- **Version** runs `--version` to show the cost of launching each executable and printing its version. Each executable has already run once. The read and edit times also include launch costs.
- **Read** opens the original file and returns the password of the last login by title. Both Rust helpers use `record_by_title`. KeePassXC uses `show`.
- **Edit** opens the same starting data, changes that password and saves. Vault uses `save_as` to write a fresh file, including synchronization and authenticated read-back. KeePassXC uses `edit` on a fresh copy made before timing. Both retain one prior login. Separate application backups and sync operations are outside this workload.

Every sample starts a new process. The driver rotates program order between rounds. It checks each original file, verifies the converted metadata against v1 and reopens every edited file to compare all current logins and retained versions. For each Rust edit it also checks the expected header and compares the salt and nonce with the input. Setup, copies and these additional checks run outside the timer. The operating system can cache files and executable pages.

The driver reports the median of each column. Wall time runs from process launch through exit. CPU time adds user and system time for the child. Both are in milliseconds. Peak resident memory comes from `wait4` for that child, converted from bytes on macOS or KiB on Linux to MiB. It includes the executable, libraries and working memory. The counters exclude the Python driver. File size is the length of the original file for a read and of the saved file for an edit. Compression, generated identifiers and metadata can change the size between runs.

## What the comparison can establish

[Vault v1](../FORMAT.md#encryption-profile-1) uses uncompressed JSON, Argon2id with two passes and 64 MiB for password derivation, and XChaCha20-Poly1305. Compact uses the same password and encryption settings. Both derive one key to open the file and a second with fresh salt for the output. The two work areas are used sequentially.

KeePassXC 2.7.12 on this system produced gzip-compressed KDBX 3.1 with AES-256 and AES-KDF at 1,000,000 rounds. The driver reads the version and compression from the generated header and the cipher and derivation settings from `db-info`. It checks the settings again on the last edit.

The results describe those defaults, programs and workloads. Derivation cost, memory requirements, metadata, compression and save guarantees differ. The comparison cannot establish equivalent security, isolate file format speed or predict the behavior of KDBX 4, a GUI session or a vault with attachments and extensive history.
