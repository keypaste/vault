# Measure a read and a login edit

[Single-file comparison](#a-measured-run) · [Grouped storage](#grouped-storage) · [100,000 and 1,000,000 logins](#scaling-to-a-million-logins)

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

## Grouped storage

At 1,000 logins, a single edit with the [directory provider](grouped.md#open-and-publish) wrote **79.4% fewer logical bytes** than a fresh v1 snapshot. Wall time fell 12.8% and CPU time fell 30.9%. A fresh read took **32.2% longer**. Storing 1,006 separate files used **10.2 times** the allocated space of the single v1 file on this filesystem.

These are medians of five fresh processes after warmup on the [same system](#a-measured-run), alternating the order of operations. Both cases start with identical records and IDs. Each read selects the last password by title. Each edit rotates it and retains the previous revision. A separate process reopens each result and checks the changed record, history, and unchanged targets and values. Each timed edit starts from the original data.

| Logins | Operation | Wall ms | CPU ms | Peak MiB | Logical bytes written |
|---:|---|---:|---:|---:|---:|
| 10 | Read v1 | 43.66 | 42.97 | 65.98 | — |
| 10 | Read group | 43.77 | 43.13 | 66.00 | — |
| 10 | Edit v1 | 89.96 | 85.74 | 66.34 | 4,613 |
| 10 | Edit group | 62.47 | 44.07 | 66.00 | 1,995 |
| 100 | Read v1 | 44.59 | 43.97 | 65.98 | — |
| 100 | Read group | 45.68 | 45.02 | 66.00 | — |
| 100 | Edit v1 | 90.03 | 85.76 | 66.45 | 41,695 |
| 100 | Edit group | 64.45 | 45.99 | 66.00 | 9,557 |
| 1,000 | Read v1 | 44.24 | 43.61 | 65.98 | — |
| 1,000 | Read group | 58.49 | 57.84 | 66.00 | — |
| 1,000 | Edit v1 | 91.30 | 87.01 | 67.00 | 413,397 |
| 1,000 | Edit group | 79.63 | 60.15 | 66.00 | 85,159 |

Opening either case derives one key using the same password settings. Saving v1 to a fresh file derives another key. A grouped edit keeps the group key, writes a new record and manifest, and replaces the 64-byte head. The table counts those file lengths. Actual device writes also depend on filesystem metadata, buffering and synchronization.

### Local work after unlocking

Open includes finding and reading the value after the keyring is unlocked. Save and refresh start with two copies of the same group already open. After one copy commits, the second fetches the head and exactly two objects. The driver checks the downloaded bytes and the merged state. All requests go to the same local directory.

| Logins | Open ms | Save ms | Refresh ms | Refresh bytes |
|---:|---:|---:|---:|---:|
| 10 | 0.324 | 18.647 | 0.111 | 1,995 |
| 100 | 1.754 | 18.952 | 0.281 | 9,557 |
| 1,000 | 15.678 | 20.930 | 1.829 | 85,159 |

The next table includes the local keyring and all retained objects. Each pair gives **logical / allocated** bytes. Allocated bytes count file blocks, excluding directory overhead. Ten successive rotations of the same login add 20 files. The driver reopens the first, middle and final versions. Each changed record includes its own history and every retained manifest still takes space.

| Logins | v1 at creation | Group at creation | Group after ten rotations |
|---:|---:|---:|---:|
| 10 | 4,279 / 8,192 | 6,291 / 65,536 | 40,676 / 147,456 |
| 100 | 41,360 / 45,056 | 55,162 / 442,368 | 165,212 / 606,208 |
| 1,000 | 413,061 / 413,696 | 544,763 / 4,202,496 | 1,410,878 / 5,103,616 |

Two development measurements informed this design. Switching from a JSON manifest to [fixed-width descriptors](grouped.md#manifest) reduced one 100-login edit from 23,134 to 9,557 bytes. In six paired openings of the same 1,000-login group, reusing a cleared decoding buffer reduced median unlocked open time from 17.353 to 15.297 ms. Peak memory including the password work area stayed near 66 MiB. Those probes used earlier builds.

## Scaling to a million logins

**Knowing the group matters.** Increasing the total from 100,000 to 1,000,000 with 4,000 records per group changed a targeted read by 0.46 ms in this run. Searching every group grew from 0.43 to 3.94 seconds. The measurements cover one keyring with many independent groups. A single group or v1 snapshot still has a limit of 4,096 records and 8 MiB of record-model plaintext.

The [scale driver](../tools/measure_scale.py) generates real synthetic records, each with a fixed-width title, username and password. The [Rust helper](../examples/bench_scale.rs) creates unique IDs with the regular engine. It opens one group at a time and releases it before opening the next. Read and edit already know which group contains the final login. Scan checks for that exact title in every group and requires the only match to be in the last one. An edit must reopen in a separate process with the same field and owner, a new revision, the expected new password and the previous password in history.

| Logins | Groups × records | Operation | Wall ms | CPU ms | Peak MiB | Edit bytes |
|---:|---:|---|---:|---:|---:|---:|
| 100,000 | 100 × 1,000 | Read | 47.67 | 47.05 | 66.02 | — |
| | | Scan | 432.95 | 432.11 | 66.02 | — |
| | | Edit | 52.70 | 47.87 | 66.02 | 85,169 |
| 100,000 | 25 × 4,000 | Read | 59.40 | 58.73 | 66.02 | — |
| | | Scan | 433.77 | 432.89 | 66.02 | — |
| | | Edit | 66.53 | 62.16 | 66.02 | 337,169 |
| 1,000,000 | 250 × 4,000 | Read | 59.86 | 59.15 | 66.02 | — |
| | | Scan | 3,941.56 | 3,939.28 | 66.02 | — |
| | | Edit | 67.01 | 62.44 | 66.02 | 337,171 |

This is a separate workload with a [disposable packed adapter](../examples/grouped_support/pack.rs). It buffers encrypted objects for one group in memory and syncs one file per initial group or edit. The engine authenticates objects on read. The adapter omits the directory provider’s per-object disk synchronization and interprocess publication guarantees. Use it only for synthetic measurements. The OS may cache the packs. No network, remote permissions, background sync, attachments, large histories or other products were measured here.

Each operation includes startup and unlocking. Values are medians of three new processes after one warmup, rotating task order. Peak memory includes the 64 MiB password work area. A host keeping many groups open would need a different memory measurement. Edit bytes count the two objects and head. The pack adds another 136 bytes for two addresses and lengths.

### Where the scan spent time

| Groups × records | Unlock ms | Load packs ms | Open groups ms | Match title and read ms | Release ms |
|---:|---:|---:|---:|---:|---:|
| 100 × 1,000 | 40.789 | 13.464 | 362.416 | 0.174 | 13.966 |
| 25 × 4,000 | 40.522 | 12.964 | 362.953 | 0.189 | 14.814 |
| 250 × 4,000 | 40.488 | 125.492 | 3,625.255 | 1.772 | 147.761 |

The million-login scan spent about **92%** of wall time opening groups. [Opening](../src/grouped/manifest.rs) retrieves objects from the in-memory pack, checks addresses, authenticates, decodes and validates the records. The title comparison starts after that work. Timers exclude startup and other overhead and show independent medians. A temporary instrumented run on 20,000 logins in five groups attributed about 43 ms of 83 ms opening to record retrieval and authenticated opening, 19 ms to checking plaintext digests and 10 ms to decoding and clearing record buffers. These probes include timing overhead.

A host that already knows the authorized group can avoid opening unrelated groups. For global search, test a permission-scoped routing index that can be rebuilt and checked against current versions. An index of titles inside each open group would address very little of this workload. Group membership controls who can see the data and history. A physical packing decision should preserve that boundary.

### Initial creation and storage

Each fixture was generated once. Total file lengths include the keyring, heads, addresses and lengths. Object bytes cover only encrypted objects. Build and commit are elapsed milliseconds inside the creation process. Creation also includes writing the keyring, startup and cleanup.

| Groups × records | Wall ms | CPU ms | Peak MiB | Build ms | Commit ms | Object bytes | File bytes | Allocated bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 × 1,000 | 2,058.39 | 1,729.26 | 68.48 | 577.79 | 1,418.29 | 54,946,095 | 61,791,107 | 61,861,888 |
| 25 × 4,000 | 2,307.64 | 1,983.20 | 73.42 | 840.99 | 1,171.42 | 54,903,195 | 61,714,532 | 61,743,104 |
| 250 × 4,000 | 20,200.71 | 19,264.02 | 72.86 | 8,243.97 | 11,748.32 | 550,031,896 | 618,144,408 | 618,414,080 |

[Creating each record](../src/catalog.rs) checks its ID against all earlier records in the group. This takes N × (N − 1) / 2 record comparisons to build a group of N, before any reserved project references. In a temporary 20,000-record creation probe that check took 14.5 ms with 1,000 per group and 66.3 ms with 4,000. A bulk import could test a temporary set of reserved IDs while preserving the rejection rules. Smaller groups also require more separately published files.

### Reproduce the grouped measurements

Use the [desktop prerequisites](../README.md#desktop-build) and Python 3.9 or later on Linux or macOS. The million-login run creates about 619 MB of temporary data. Run the smaller test first. Each command uses a private temporary directory and deletes its fixtures on exit.

```sh
cargo build --frozen --release --features grouped-experiment --example bench_grouped --example bench_scale
python3 -I -B tools/measure_grouped.py --sizes 10 100 1000 --rounds 5 --retain 10
python3 -I -B tools/measure_scale.py --sizes 100000 --group-size 1000 --rounds 3
python3 -I -B tools/measure_scale.py --sizes 100000 1000000 --group-size 4000 --rounds 3
```

Both drivers accept `--binary` for a nonstandard executable location. For the packed workload choose equal-sized groups with no remainder. The driver allows up to 4,096 groups and a million total logins.
