# Scoped 3, Scoped 4 and KeePassXC on the same logins

This earlier comparison uses KDBX 3.1 and a different password algorithm. For KDBX 4 and the current drafts, see the [matched Argon2id measurements](scoped5-performance.md).

**At 1,000 logins, Scoped 4 took 58.71 ms to change a password and save, compared with 78.27 ms for Scoped 3 and 71.90 ms for KeePassXC.** KeePassXC finished first on the smaller files. Once unlocked, all three answered a request in about 78–79 µs on the largest file.

Memory depends on when you look. Scoped 4 used **3.14 MiB** of resident memory waiting for a request, compared with **30.13 MiB** for KeePassXC. Starting a fresh process and reading one password peaked at **66.50 MiB** and **29.84 MiB** respectively. The Scoped password step alone reserves 64 MiB.

**Storage is the biggest gap.** The 1,000-login Scoped 4 file was 26.9% smaller than Scoped 3 and 19.8 times the size of the compressed KeePassXC file. The [storage results](#file-size-and-writes) separate growth from the work of writing a replacement.

## What the comparison covers

One Apple Silicon Mac, macOS 26.6, Rust 1.99.1 release builds and KeePassXC CLI 2.7.12. Each number is a median of five samples. The driver rotates the order of programs for each operation. Files were freshly copied and the filesystem cache could be warm. Small differences can move between runs.

- Both Scoped formats use the same Rust program and public engine API, one private catalog, one group and an editable [single file](package-format.md). [Scoped 3](scoped-format.md) stores the group index as JSON. [Scoped 4](paged-format.md) uses CBOR for the root and pages, loads history on demand and retains the existing record and catalog encoding. The [encoding and group tests](scoped-performance.md) isolate these costs.
- Within each case the three files share record IDs, titles, usernames, 24-character synthetic passwords and a master password. The driver generates new random IDs for each case. The history case adds 80 old versions to the first login. KeePassXC imports the fixture with both history limits disabled so the edit retains all 80.
- **Password costs differ.** Scoped uses Argon2id v1.3 with two operations and 64 MiB. KeePassXC imported KDBX 3.1 with AES-256, gzip and 1,000,000 AES-KDF rounds. The driver checks the KDBX header and database information. These results describe the tested settings. They cannot rank the formats at equal password cost or predict KDBX 4 performance.

## Fresh commands

Each read starts a process, unlocks the file, finds the first login by title and returns its password. Each edit starts a new process on a fresh copy of the same original, unlocks it, changes that password and saves. Wall time covers spawn through exit. CPU time adds user and system time. RSS is resident set size, the amount of the process in physical memory, including shared pages.

| Logins | Program | Read ms | Read CPU ms | Edit ms | Edit CPU ms | Read peak RSS MiB | Edit peak RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Scoped 3 | 42.39 | 41.94 | 49.31 | 42.64 | 66.41 | 66.41 |
| 1 | Scoped 4 | 42.65 | 42.20 | 49.42 | 42.57 | 66.41 | 66.41 |
| 1 | KeePassXC | 25.47 | 23.04 | 33.09 | 30.52 | 25.13 | 25.34 |
| 128 | Scoped 3 | 43.37 | 42.90 | 52.71 | 46.14 | 66.41 | 66.41 |
| 128 | Scoped 4 | 42.50 | 42.04 | 51.61 | 44.10 | 66.41 | 66.41 |
| 128 | KeePassXC | 28.12 | 25.66 | 37.78 | 35.24 | 25.88 | 26.27 |
| 128 + 80 prior | Scoped 3 | 43.58 | 43.11 | 54.77 | 48.32 | 66.42 | 66.42 |
| 128 + 80 prior | Scoped 4 | 42.65 | 42.18 | 51.66 | 44.55 | 66.44 | 66.44 |
| 128 + 80 prior | KeePassXC | 29.44 | 26.98 | 40.72 | 38.10 | 26.25 | 26.55 |
| 1,000 | Scoped 3 | 49.40 | 48.95 | 78.27 | 69.77 | 66.50 | 66.50 |
| 1,000 | Scoped 4 | 44.59 | 44.13 | 58.71 | 51.36 | 66.50 | 66.50 |
| 1,000 | KeePassXC | 46.62 | 43.93 | 71.90 | 68.79 | 29.84 | 30.22 |

[All 160 command samples](measurements/commands.csv) include peak physical footprint, user and system time, instructions, cycles, page reclaims and page-ins. The [macOS meter](../tools/metrics/process.c) collects lifetime counters for the measured process. It excludes fixture generation, the Python driver and separate verification runs.

## Open sessions

The driver takes a snapshot as soon as each program reports ready, warms up with one read, then asks for 20 passwords spread across the file. Each request includes pipe communication and command handling. The KeePassXC shell also echoes commands. The read time is the median of the five session medians. CPU per read uses the change in child CPU time over each batch divided by 20.

| Logins | Program | Open RSS MiB | Open footprint MiB | RSS after reads MiB | Read µs | CPU per read µs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Scoped 3 | 2.45 | 1.23 | 2.64 | 71.02 | 69.51 |
| 1 | Scoped 4 | 2.44 | 1.23 | 2.64 | 70.90 | 69.30 |
| 1 | KeePassXC | 25.50 | 7.08 | 25.50 | 40.46 | 37.03 |
| 128 | Scoped 3 | 2.78 | 1.58 | 2.91 | 73.92 | 71.69 |
| 128 | Scoped 4 | 2.63 | 1.44 | 2.80 | 73.98 | 71.71 |
| 128 | KeePassXC | 26.23 | 7.81 | 26.23 | 46.60 | 43.37 |
| 128 + 80 prior | Scoped 3 | 2.94 | 1.73 | 3.06 | 73.02 | 70.91 |
| 128 + 80 prior | Scoped 4 | 2.63 | 1.44 | 2.80 | 74.13 | 71.77 |
| 128 + 80 prior | KeePassXC | 26.59 | 8.17 | 26.63 | 47.56 | 43.48 |
| 1,000 | Scoped 3 | 4.59 | 3.39 | 4.73 | 78.75 | 76.93 |
| 1,000 | Scoped 4 | 3.14 | 1.95 | 3.31 | 79.08 | 76.76 |
| 1,000 | KeePassXC | 30.13 | 11.70 | 30.17 | 77.60 | 76.56 |

The macOS physical footprint is the memory the OS charges to the process. It uses different accounting from RSS. A snapshot after unlock misses temporary memory used by password derivation. [All 80 sessions](measurements/sessions.csv) include both snapshots and mean read times.

## File size and writes

All values are bytes. Growth is the change in file length. Logical writes come from the OS process counter and can include staging and filesystem work. They do not measure traffic to the physical device.

| Logins | Program | Original | After one edit | Growth | Logical writes |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | Scoped 3 | 3,344 | 7,171 | 3,827 | 135,168 |
| 1 | Scoped 4 | 2,753 | 5,809 | 3,056 | 135,168 |
| 1 | KeePassXC | 1,982 | 2,094 | 112 | 24,576 |
| 128 | Scoped 3 | 211,878 | 309,558 | 97,680 | 552,960 |
| 128 | Scoped 4 | 155,012 | 176,688 | 21,676 | 356,352 |
| 128 | KeePassXC | 9,262 | 9,790 | 528 | 32,768 |
| 128 + 80 prior | Scoped 3 | 332,837 | 479,237 | 146,400 | 790,528 |
| 128 + 80 prior | Scoped 4 | 247,454 | 273,168 | 25,714 | 454,656 |
| 128 + 80 prior | KeePassXC | 12,494 | 12,942 | 448 | 28,672 |
| 1,000 | Scoped 3 | 1,643,702 | 2,385,790 | 742,088 | 3,293,184 |
| 1,000 | Scoped 4 | 1,201,236 | 1,223,093 | 21,857 | 1,417,216 |
| 1,000 | KeePassXC | 60,638 | 60,782 | 144 | 90,112 |

The Scoped package keeps earlier immutable objects and signs changes. Its save stages new objects, writes a complete replacement and verifies it. At 1,000 logins Scoped 4 staged 21,677 bytes in five objects, compared with 741,980 bytes in three for Scoped 3. Each new package entry also needs 36 bytes of framing. The [directory option](scoped-performance.md#what-a-save-writes) avoids copying the whole package. KeePassXC compresses the database together. Repetitive synthetic titles and usernames compress well. The size ratio can change with different content and more edits.

## What the Rust optimizations changed

The same Scoped 4 files ran through the [earlier engine](https://github.com/keypaste/vault/commit/2f73a61b65e5f47c31bfa8b189a59ad41ad935a6) and [optimized engine](https://github.com/keypaste/vault/commit/a04619ab7784050ba614fb846ad99c991df25c83). Both used the same password settings and produced equal file lengths. At 1,000 logins the median full edit fell **5.0%**, from 61.77 to 58.71 ms. CPU fell from 54.02 to 51.36 ms. Full read times overlapped across the five runs, spanning 44.19–44.84 ms before and 44.08–45.17 ms after. The peak RSS of the full read stayed near 66.5 MiB.

| 1,000 logins | Scoped 3 peak B | Scoped 4 before B | Scoped 4 after B | Scoped 3 requests | Scoped 4 before | Scoped 4 after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Open file | 84,757 | 131,477 | 86,101 | 10 | 178 | 10 |
| Open catalog | 2,958 | 2,958 | 2,958 | 25 | 25 | 25 |
| Unlock group | 2,086,372 | 690,961 | 601,545 | 10,042 | 4,100 | 4,091 |
| Find and read | 1,950 | 1,950 | 1,950 | 42 | 42 | 42 |
| Change password field | 3,049 | 3,049 | 3,049 | 67 | 50 | 50 |
| Save | 1,480,142 | 240,932 | 135,343 | 18,112 | 2,860 | 139 |

- The [package index](../crates/scoped/src/store/package.rs) keeps published entries sorted. Saving merges staged entries in order and reuses bounded buffers for copying and verification. Allocation requests in the save fell **95.1%**. The sum of requested sizes fell from 3,299,132 to 784,590 bytes. Extra live heap at the peak fell **43.8%**. The one-login save still peaked at 3,128 extra bytes.
- The [page reader](../crates/scoped/src/scoped/paged/codec.rs) reserves space for the decoded search lists. Together the file, catalog and group retained less Rust heap after opening. The total fell from 734,512 to 617,136 bytes. Changing the field kept 72 more bytes alive until the save.
- [History reads](../crates/scoped/src/scoped/history.rs) validate one page at a time while retaining IDs needed to check the chain. With 80 prior versions, listing IDs peaked at 35,652 extra bytes, down from 53,388. Reading the oldest version fell from 53,388 to 34,372 extra bytes. Scoped 3 had already loaded the history and used just 1,886 extra bytes for that last step.

[All 435 stage samples](measurements/allocations.csv) come from a [separate Rust binary](../tools/metrics/allocations.rs). Peak is the largest increase in live heap above each stage's starting level. Peaks cannot be added. Net bytes include returned values and can be negative when earlier allocations are freed. Each successful allocation or resize counts as one request for its full new size. These counters exclude native library allocations, stack, mappings, allocator overhead and any transient overlap inside a resize. They describe the Rust engine only. The [CBOR codec](https://github.com/keypaste/cbor#why-this-cbor) itself borrows input and writes into caller buffers. Its caller allocates the buffers and the decoded Rust values.

## Reproduce

Use synthetic data only. Follow the [build instructions](../README.md#build-this-branch) on macOS with Python 3, a C11 compiler and the KeePassXC command-line tool. Set `KEEPASSXC_CLI` if it lives outside the default app bundle.

```sh
cargo build --frozen --release --features scoped --example scoped_metrics --example scoped_allocations
python3 -I -B tools/metrics/compare.py --binaries target/release/examples --records 1000 --history 0 --rounds 5
```

The [driver](../tools/metrics/compare.py) prints JSON and removes its temporary files. Use `--records 1 --history 0`, `--records 128 --history 0` and `--records 128 --history 80` for the other cases. For the before column, build the same examples from `2f73a61` in a separate target directory. Pass that directory's `release/examples` path to the current driver with `--baseline`. Always use the current [KeePassXC adapter](../tools/metrics/keepass.py) to match the random record IDs.

Every read checks the returned password and confirms the original file bytes are unchanged. After each edit a fresh process checks all login values, record IDs and ordered history. The [Rust verifier](../tools/metrics/driver.rs) also checks field IDs and version identities. Rerun the measurements when changing storage, password settings, the compiler or the comparison program.
