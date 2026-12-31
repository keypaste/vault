# What a smaller vault keeps

**Synthetic data only.** These are local prototypes. The current formats and defaults stay available. No migration, automatic pruning, production security review or release is part of this study.

**Recommendation.** Keep a key and a writer signature for each version. Use [compact logins and smaller current pages](compact-login.md) as the basis for the next draft. Use [sequential backups](package-format.md#sequential-backup) for transport. Evaluate index compression separately where the length disclosure and native dependency are acceptable. Keep the single-writer collection and dependent history frames in the lab.

## How much space a vault needs

These are actual file lengths in bytes. Each column uses a new synthetic fixture. The middle workload starts with 80 earlier passwords on its first login.

| Storage | One login | 128 logins + history | 1,000 logins | Growth on one edit¹ |
| --- | ---: | ---: | ---: | ---: |
| Scoped 5 | 1,526 | 102,875 | 508,197 | 18,192 |
| CompactLogin | 1,472 | 93,657 | 460,950 | 7,469 |
| CompactZstd | 1,477 | 87,144 | **418,639** | 6,846 |
| Signed collection | 469 | 29,035 | 172,299 | 84 |
| Signed collection with Zstandard | 474 | 24,475 | **137,450** | 97 |
| KeePassXC, KDBX 4 with gzip | 1,733 | 12,677 | **60,133** | 256 |
| KeePassXC, KDBX 4 without compression | 4,789 | 235,637 | 1,091,337 | 1,344 |

¹ Median change in file length for the 1,000-login input. The collection creates an additional complete file for each edit. The [write costs](#what-a-save-writes) include this distinction. Sizes differ slightly across runs because IDs, ciphertext, timestamps and page membership vary.

CompactZstd cut the fresh file by **17.6%** and the first edit’s growth by **62.4%** relative to Scoped 5 in this run. Its file was still 6.96 times the size of compressed KDBX. The collection with Zstandard saved 73.0% and was 2.29 times the size of compressed KDBX. Its trust and editing model is much narrower.

### Where the bytes go

A [separate inspection](measurements/size-components.csv) accounted for every byte of a fresh 1,000-login package. The compressed file in that run was 53 bytes larger than the timing fixture.

| Component in bytes | Scoped 5 | CompactLogin | CompactZstd |
| --- | ---: | ---: | ---: |
| Signed private catalog | 439 | 439 | 439 |
| Signed group root | 785 | 2,384 | 2,384 |
| Encrypted current pages | 262,200 | 265,662 | 223,404 |
| Individually encrypted records | 208,000 | 154,000 | 154,000 |
| Package header and object index | 36,773 | 38,465 | 38,465 |
| **Total** | **508,197** | **460,950** | **418,692** |

The common login body shrank from 168 to 114 bytes. Across 1,000 records that removed 54,000 bytes. More pages added back 6,753 bytes in the page headers, root and object index. Compression then saved 42,258 bytes in the current pages. The writer never compresses password fields together.

One 64-byte [Ed25519 signature](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.6) per version already occupies 64,000 bytes. This exceeds the measured compressed KDBX file before storing any passwords. Even the collection has 64,000 bytes of encrypted passwords in this example. Each 24-byte value carries a 24-byte nonce and a 16-byte tag. Four explicit 16-byte IDs per login add another 64,000 bytes before index encoding and compression. These counts explain this layout and workload. They do not set a universal minimum for password databases.

## Independent versions

```mermaid
flowchart TD
    Checkpoint[Trusted checkpoint and factors] --> Catalog[Signed private catalog]
    Catalog --> Group[Signed group root]
    Group --> Current[Encrypted current pages]
    Current --> Version[Selected version with its own signature and wrapped key]
    Current --> Past[Encrypted history pages on demand]
    Past --> Older[Earlier version with its own signature and wrapped key]
    Version --> Body[Open one body]
    Older --> Body
```

An unlock reads the selected group's current index. It can then open a single login without opening other passwords. Each earlier version retains its own proof and key wrapper. Applications still decide who may read or use a secret. A group key can open all of its records.

- **CompactLogin** removes repeated labels and exact defaults. Its short forms preserve field IDs, binary values, item metadata, protection hints and indexed names. Other records keep the full body.
- **Smaller pages** trade extra root addresses for less rewrite growth on a local edit. The [fixed-width trials](measurements/size-widths.csv) used one verified save per target, fresh IDs and no history. At 1,000 logins, a 64-row target used 454,197 bytes and grew by 18,399. A 16-row target used 460,950 and grew by 7,730. A 12-row target grew by 7,400 but started 3,024 bytes larger. The [writer heuristic](compact-login.md#page-sizing) selects 8, 16 and 32 for 128, 1,000 and 4,096 logins. No target minimized every cost.
- **CompactZstd** uses the same login and page choices with [independent compression frames](compact-login.md#bounded-compression) for the indexes. A tiny page can grow by five bytes. The [codec comparison](measurements/size-frames.csv) measures Python recompression at gzip level 6 and Zstandard level 3 over the actual expanded pages. It reports Python timings, raw fallbacks and estimated lengths. The main tables use files from the Rust writer. A stored length can disclose similarity between indexed values. This mode requires a separate build and additional review.
- **History differences** helped stable bodies and long notes. They added overhead to unrelated passwords and made recovery depend on earlier versions. The [signed storage check](size-deltas.md#check-against-stored-logins) measures that tradeoff with an isolated reader. Ordinary vaults continue to store complete versions.

## Signed collection

This [standalone example](size-collection.md) derives one key for each password version from a group secret and signs one ordered tree per snapshot. It keeps the same record, field and version IDs as the compact fixture. An [inclusion receipt](size-receipts.md) can show that a particular version belongs to the signed snapshot. It cannot establish the original author of every earlier edit.

```mermaid
flowchart TD
    Pin[Trusted checkpoint and password] --> Envelope[One group secret and one writer seed]
    Envelope --> Index[One encrypted index]
    Index --> Verify[Check the signed root against every sealed password]
    Verify --> Select[Find the selected login]
    Select --> Open[Derive its version key and open the password]
```

The example checks the entire set on open and keeps the encrypted payloads in memory. A title lookup scans the in-memory rows and opens one password. A save writes a new snapshot and checks every version before publication. Anyone with the password can also sign. It has one group, one writer and fixed two-field logins. Changing a password is its only edit. It lacks the full engine's files, sharing, key rotation, independent author history and offline merge behavior. Its small size and fast open-session lookup come with these constraints.

## Reads and edits

A fresh command launches a process, unlocks the file and reads one password by title or replaces it and saves. A session request starts after one warm-up lookup. Wall time includes the command interface. CPU time sums user and system time. These are medians from seven trials with 1,000 logins.

| Program | Fresh read ms | Read CPU ms | Edit and save ms | Edit CPU ms | Open session µs | Session CPU µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scoped 5 | 46.59 | 46.06 | 59.08 | 50.05 | 75.35 | 74.98 |
| CompactLogin | 47.10 | 46.56 | 62.34 | 53.29 | 74.52 | 74.11 |
| CompactZstd | 47.07 | 46.53 | 59.61 | 52.14 | 75.10 | 73.14 |
| Collection | 46.12 | 45.61 | 59.84 | 51.31 | 10.73 | 7.55 |
| Collection with Zstandard | 45.92 | 45.42 | 58.87 | 50.65 | 10.79 | 7.54 |
| KeePassXC, gzip | 93.95 | 89.44 | 150.86 | 146.66 | 77.06 | 74.92 |
| KeePassXC, compression off | 95.13 | 90.71 | 153.96 | 149.13 | 76.00 | 75.12 |

Scoped 5 reads ranged from 45.72 to 51.60 ms. CompactZstd reads ranged from 46.21 to 51.56 ms. Edits ranged from 57.58 to 61.37 ms and 57.03 to 66.10 ms respectively. The overlapping ranges support choosing on size and behavior. These measurements cannot establish a general speed advantage for either layout.

The collection checks exact titles in RAM. The scoped engine searches indexed terms and reads and verifies the selected object from the file. KeePassXC has its own interactive commands. With 128 logins and 80 old passwords, its open-session lookup took 46.56 µs against 72.38 µs for CompactZstd. With one login it took 40.90 µs against 69.81 µs. These differences include lookup behavior, pipes and command processing. Faster fresh commands on this host do not establish a faster format across platforms.

## Memory

Resident set size (RSS) includes shared pages. The macOS physical footprint is a separate accounting measure. Full-process values are lifetime peaks for a single command. The open-session columns use a separate run sampled after unlock. A sample can miss a short peak. Units are MiB.

| Program | Read peak RSS | Edit peak RSS | Read peak footprint | Edit peak footprint | Session RSS | Session footprint |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scoped 5 | 66.50 | 66.50 | 65.39 | 65.39 | 3.38 | 2.16 |
| CompactLogin | 66.52 | 66.52 | 65.41 | 65.41 | 3.41 | 2.20 |
| CompactZstd | 66.52 | 66.52 | 65.41 | 65.41 | 3.58 | 2.30 |
| Collection | 66.25 | 66.25 | 65.45 | 65.45 | 2.81 | 1.89 |
| Collection with Zstandard | 66.22 | 66.22 | 65.42 | 65.42 | 2.89 | 1.94 |
| KeePassXC, gzip | 93.94 | 94.33 | 75.67 | 75.98 | 94.33 | 75.88 |
| KeePassXC, compression off | 94.73 | 94.98 | 76.52 | 76.70 | 95.20 | 76.80 |

All configurations used 64 MiB for Argon2id. Shrinking a file is unlikely to move that peak in these workloads. The [Rust allocator measurements](measurements/size-heap.csv) separate phase entry, extra live peak, net retained bytes, calls and cumulative requests. These counters exclude external allocations. The collection opens its encrypted index in the `catalog` phase. Scoped opens its current pages in `unlock`. Compare phases by work performed.

Reusing decoder memory for one traversal cut CompactZstd unlock requests from 7,856,634 to 1,905,544 bytes and from 4,362 to 4,300 calls. This removed 62 workspace requests over 63 pages. The [before and after inputs](measurements/size-workspace.csv) differed by 41 bytes. The extra live peak stayed close to 686 KB and the net stayed at 577,392 bytes. On a save the compressed collection required 1,126,843 additional live Rust bytes against 141,589 for CompactZstd, despite its smaller file.

## What a save writes

A package stages immutable objects and writes a complete replacement. A sequential backup is a separate export. The collection writes one new snapshot next to its source. The [macOS meter](../tools/metrics/process.c) also reports process-wide logical writes. Those include other work and can be rounded by the OS. They cannot tell us physical flash wear.

| 1,000 logins, bytes | Staged packets | Output file | Known application writes | OS logical writes |
| --- | ---: | ---: | ---: | ---: |
| Scoped 5 | 18,012 | 526,389 | 544,401 | 708,608 |
| CompactLogin | 7,289 | 468,419 | 475,708 | 647,168 |
| CompactZstd | 6,666 | 425,485 | 432,151 | 589,824 |
| Collection | — | 172,383 | 172,383 | 208,896 |
| Collection with Zstandard | — | 137,547 | 137,547 | 180,224 |
| KeePassXC, gzip | — | 60,389 | Uninstrumented | 106,496 |
| KeePassXC, compression off | — | 1,092,681 | Uninstrumented | 1,122,304 |

The scoped edit added five packets. Its growth includes five new 36-byte index entries. Application counts exclude filesystem metadata. For an alternative to rewriting a whole package, see the [separate directory comparison](scoped5-performance.md#one-edit-in-a-file-or-directory).

## Growth and recovery

The [retention study](measurements/size-growth.csv) used two additional fresh inputs. Each trial made 16 edits to one login in separate processes. It checked the current values, every prior password in order, IDs where provided, unchanged records and each previous snapshot reference. It rebuilt and read the files after 0, 1, 8 and 16 edits. The second trial also restored the sequences made from smaller live copies.

These are measured bytes from the first retention trial. A collection row counts just the latest snapshot. Backup means the whole committed package as a sequence or, for a collection or KDBX, an exact file copy.

| File | Fresh | After 1 edit | After 8 | After 16 | Backup after 16 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Scoped 5 | 508,197 | 526,650 | 661,841 | 829,245 | 791,995 |
| CompactLogin | 460,950 | 468,680 | 528,810 | 610,430 | 571,629 |
| CompactZstd | 418,690 | 425,764 | 480,839 | 555,335 | 516,534 |
| Collection | 172,299 | 172,383 | 172,971 | 173,643 | 173,643 |
| Collection with Zstandard | 137,463 | 137,568 | 138,159 | 138,828 | 138,828 |
| KeePassXC, gzip | 60,053 | 60,549 | 61,029 | 60,965 | 60,965 |

**An item’s history and the store's earlier states are different.** Each previous password remains a signed version in the scoped files. A package also retains older encrypted pages and roots. A [sequence](package-format.md#sequential-backup) omits redundant index rows and keeps every published packet. It restored the exact input bytes. In this trial the fresh CompactZstd backup occupied 382,545 bytes.

| After 16 edits, bytes | Full package | Separate live copy | Sequence of live copy |
| --- | ---: | ---: | ---: |
| Scoped 5 | 829,245 | 515,685 | 480,514 |
| CompactLogin | 610,430 | 467,574 | 430,852 |
| CompactZstd | 555,335 | 425,016 | 388,294 |

The [copy check](../tools/metrics/growth.py) verified the same accepted head, field IDs, version IDs and all 16 earlier passwords. `OwnedVault::copy_to` leaves out redundant objects and storage ancestry. It cannot stand in for a predecessor backup or guarantee a future merge against a chosen base. Keep the source. Use [`copy_replica_to`](scoped.md#combining-saved-copies) when the copy must rejoin an existing branch. The full package and its full sequence can contain generations readable using old factors.

For the compressed collection, the last two files together occupied **277,571 bytes**. Keeping all 17 snapshots cost **2,348,636 bytes**. The first login's separate inclusion receipt cost 435 bytes in this run. Neither keeping every snapshot nor exporting a receipt is free.

### How long a restore takes

One observation at 16 edits from the first trial, in milliseconds. The first read uses a fresh process. Full comparison against the input bytes and expected data runs outside the timers.

| Backup source | Rebuild | First read | First read CPU |
| --- | ---: | ---: | ---: |
| Scoped 5 sequence | 14.69 | 49.20 | 48.66 |
| CompactLogin sequence | 22.78 | 50.64 | 49.94 |
| CompactZstd sequence | 17.73 | 56.44 | 52.55 |
| Collection copy | 0.19 | 46.54 | 46.01 |
| Compressed collection copy | 0.20 | 45.69 | 45.20 |
| KDBX copy | 0.13 | 100.39 | 96.20 |

The sequence command starts a Rust process, reconstitutes the index from packet hashes and checks the rebuilt file before publication. A plain file copy uses a Python write and flush. These rebuild columns measure different procedures. In the repeat the CompactZstd sequence took 13.73 ms to rebuild and 52.88 ms to read. Two timings cannot rank recovery performance. All of these restores assume an intact backup, the necessary factors and trusted checkpoints where applicable. They do not recover a forgotten password.

## Method and limits

The [command trials](measurements/size-commands.csv) cover all 147 combinations of workload, program and round. The [driver](../tools/metrics/compare.py) rotated the starting program each round. Each workload had one new seed per design. Each timed edit started on a fresh copy. Filesystem caches could be warm. Timings describe one Apple Silicon Mac on macOS 26.6, Rust 1.99.1 release binaries, libsodium 1.0.22 and KeePassXC CLI 2.7.12.

- The [workload](../tools/metrics/workload.py) uses matching patterned login titles, usernames, 24-character hexadecimal passwords and record IDs. Scoped files use one private catalog and one group. The profiles share field IDs and sign fresh versions. The two collections also share CompactLogin's version IDs. A KDBX entry carries the record UUID. It lacks equivalent independent field IDs and per-version signatures in this test.
- All use Argon2id v1.3 with 64 MiB, two passes and one lane. The [KDBX setup and checks](../tools/metrics/keepass.py) verified KDBX 4.0, AES-256, gzip or compression off, and unlimited history in the fixtures. The CLI serialized its own input before timing. The Rust engine uses XChaCha20-Poly1305. This matches the password work settings. Ciphers, dependencies, file handling, startup and other work differ.
- Each checked read returned the requested password and left the original bytes unchanged. Untimed verification reopened each save, compared the retained values and identities, and checked that the displaced password entered history. Every timed session warmed up once and made 20 requests spread across the file. The session CPU figure is the median of the per-run mean CPU times. A separate 100-request session measured memory.
- The [page inspection](../tools/metrics/pages.py) checked the Rust package in a fresh process. Python verified the signed catalog, roots, tickets, record contents and page shapes. The [collection reader](../tools/size_lab/check.py) checked the other layout independently. Both readers use libsodium. Test cases and review cannot establish production security, native portability of the study build or power-loss durability.
- Synthetic repeated prefixes give compressors useful structure. Real contents, large files, multi-writer groups, key changes, many scattered edits, different hardware and storage providers can change the ranking. The measured command times exclude network services, user interaction and a password manager's UI.

## Reproduce the study

Start with the [normal build](../README.md#build-this-branch) and [matched KDBX setup](scoped5-performance.md#reproduction). Use a private local scratch directory. The macOS process counters require `cc`. The measured run used Python 3.15.2, `pwsh` and a temporary .NET 10 build of KeePassLib 2.61 for fixture setup. The managed build reported obsolete API and platform warnings. The timed processes did not load this helper. Provide `KEEPASSLIB`, `SODIUM_LIB_DIR` and `SODIUM_LIBRARY` as described in the linked instructions.

Use a trusted [Zstandard 1.5.7](https://github.com/facebook/zstd/releases/tag/v1.5.7) static library for the optional study on a 64-bit target with 8-byte aligned `u64`. Set `ZSTD_LIB_DIR` to the directory containing `libzstd.a`. Other builds have no Zstandard link requirement. For the exchange and page checks use Python 3.14 or newer with `compression.zstd` and the [temporary schema validator](scoped-conformance.md#checking-the-paged-drafts). Set `XDELTA3` to a trusted [xdelta3 3.3.0](https://github.com/jmacd/xdelta/releases/tag/v3.3.0) executable for independent sample decoding.

```sh
cargo build --frozen --release --features scoped --example scoped_conformance
normal="$PWD/target/release/examples"
lab="$PWD/target/size-study"
bin="$lab/release/examples"
(
    export CARGO_TARGET_DIR="$lab"
    export RUSTFLAGS="--cfg vault_lab_zstd -L native=$ZSTD_LIB_DIR"
    cargo build --frozen --release --features scoped \
        --example scoped_metrics --example scoped_allocations \
        --example size_lab --example size_lab_allocations --example scoped_conformance
    cargo test --frozen --release -p vault-base --lib zstd -- --test-threads=1
    cargo test --frozen --release -p vault-scoped --lib framed_history -- --test-threads=1
    cargo test --frozen --release --features scoped --example size_lab \
        --test paged --test paged_restart --test sequence -- --test-threads=1
)
python3 -I -B tools/check_schema.py
python3 -I -B tools/check_paged.py "$bin/scoped_conformance" \
    --unframed "$normal/scoped_conformance"
python3 -I -B tools/metrics/test_deltas.py
```

The [cross-version instructions](scoped-conformance.md#checking-the-paged-drafts) describe the other reader arguments. The checks used `a2c420b` as the pre-Scoped 5 reader and `c96dfee` as the pre-CompactLogin reader.

```sh
python3 -I -B tools/metrics/compare.py --binaries "$bin" --size-lab --zstd \
    --matched-kdbx4 "$KEEPASSLIB" --plain --records 1000 --history 0 --rounds 7
python3 -I -B tools/metrics/compare.py --binaries "$bin" --size-lab --zstd \
    --matched-kdbx4 "$KEEPASSLIB" --records 1000 --history 0 --retention 16
python3 -I -B tools/metrics/pages.py --binaries "$bin" --records 1000 --history 0
python3 -I -B tools/metrics/pages.py --binaries "$bin" --compact --collection \
    --records 1000 --history 0
python3 -I -B tools/metrics/pages.py --binaries "$bin" --framed --records 1000 --history 0
python3 -I -B tools/metrics/pages.py --binaries "$bin" --compact --collection \
    --records 1 --history 320 --xdelta3 "$XDELTA3"
```

Repeat the first comparison at `--records 1 --history 0` and `--records 128 --history 80`. Repeat the last check at `--records 128 --history 80`. The commands emit JSON. Fresh IDs and process counters vary. For the uncompressed study, build all five examples without the extra flags and omit `--zstd`, `--framed` and the framed exchange. The historical fixed-width and workspace trials used temporary builds with the indicated page target or a decoder per page. Neither adds a run-time setting.
