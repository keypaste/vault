# Scoped 5, JSON and KeePassXC with matched password settings

**At 1,000 synthetic logins, Scoped 5 used 508,197 bytes, opened one password in 45.07 ms and saved an edit in 57.72 ms.** The [Scoped 5 draft](scoped5-format.md) cut 69.1% from Scoped 3 JSON and 6.1% from the earlier CBOR record experiment. The two CBOR builds had overlapping read and edit timings. Their peak process memory was nearly identical.

KeePassXC with compressed KDBX 4 used **60,005 bytes**. Scoped 5 was 8.47 times that size. It took 49% less time for the full read and 62% less for the full edit on this machine. Once the vault was open, KeePassXC was quicker on the two smaller cases. The 1,000-login lookup ranges overlapped.

## What was compared

Six trials per configuration on one Apple Silicon Mac running macOS 26.6, Rust 1.99.1 release builds, libsodium 1.0.22 and KeePassXC CLI 2.7.12. The [driver](../tools/metrics/compare.py) rotates the starting program each round. Values are medians. Filesystem caches could be warm. Each edit starts from a fresh copy. The [command data](measurements/scoped5-commands.csv) includes all 108 trial rows.

- Each workload uses the same synthetic master password, login UUIDs, patterned titles and usernames, and unique 24-character hexadecimal passwords. One case has 80 prior passwords on the first login. Other cases begin without history. Every edit retains the password it replaces.
- The four [scoped profiles](scoped5-format.md#selecting-a-profile) use the same Rust program, one private catalog, one group and one directly editable package. They share record and field IDs. Scoped 4 is converted from 3 and preserves version IDs. The two CBOR record profiles sign fresh versions. Each fresh group includes a parent link, costing 68 bytes relative to a converted root.
- KeePassXC uses KDBX 4.0, AES-256, and either gzip or no compression. “Plain” below means compression is off. All test files are encrypted. The [setup helper](../tools/metrics/kdbx4.ps1) sets Argon2id version 19, 64 MiB, two iterations and one lane. KeePassXC rewrites the file before timing. The [checker](../tools/metrics/keepass.py) inspects the [KDBX header and parameter dictionary](https://keepass.info/help/kb/kdbx.html) before and after edits.
- Scoped uses the same Argon2id parameters via [the engine's password settings](../crates/base/src/crypto.rs) and [libsodium's single-lane implementation](https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/src/libsodium/crypto_pwhash/argon2/pwhash_argon2id.c#L158-L161). Command startup, key handling, data models, encryption, verification and publication protocols still differ. The [earlier KDBX 3.1 comparison](scoped-metrics.md) used AES-KDF. Its memory and timing numbers answer a different question.
- Outside the timed operations, the driver reopens each save and checks identities, current values and retained history. It checks field and revision IDs where the engine provides them. A read must return the requested password and leave the original bytes unchanged.

## Fresh commands with 1,000 logins

A read starts a process, unlocks the file, finds the first login by title and returns its password. An edit starts a process, unlocks the file, replaces that password and saves. Wall time includes process startup and exit. CPU time sums user and system time. Resident set size (RSS) includes shared pages.

| Program | Read ms | Read CPU ms | Edit ms | Edit CPU ms | Read peak RSS MiB | Edit peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scoped 3 JSON | 50.75 | 50.25 | 80.56 | 72.44 | 66.53 | 66.53 |
| Scoped 4 | 45.61 | 45.12 | 61.12 | 52.88 | 66.53 | 66.53 |
| CBOR records | 45.76 | 45.27 | 57.61 | 50.27 | 66.53 | 66.53 |
| Scoped 5 | 45.07 | 44.62 | 57.72 | 49.94 | 66.48 | 66.48 |
| KeePassXC gzip | 88.61 | 84.93 | 151.67 | 147.60 | 93.90 | 94.37 |
| KeePassXC plain | 90.69 | 87.04 | 152.39 | 148.63 | 94.72 | 94.99 |

Over six trials the Scoped 5 read took 44.62–54.49 ms and the edit 56.53–63.26 ms. The preceding CBOR profile took 45.09–52.29 ms and 56.64–64.35 ms respectively. A change smaller than that variation provides little evidence of a general speed advantage.

## Memory and reads after unlock

Each timed session warms up once, then makes 20 checked title requests spread across the file. Request times include the pipes and command handling. The CPU column uses mean process CPU time per request within each run. A separate session starts memory sampling immediately after unlock and makes 100 checked requests. Each sampled peak is a lower bound. The [macOS meter](../tools/metrics/process.c) records RSS and the system's physical footprint separately. The fresh read footprint is a lifetime peak of another process.

| Program | Open RSS MiB | Sampled RSS MiB | Fresh read footprint MiB | Sampled footprint MiB | Lookup µs | Lookup CPU µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scoped 3 JSON | 4.62 | 4.77 | 65.41 | 3.52 | 79.09 | 77.76 |
| Scoped 4 | 3.19 | 3.39 | 65.41 | 2.13 | 79.46 | 77.37 |
| CBOR records | 3.17 | 3.38 | 65.41 | 2.14 | 74.25 | 71.32 |
| Scoped 5 | 3.16 | 3.34 | 65.41 | 2.16 | 75.25 | 73.49 |
| KeePassXC gzip | 94.24 | 94.34 | 75.63 | 75.90 | 78.75 | 77.32 |
| KeePassXC plain | 95.16 | 95.17 | 76.51 | 76.77 | 75.66 | 75.46 |

Peak RSS for a full read stayed near 66.5 MiB across all four Rust profiles. The password operation alone reserves 64 MiB. The smaller catalog reduces allocations after opening the package. A whole-process peak can hide this difference.

| Rust profile | Catalog | Group unlock | Find and read | Save |
| --- | ---: | ---: | ---: | ---: |
| Scoped 3 JSON | 2,958 / 23 | 2,086,372 / 10,042 | 1,950 / 42 | 1,480,142 / 18,110 |
| Scoped 4 | 2,958 / 23 | 601,417 / 4,091 | 1,950 / 42 | 135,339 / 137 |
| CBOR records | 2,958 / 23 | 601,485 / 4,091 | 919 / 42 | 135,339 / 139 |
| Scoped 5 | 759 / 9 | 601,485 / 4,091 | 919 / 42 | 135,339 / 108 |

Each cell gives **additional peak heap bytes / allocation calls** during that phase. The [allocation medians](measurements/scoped5-heap.csv) also include starting live bytes, net change, total requested bytes, staging and history. A [separate allocator probe](../tools/metrics/allocations.rs) counts Rust allocations including reallocations. Its counters exclude stack memory, native library allocations and memory mappings. Phase peaks cannot be added together. The first writer key fits inline in the page table, avoiding extra heap allocations in these single-writer groups.

## Smaller workloads

The one-login case shows the overhead of a minimal vault with no history. The 128-login case includes 80 earlier revisions. Comparing these workloads combines changes in index size, record data and history.

| Logins | Program | File bytes | Read ms | Edit ms | Read peak RSS MiB | Sampled RSS MiB | Lookup µs |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Scoped 3 JSON | 3,344 | 44.18 | 51.62 | 66.44 | 2.73 | 73.19 |
| 1 | Scoped 5 | 1,526 | 43.54 | 50.51 | 66.39 | 2.69 | 69.06 |
| 1 | KeePassXC gzip | 2,101 | 67.70 | 112.75 | 89.18 | 89.59 | 41.08 |
| 128 | Scoped 3 JSON | 332,837 | 44.69 | 55.74 | 66.45 | 3.11 | 73.70 |
| 128 | Scoped 5 | 102,875 | 42.94 | 52.26 | 66.41 | 2.83 | 70.12 |
| 128 | KeePassXC gzip | 12,517 | 70.28 | 122.16 | 90.32 | 90.70 | 46.97 |

## Where the bytes go

One thousand two-field logins with no prior versions produced these encrypted file sizes. Logical writes are the kernel's counter for the full edit process. They include effects beyond the final content. They cannot establish physical writes to the storage device.

| Program | Original bytes | After one edit | Logical write bytes |
| --- | ---: | ---: | ---: |
| Scoped 3 JSON | 1,643,702 | 2,385,790 | 3,274,752 |
| Scoped 4 | 1,201,236 | 1,223,093 | 1,411,072 |
| CBOR records | 541,304 | 562,438 | 768,000 |
| Scoped 5 | 508,197 | 526,650 | 716,800 |
| KeePassXC gzip | 60,005 | 60,413 | 79,872 |
| KeePassXC plain | 1,091,257 | 1,092,801 | 1,120,256 |

Scoped 5 saves **33,107 bytes** over the earlier CBOR body profile. Sixteen pages need sixteen full writer keys. The other 984 slots shrink from a 34-byte CBOR byte string to one byte each, saving 32,472 bytes. The single-grant catalog body falls from 1,002 to 367 bytes, saving another 635. Many distinct writers per page reduce the first saving.

| Scoped 5 component | How it is counted | Bytes |
| --- | --- | ---: |
| Encrypted current index | 261,560 bytes across 16 pages plus 40 per page | 262,200 |
| Encrypted record bodies | 1,000 × (168 bytes plus 40) | 208,000 |
| Signed group root | Header, sealed root and signature | 785 |
| Signed private catalog | 8-byte header, body and 64-byte signature | 439 |
| Package framing | 125-byte header and 1,018 entries of 36 bytes | 36,773 |
| **Total** | | **508,197** |

The [page study](../tools/metrics/pages.py) reports these component sizes. It uses Python to verify each record signature, decode the body against the schema and compare the current and historical values with the input. This runs outside the timed compression batches.

The 64,000 bytes of per-version signatures are already inside the index. They alone exceed this compressed KDBX file. Scoped also retains an individual wrapped key and a ciphertext digest for every record. KDBX compresses a whole database containing highly repetitive synthetic values and field names. The two formats serve different storage and verification needs. Differences in compression, file history, attachments and the distribution of real values can change the ratio.

### Isolating the page codec

For 64 synthetic rows with one writer, a [separate in-memory check](../crates/scoped/src/scoped/paged/measure.rs) took the median of 201 operations. It includes output allocation and excludes dropping the result, encryption, signatures and storage. This fixture has shorter search data than the login workload.

| Page | Bytes | Encode µs | Decode µs |
| --- | ---: | ---: | ---: |
| Full keys, Scoped 4 | 17,346 | 15.29 | 9.79 |
| Indexed writers, Scoped 5 | 15,267 | 14.92 | 8.67 |
| Same array layout as Scoped 4 in JSON | 34,497 | 54.58 | 35.42 |

The engine measures each row with full keys for capacity. When writing a page it reuses that measurement and subtracts only the bytes saved by repeated keys. This avoids measuring all terms and tickets a second time. Sub-microsecond differences can move between runs.

## One edit in a file or directory

A [separate store comparison](measurements/scoped5-stores.csv) started both layouts from the same 1,018 immutable packets, 471,424 bytes in all, and the same accepted head. Each edit kept those packets, preserved the previous head and added five packets for the new revision, history, current index page, group root and catalog. New publications use fresh random values. Different fixture draws can put the edited login on a different page.

| Store | Stage ms | Publish ms | Full edit ms | CPU ms | Extra heap at save, bytes | Save allocations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| File | 0.20 | 11.80 | 57.79 | 50.15 | 135,339 | 106 |
| Directory | 9.37 | 39.40 | 93.81 | 48.10 | 50,085 | 261 |

Stage covers changing the field and putting the version. Publish times `OwnedVault::save`. Full edit also includes startup, unlock, lookup and exit. The probe uses a disposable checkpoint and excludes a host's durable journal.

| Store | Original bytes | Saved bytes | Added packets, bytes | Application writes, bytes | Growth, bytes | Logical writes, bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| File | 508,197 | 526,650 | 18,273 | 544,923 | 18,453 | 722,944 |
| Directory | 471,488 | 489,825 | 18,273 | 18,401 | 18,337 | 833,536 |

The [packet inventory](../tools/metrics/stores.py) verifies each digest and checks that the original packets survive. It infers application writes from the layout. The file stages the new packets and writes a verified replacement. Its growth includes five new 36-byte entries. The directory writes only new objects and two 64-byte pointer files. Just one pointer is new. These counts exclude filesystem metadata, block allocation and the cost of making each object durable.

**For this local workload the single file saved faster.** The directory needed 96.6% fewer application bytes and less extra Rust heap, but reported more kernel logical writes. The directory has more individual file operations and flushes. This test measures neither power-loss behavior nor network transfer costs.

## Page compression experiment

**Scoped 5 writes uncompressed pages.** The [experiment](../tools/metrics/pages.py) reads freshly generated pages, validates their layouts and compares [gzip](https://www.rfc-editor.org/rfc/rfc1952.html) level 6 with [Zstandard](https://www.rfc-editor.org/rfc/rfc8878.html) level 3. It processes current and history pages individually before sealing. Record bodies, file parts and key envelopes stay unchanged.

For each page a temporary five-byte header identifies the encoding and expanded byte count. A page falls back to raw bytes if compression is no smaller. The check requires one complete frame, bounded input, bounded output and an exact round trip. It caps the Zstandard window at 8 MiB for current pages and 32 KiB for history. A frame exceeding its packet budget requires a different page split. A shipping design would need a new signed profile. It should keep sensitive and externally controlled text out of the same compression context because the output length can disclose information. See the [Zstandard security considerations](https://www.rfc-editor.org/rfc/rfc8878.html#section-8).

| Logins | Earlier versions | Actual file bytes | Estimated gzip bytes | Estimated Zstandard bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 1,526 | 1,531 | 1,531 |
| 128 | 80 | 102,875 | 95,926 | 94,956 |
| 1,000 | 0 | 508,197 | 466,629 | 461,643 |
| 1 | 257 | 120,453 | 115,220 | 114,198 |

The estimates replace each raw plaintext page length with its framed length, keeping every other byte count fixed. No alternate vault files are written. The 16 current pages of the 1,000-login file fell from 261,560 to 219,992 bytes with gzip or 215,006 with Zstandard. This would reduce the whole package by 8.2% or 9.2%. The one-login file grew by five bytes with either algorithm.

The [page results](measurements/scoped5-compression.csv) include 11-round medians by page type. The complete 16-page batch took 2,506 µs to encode and 396 µs to decode with gzip, versus 563 µs and 51 µs with Zstandard. These are Python 3.15.2 measurements using zlib 1.2.12 and Zstandard 1.5.7. They exclude vault I/O and encryption. The Rust engine has no new compression dependency.

## Reproduction

Follow the [build instructions](../README.md#build-this-branch). The process comparison uses the macOS counters in `process.c` and requires `cc`. The matched runs need a trusted KeePassXC CLI, PowerShell 7 (`pwsh`) and a compatible trusted `KeePassLib.dll` for temporary KDBX setup. Set `KEEPASSXC_CLI` to the CLI's absolute path if it is outside the default application bundle. Set `KEEPASSLIB` to the absolute path to the DLL. The measured run used a temporary .NET 10 build of KeePassLib 2.61. Its build reported obsolete API and platform warnings. KeePassXC rewrote and verified the resulting fixtures before the trials. Neither PowerShell nor the DLL participates in the timed operations or the vault library.

```sh
cargo build --frozen --release --features scoped --example scoped_metrics --example scoped_allocations
bin=target/release/examples
python3 -I -B tools/metrics/compare.py --binaries "$bin" \
    --matched-kdbx4 "$KEEPASSLIB" --plain --records 1000 --history 0 --rounds 6
python3 -I -B tools/metrics/compare.py --binaries "$bin" \
    --stores --records 1000 --history 0 --rounds 6
cargo test --frozen --release -p vault-scoped --all-features --lib metadata_cost -- --ignored --nocapture --test-threads=1
```

Use `--records 1 --history 0` and `--records 128 --history 80` for the smaller comparisons. The commands emit JSON for each workload and a separate codec table. They create their own temporary fixtures. New keys, IDs, compressed bytes, page membership, machine load and filesystem behavior can change the results. Omit `--plain` to measure only the compressed KDBX control. Use `--record-bodies` alone to repeat the earlier two-profile comparison without KeePassXC.

For compression, use Python 3.14 or newer with `compression.zstd` and the [pinned schema validator](scoped-conformance.md#checking-the-paged-drafts). Point `SODIUM_LIBRARY` at the shared library if needed. Use the same release binary and supply the other workload sizes from the table for their respective runs.

```sh
python3 -I -B tools/metrics/pages.py --binaries target/release/examples --records 1000 --history 0 --rounds 11
```
