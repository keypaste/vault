# Storing differences between prior versions

For 320 prior logins that differed only in their 24-byte passwords, the [synthetic experiment](../tools/metrics/deltas.py) saved **15,307 bytes** in a fresh layout. Applying the same method to the passwords alone cost 320 extra bytes. Keeping all the original login packets and writing the new frames beside them would **add 45,493 bytes**.

The experiment keeps the current record independent. It changes no vault format, engine or API. All inputs are synthetic.

## What takes space

The oldest version and every sixteenth version after it start a new chain with a full body. Each other version can use its immediate predecessor. A one-byte marker selects either the full body or a 16-byte base version ID followed by a complete [VCDIFF stream](https://www.rfc-editor.org/rfc/rfc3284.html#section-4). The writer keeps the full body on a tie or when the delta would cost more.

All totals count one [24-byte nonce and 16-byte authentication tag](scoped-format.md#byte-conventions) and one [36-byte directory entry](package-format.md#bytes-on-disk) per stored body. The package header, current record, tickets, signatures, key wraps, index pages and publication history are outside the totals. The model keeps the original expanded length in each ticket.

| 320 prior bodies | Full bytes | Fresh layout bytes | Deltas | With extra checksums, estimated bytes |
| --- | ---: | ---: | ---: | ---: |
| 24-byte password alone | 32,000 | 32,320 | 0 | 42,560 |
| 114-byte compact login | 60,800 | 45,493 | 300 | 60,533 |
| 4 KiB repeated note, local edit | 1,335,040 | 126,633 | 300 | 141,673 |
| 4 KiB stable binary, local edit | 1,335,040 | 126,633 | 300 | 141,673 |
| 4 KiB unrelated binary | 1,335,040 | 1,335,360 | 0 | 1,345,600 |

The [comparison workload](../tools/metrics/compare.py) supplies the passwords, title and username. The [compact login](../crates/scoped/src/scoped/wire/body/write.rs) uses fixed synthetic record and field IDs. Each local edit replaces the middle 24 bytes in repeated text or a fixed SHAKE256 output. The unrelated case generates fresh SHAKE256 output from each password. Shared bytes between versions explain the equal savings on text and stable binary data. Visible packet lengths can reveal how similar successive versions are.

The compact logins start with 36,480 body bytes. The new frames contain 2,280 bytes of full bodies, 13,773 bytes of VCDIFF streams including headers, 4,800 bytes of base IDs and 320 markers. Both layouts add 24,320 bytes for sealing and directory entries.

At 80 prior versions the logins occupy 11,372 bytes against 15,200 full. The notes occupy 31,657 against 333,760. Growth comes in steps. The seventeenth note adds 4,173 bytes because it starts a new chain.

## What recovery requires

The reader needs a trusted, ordered list of tickets for one record. It checks the required base ID and each packet back to the nearest full body, then applies the differences in order. To model binding the exact base without storing another digest, the experiment treats the preceding ticket's existing address as additional authenticated data for a delta.

The Python check uses SHA-256 over the 16-byte version ID, eight-byte big-endian expanded length, preceding address and frame. A full body uses 32 zero bytes for the address input. This stands in for the [authenticated version descriptor and sealed packet](scoped-format.md#versions-and-tickets). This timing loop excludes encryption and signature checks. Someone who can replace the trusted list can replace these hashes.

The last column estimates an alternative with a 32-byte target checksum on every frame and a 32-byte base checksum in place of the base ID on deltas. It charges 33 bytes before a full body or 65 before the stream and chooses the smaller eligible frame again. These extra checks leave just 267 bytes saved across the compact logins.

Losing a full body can make every dependent version unreadable up to the next full body. A later chain can still be read. Removing a version or interleaving concurrent histories can break adjacency. An actual format would need to preserve those dependencies through retention and merge. Replacing a packet also changes the digest covered by its writer's signature. Existing author proofs cannot simply move to the new representation.

## Space and read time

The stride sets the spacing between forced full bodies. The table times one read at the first occurrence of the maximum dependency depth. Stride 1 retains the one-byte marker on each full body.

| Stride | Maximum patches | Login bytes | Login read µs | Note bytes | Note read µs |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 61,120 | 1 | 1,335,360 | 2 |
| 4 | 3 | 48,616 | 33 | 368,376 | 400 |
| 16 | 15 | 45,493 | 161 | 126,633 | 2,010 |
| 64 | 63 | 44,711 | 664 | 66,196 | 8,253 |

Moving from 16 to 64 saved another 782 bytes for logins while raising the maximum chain from 15 to 63 patches. With stride 16, encoding all 320 logins took 1.64 ms and reading them in order took 3.21 ms. The notes took 37.13 and 39.55 ms respectively. Sequential reads reuse the last restored body.

These are median elapsed times over five in-memory runs with Python 3.15.2 on arm64 macOS 26.6. They include the simulated address checks and exclude storage, cryptography beyond hashing and engine work. The decoder re-encodes each result to enforce this experiment's single spelling. Timing varies with load and the Python implementation.

## Reproduction and limits

```sh
python3 -I -B tools/metrics/test_deltas.py
python3 -I -B tools/metrics/deltas.py --versions 320 --stride 16 --rounds 5
```

Use strides 1, 4 and 64 for the other rows. The JSON includes growth at intermediate counts. For synthetic bodies from another writer, load the script with `runpy.run_path` and call `measure(bodies, rounds=5, stride=16, versions=None)` with prior bodies oldest first. Supply corresponding unique 16-byte version IDs or let the harness number them.

The encoder copies the longest shared prefix and nonoverlapping suffix and adds the changed middle literally. It emits one source window with [default table](https://www.rfc-editor.org/rfc/rfc3284.html#section-5.6) codes 19 and 1, explicit lengths and absolute source addresses. Multiple scattered edits can enlarge the literal middle. The reader rejects other profiles, oversized or unused sections, out-of-range copies and incomplete or noncanonical encodings.

The script limits frames to 8 MiB, leaving one byte less for a full body. The harness accepts 1 to 65,535 prior versions totaling at most 64 MiB and strides from 1 to 64. The command generates up to 4,096 versions. The [checks](../tools/metrics/test_deltas.py) cover wire bytes, malformed inputs, changed and absent packets, substituted bases, checkpoint boundaries, fallback and restoration across 320 versions.

## Check against stored logins

The [restart check](../tools/metrics/delta_frames.py) used actual history bodies from two synthetic Rust fixtures. For each history it created two fresh one-login CompactLogin packages with equally sized wrappers. One carried whole bodies in a binary field. The other carried full or delta frames in that field. Both prefixed each value with its 16-byte source version ID and four-byte big-endian expanded length. The current login stayed independent.

Rust assigned fresh outer version IDs, signed and encrypted each new version, then checked the file in a fresh process. Python verified the stored signatures against the checkpoint, opened each field and rebuilt the chain from the ordered signed values at stride 16. It used the original manifest only to check the result. All 400 original bodies matched byte for byte. [xdelta3 3.3.0](https://github.com/jmacd/xdelta/releases/tag/v3.3.0) also decoded the first, middle and last patch from each set.

| Prior bodies | Whole bodies in signed file, bytes | Frames in signed file, bytes | Saved bytes |
| ---: | ---: | ---: | ---: |
| 80 | 43,020 | 39,192 | 3,828 |
| 320 | 167,363 | 152,056 | 15,307 |

The extra outer records make both trial files larger than a native representation. The comparison measures the effect of replacing the inner payload. The engine handles ordinary binary fields. Only the test reader understands their meaning. This provides no migration of old signatures, native delta lookup or merge support. The [measurements](measurements/size-deltas.csv) include source workloads and the [reproduction commands](size-lab.md#reproduce-the-study) run both checks.
