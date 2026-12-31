# Scoped 3 JSON and Scoped 4 CBOR

[Scoped 3 JSON](scoped-format.md) is the baseline. The [Scoped 4 draft](paged-format.md) changes both the encoding and which pages an operation opens. The measurements below separate those effects. All inputs were synthetic. The results are specific to this implementation on one Apple Silicon Mac with Rust 1.99.1.

For a group with **128 records and 80 prior versions of one record**, the draft reduced opening time by 82.5% and the time to read, change and save one byte by 82.6%. Opening used 72% less peak Rust heap. Reading one current secret from an open group took about 29 µs in both versions. Listing old IDs took 83 µs in the draft because it read two deferred history pages.

These tests start with the group key. The [whole-process comparison with KeePassXC](scoped-metrics.md) includes password unlock, editable files, open sessions and the effects of optimizing the Rust implementation.

## Encoding the same content

The [codec measurement](../crates/scoped/src/scoped/paged/measure.rs) tests the real Scoped 3 JSON representation and the real Scoped 4 CBOR representation. The third case models JSON using the same positions, types and array structure as the CBOR page, retaining the old lowercase hexadecimal spelling for binary fields. That control is a measurement tool only. It is never stored in a vault.

| Sample | Representation | Bytes | Encode µs | Decode µs |
| --- | --- | ---: | ---: | ---: |
| 1 current row | Scoped 3 JSON | 715 | 3.25 | 0.79 |
| | Same layout in JSON | 540 | 1.00 | 0.50 |
| | Scoped 4 CBOR | 272 | 0.25 | 0.17 |
| 64 current rows | Scoped 3 JSON | 45,697 | 73.13 | 54.67 |
| | Same layout in JSON | 34,497 | 54.33 | 35.13 |
| | Scoped 4 CBOR | 17,346 | 15.54 | 9.71 |
| 64 prior tickets | Scoped 3 JSON | 38,977 | 64.54 | 39.33 |
| | Same layout in JSON | 31,671 | 50.79 | 25.42 |
| | Scoped 4 CBOR | 15,978 | 6.75 | 4.13 |

For 64 current rows, switching to positional fields saved 11,200 bytes. Switching the same layout to CBOR saved a further 17,151 bytes, or 49.7%. The total reduction from the original JSON was 62.0%. CBOR can encode IDs and signatures directly as bytes. The older representation also names fields and repeats type information.

All samples include the output allocation. The two positional encoders measure size first, then fill an exact heap buffer. Scoped 3 uses its existing mapped buffer. The decoders build typed output, with each implementation's usual parsing checks. The test compares decoded contents before timing. It excludes setup, dropping output, roots, encryption, signature verification and disk I/O. For past tickets the Scoped 3 sample uses its implicit linear order. The other samples include explicit depths. Timings describe these implementations and inputs. A different JSON encoding or memory strategy can change them.

## Opening an encrypted group and editing it

The [group benchmark](../benches/scoped.rs) uses real encrypted objects in an in-memory store with the same records, writer, group key and edit for each format. The caller already has the group key. These timings exclude password derivation, catalog operations, file access and setup of each fresh copy. Each read or edit starts with an open group. A save includes preparation, verification and publication in memory. The benchmark checks the edited value and history after reopening.

| Group | Operation | JSON wall µs | CBOR wall µs | JSON CPU µs | CBOR CPU µs |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 record | Open | 41.3 | 36.5 | 42 | 37 |
| | Read current | 37.5 | 37.5 | 38 | 38 |
| | Read, edit, save | 180.7 | 133.9 | 181 | 134 |
| 128 records, no history | Open | 705.4 | 187.1 | 706 | 187 |
| | Read current | 29.3 | 29.3 | 30 | 30 |
| | Read, edit, save | 1,182.5 | 253.3 | 1,183 | 254 |
| 128 records, 80 prior | Open | 1,065.6 | 187.0 | 1,066 | 187 |
| | Read current | 29.0 | 29.2 | 29 | 30 |
| | Read, edit, save | 1,849.8 | 321.0 | 1,850 | 322 |
| | List prior IDs | 0.3 | 83.0 | 1 | 84 |

Adding the separate opening and history medians gives an estimate of 270 µs in the draft, compared with 1,066 µs in Scoped 3. Repeatedly asking for the same history pays the deferred read each time. A workload dominated by old-version queries can favor Scoped 3.

| Group | JSON heap held | CBOR heap held | JSON peak | CBOR peak |
| --- | ---: | ---: | ---: | ---: |
| 1 record | 546 B | 594 B | 2,708 B | 1,393 B |
| 128 records, no history | 65,824 B | 65,920 B | 276,684 B | 111,389 B |
| 128 records, 80 prior | 99,104 B | 66,000 B | 394,174 B | 111,460 B |

The counters measure requested heap bytes above the starting level during one group open and the amount still live when it returns. With no history, the draft holds an extra 48 bytes per current page in these cases. The counters exclude allocator overhead, the stack, memory mappings, allocations internal to native libraries and memory already held by the process. Process resident memory and full password unlock can behave differently. Timing includes the cost of heap counters.

## What a save writes

The [measurement example](../examples/paged_cost.rs) creates a standalone group with 128 records. One record already has 80 past versions. It reopens the group, changes a single byte and saves. For each format it sends the same encrypted packets to both local stores, measures file lengths, then reopens each copy and compares the value and history.

| Bytes in this synthetic edit | Scoped 3 | Scoped 4 draft |
| --- | ---: | ---: |
| New immutable objects | 2 objects | 4 objects |
| New object bytes, including the signed root | 141,752 | 22,658 |
| Signed root alone | 141,151 | 309 |
| Directory total including two 64-byte pointers | 141,880 | 22,786 |
| Single-file staging | 141,752 | 22,658 |
| Complete replacement file including earlier objects | 391,762 | 187,632 |
| Single-file total including staging | 533,514 | 210,290 |

Compared with Scoped 3, the directory wrote about 84% fewer application bytes in this edit. The package wrote about 61% fewer. The package still needs space for a complete replacement. The totals exclude filesystem metadata, reads and physical disk behavior. A private catalog adds its own packet. The tables above isolate the in-memory timing and heap costs.

The draft writes the record, a changed history page, a changed current page and a new root. It checks retained page digests before publishing. It can reuse complete history pages and unaffected current pages even after reopening. The smaller writes reflect both paging and a more compact representation. In the [independent fixture](paged-format.md#evidence) the same record ticket occupies 608 bytes as Scoped 3 JSON and 247 bytes as a fixed CBOR array with binary IDs. This comparison includes the change to a positional schema.

## Reproducing the comparison

After [preparing the build](../README.md#build-this-branch), run from the engine checkout.

```sh
cargo test --release --frozen -p vault-scoped --lib metadata_cost -- --ignored --nocapture --test-threads=1
cargo bench --frozen --features scoped --bench scoped
cargo bench --frozen --features scoped --bench scoped -- --reverse
cargo run --frozen --features scoped --example paged_cost
```

The tables use the median of five optimized runs, alternating which format runs first in the group benchmark. Each run takes the median of 201 codec operations or 15 group operations. Heap measurements sample one open per run. The process CPU clock has limited resolution for very short operations. Rerun after changing the schema, allocator, validation, history layout or storage path. Compare fresh values on the intended platform before relying on timings.
