# CBOR record experiment

This opt-in profile changes how the vault encodes an individual record, including tickets for attached files. It uses the same [paged index](paged-format.md), version keys, signatures and separate file parts. The private catalog still uses JSON. **Use synthetic data only.** This profile is local design work and has no compatibility commitment.

With the `scoped` feature, use `OwnedVault::create_cbor` for a new private vault or `Group::new_cbor` for a standalone group. Open saved data with the usual `open` method. Use `format()` to identify `Format::CborRecords`. This experiment, [Scoped 5](scoped5-format.md) and [CompactLogin](compact-login.md) return true from `has_cbor_records()`. All paged profiles return true from `is_paged()`.

## Compatibility

Use the exact [signed catalog and group prefixes](scoped5-format.md#selecting-a-profile) to distinguish the record layouts.

The writer signs each header as part of the existing message. Require the catalog and all opened groups to agree. Require the same profile for merge participants, their base and the signed parent chain. New groups and password changes retain the selected profile. Unknown profiles fail before decoding bodies. A body that fails decoding in its selected format is invalid.

Opening, saving and copying existing vaults keep their format. The existing Scoped 3 to Scoped 4 conversion keeps its original record bytes and proofs. Changing a stored record's encoding would change its signed length or digest. This experiment only creates new CBOR vaults. It never silently rewrites an existing signed version.

## Record bytes

Use the [deterministic CBOR subset](paged-format.md#encoding). Arrays have fixed positions. `list(X)` is a definite array of values of type `X`. `X?` is either that value or CBOR null. A `default(X)` uses null as the only spelling of an entirely default structure, otherwise it contains the full structure. IDs are nonzero 16-byte strings. Preserve all original text, list order and binary field bytes.

```text
record     = [id, search, default(metadata), list(field), list(names),
              names_withheld: bool, list(attachment)]
metadata   = [kind, origin?, folder_id?, created?, modified?, expires?, trash?,
              project_id?, external_id: text?, former_names: list(text), retired_ids: list(text)]
origin     = [supplier: text, supplied_at]
trash      = [deleted_at?, original_folder_id?]
field      = [id, label: text, value: bytes, default(info)]
info       = [kind, protected: bool, inferred: bool, origin?, reference?, external_id: text?]
reference  = [group_id, record_id, field_id?]
names      = [field_id, labels: list(text)]
attachment = [name: text, file_ticket]
file_ticket = [file_id, version_id, length: uint, parts: list(b32),
               wrapped: b72, proof_scheme: 1, writer: b32, signature: b64]
```

`search` has the [current page layout](paged-format.md#current-pages). Number the [record and field kinds](scoped-format.md#record-plaintext) independently from zero in the order listed there, ending at 14 and 12 respectively. Reject unknown numbers. Encode signed 64-bit Unix seconds using ZigZag. A nonnegative value `t` becomes `2t` and a negative value becomes `−2t − 1`, so the sequence 0, −1, 1, −2 encodes as 0, 1, 2, 3.

Enforce the existing record, reference, search, label and [file ticket](scoped-format.md#versions-and-tickets) checks. The 8 MiB record limit applies to the actual CBOR bytes. Verify each file's part count against its length. Require one complete record with no trailing bytes, verify its ID against the signed ticket and check the current search metadata and Trash state when applicable.

## What changed in the measurements

Both cases used fresh paged packages, the same record and field IDs, and the same values. Each vault signed its own versions. The [earlier comparison](scoped-metrics.md) used a converted Scoped 4 vault with a new ancestry. The initial save here has a parent link, adding 68 bytes to the starting package in these cases.

| Logins | Body | File bytes | Unlock peak MiB | Post-unlock sampled peak MiB | Full read ms | Full edit ms | Edit CPU ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | JSON | 2,821 | 66.42 | 2.70 | 43.47 | 50.88 | 44.06 |
| 1 | CBOR | 2,161 | 66.42 | 2.69 | 43.57 | 50.54 | 43.68 |
| 128 with 80 earlier versions | JSON | 247,522 | 66.44 | 2.83 | 43.78 | 52.82 | 45.78 |
| 128 with 80 earlier versions | CBOR | 110,242 | 66.44 | 2.81 | 43.87 | 52.66 | 45.16 |
| 1,000 | JSON | 1,201,304 | 66.52 | 3.33 | 45.69 | 60.68 | 53.01 |
| 1,000 | CBOR | 541,304 | 66.52 | 3.33 | 45.94 | 57.58 | 50.11 |

The two-field synthetic login fell from 827 to 168 bytes of plaintext. Its length now takes one fewer byte in the index, saving 660 bytes per version overall. Other field lengths and metadata change the saving. At 1,000 logins the file shrank **54.9%**. The remaining bytes break down as follows.

| Component | Bytes |
| --- | ---: |
| Current index rows, including 246,000 bytes of signed tickets | 294,000 |
| Record plaintext before sealing | 168,000 |
| Per-record nonce, tag and package entry | 76,000 |
| Page framing, signed roots, catalog and remaining package framing | 3,304 |

For 1,000 logins the extra Rust heap at the peak of a read fell from 1,950 to 919 bytes. Median logical writes fell from 1,415,168 to 765,952 bytes. At one login they rose from 141,312 to 145,408 bytes, despite a smaller file. The full read ranges overlap. Both password unlocks still use Argon2id with 64 MiB and two operations.

[Trial data](measurements/records.csv) contains six alternating runs per case on Apple Silicon, macOS 26.6, Rust 1.99.1. Values above are medians. Peak RSS for a fresh command comes from the operating system. A separate process samples resident memory after the ready prompt during 100 checked reads. These snapshots give a lower bound and may miss short peaks. The driver runs the latency and allocation probes separately. Memory fields in the CSV are bytes.

## Reproduction

After [preparing the build](../README.md#build-this-branch) on macOS, run the [independent byte check](../tools/check_paged.py) and the comparison. The check writes a fixture with Python, edits it in Rust, verifies every body byte with Python and reopens it in Rust.

```sh
cargo build --frozen --release --features scoped --example scoped_conformance --example scoped_metrics --example scoped_allocations
python3 -I -B tools/check_paged.py target/release/examples/scoped_conformance
python3 -I -B tools/metrics/compare.py --record-bodies --binaries target/release/examples --records 1000 --history 0 --rounds 6
```

Use `--records 1 --history 0` and `--records 128 --history 80` for the other cases. Remeasure after changing a record, ticket or package layout, the allocator, or the password and storage settings.
