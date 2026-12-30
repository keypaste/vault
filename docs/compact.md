# Compact file experiment

**Synthetic data only.** This is an opt-in storage experiment. It has no compatibility commitment. The [v1 specification](../FORMAT.md) and default build are unchanged.

The question is how much space a portable snapshot can save while keeping stable references, all retained history and the same password work. The [comparison](performance.md) measures two ways to populate the same compact format.

| Starting point | What happens to IDs |
|---|---|
| Convert an existing `Vault` | All IDs, including those in history and broken references, keep their exact values. |
| Create a record in `CompactVault` | The record gets a random ID. Its initial revision and field IDs can be reconstructed from that ID and their original positions. |

An edit still creates a fresh random revision ID. A rotation preserves the field ID. A replacement gets a fresh random field ID. No ID grants permission. Anyone who knows the record ID can predict the initial IDs in a new compact record. A host must authorize every operation independently.

## Files and trust

The Cargo feature `compact-experiment` enables `vault::compact::CompactVault`. The type owns its draft and can save only to a fresh compact file. `CompactVault::convert` consumes an unlocked v1 draft in memory. The source file stays intact. Both readers reject the other format before deriving a key. Keep the original v1 file.

The experiment covers creation, conversion, inspection, selected reads, edits and fresh saves. The v1 recovery, receipt and merge interfaces stay separate. The writer uses the same authenticated read-back and no-overwrite publication as v1. That check verifies the bytes written. The benchmark separately reopens each output to check its contents.

For repeated reads, `CompactVault::title_index` uses the same [current-title lookup](index.md#find-records-by-title) as v1. The index lives only in memory.

File length is visible. With compression, the length can reflect similarities between values. The encoder borrows values and attachments while preparing the document. The compression library can retain internal copies outside the engine’s buffer clearing. These tradeoffs need review before any real use.

## How the experiment stores a snapshot

Use the v1 [envelope](../FORMAT.md#envelope), size limits and [encryption profile](../FORMAT.md#encryption-profile-1) with the first eight bytes replaced by ASCII `VLTCPX` followed by hex `01 01`. The entire header is authenticated. Each save generates a fresh salt and nonce. Authenticate the whole body before interpreting lengths, decompressing or parsing.

The writer uses the smaller of two representations. An uncompressed body starts with `{` and contains the full expanded JSON object. A packed body starts with a zero byte because the first length cannot exceed 8 MiB. All offsets below are relative to the decrypted body.

| Offset | Bytes | Packed contents |
|---:|---:|---|
| 0 | 4 | Length of the JSON after decompression, unsigned big-endian |
| 4 | 4 | Length `L` of the ID table in bytes, unsigned big-endian |
| 8 | `L` | Consecutive 16-byte literal IDs |
| 8 + L | Remaining | One zlib stream containing the JSON with ID markers |

The JSON follows the v1 model except for the record, revision and field ID strings described below. Project bindings, attachment IDs, blob IDs and the vault ID keep their original representation.

1. Visit records in stored order. Read each record ID first, then its current revision, then each historical revision in stored order. Within each revision read its ID, then its field IDs in stored order.
2. A string containing exactly `-` consumes the next 16 bytes of the table. Render them as 32 lowercase hex digits in byte order, including leading zeros. Every record ID must use this marker.
3. An empty string in a revision or field ID reconstructs the first 32 lowercase hex digits of SHA-256 over the ASCII string `VLTCPX/1/{owner}/{slot}`. Substitute the record ID for `{owner}` and the decimal slot without leading zeros for `{slot}`. Use zero for the revision and one through 256 for the fields. Writers may omit an ID this way only when reconstruction at that position gives the exact original ID. A moved field retains its identity.
4. Reject any other marker, a short or leftover table, an incomplete or trailing stream, or an output length different from the declared length. Apply the 8 MiB limit separately to the decrypted body, decompressed JSON and full serialized model after ID expansion. Validate the complete restored model before returning it.

For example, record ID `00000000000000000000000000000000` and slot zero produce `b1f7249a6fe4cb8bcfdf3760cb4c92e0`. The [codec tests](../src/storage/compact/tests.rs) cover fixed ID examples, conversion of the complete Shop fixture, a moved field, a deleted binding target, malformed tables, tampering and both sides of the expansion limit.

The writer can skip regenerating IDs on records without history when it knows that every such record was created with slot IDs or decoded entirely from slot markers. Every compact edit retains history. Mixed inputs with literal IDs in an untouched record require exact comparisons. Converted files can keep every ID literal. These choices affect [processing cost](performance.md#compact-id-processing) and introduce no new markers.

## Run the checks

With the [build prerequisites](../README.md#desktop-build) and locked dependencies cached, run from the repository root.

```sh
cargo test --release --frozen --features compact-experiment -- --test-threads=1
```

See [reproducing the benchmarks](performance.md#reproduce-the-comparison) for the separate converted and native measurements.
