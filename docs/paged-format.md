# Scoped 4 draft file format

**Use invented data only.** This draft changes how an independently locked group stores its index and revision history. The Rust implementation has independent examples of the plaintext bytes and a cross-language encrypted fixture. It has no stability or production guarantee.

A group publication has one signed root. It names encrypted pages containing current record references and searchable metadata. Each record can name additional encrypted pages for its own past revisions. A caller can search and open today's version without opening yesterday's history. A group key still opens the whole group. Applications enforce who may request which operations.

```text
trusted checkpoint held by the host
    │
    ├─ optional private catalog ── group grants and checkpoints
    │
    └─ group checkpoint ── signed, encrypted root ── previous and merge parent pins
                                  │
                          ordered current pages
                                  │
                       one row for each record
                       ├─ current and competing tickets ── encrypted record versions
                       ├─ searchable terms and Trash flag              └─ file tickets
                       └─ history page addresses ── older tickets ── older record versions
```

The [directory](scoped-format.md#directory-publication) and [single-file package](package-format.md) store exactly the same immutable objects. The container and the group version are independent. A single file can hold a private catalog with multiple groups, or a standalone group. A private catalog contains the owner's wrapped credentials. Keep it private.

## Compatibility

The later [Scoped 5 draft](scoped5-format.md) uses separate headers, CBOR records and catalogs, and writer references local to each page. Its row budget counts expanded keys.

The following sections replace the version 3 group index and update header, private catalog prefix, index limits and history layout. All remaining [Scoped 3 rules](scoped-format.md) apply, including byte conventions, trust inputs, enrollment, signatures on individual versions, record JSON, file parts, key envelopes, device transfers, references, rotation and publication safety. The [v1 snapshot](../FORMAT.md) remains separate.

Readers must dispatch on the exact component header and require the group format specified by its catalog. Reject a mixed group ancestry or an unknown component. Failure to authenticate or parse a component is an error. A normal open, edit, merge, save, copy or password change retains the format.

| Component | Scoped 3 | Scoped 4 |
| --- | --- | --- |
| Group packet prefix | `VLTUPD\x03\x01` | `VLTUPD\x04\x01` |
| Index plaintext | One JSON index | CBOR root, current pages and history pages |
| Private catalog prefix | `VLTOWN\x01\x01` | `VLTOWN\x02\x01` |
| Record body and nested file tickets | JSON | Identical JSON |
| Individual version signature message | [Version binding](scoped-format.md#versions-and-tickets) | Identical bytes |

## Encoding

Use [RFC 8949 core deterministic CBOR](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1) for each root, current page and history page separately. Every plaintext is exactly one complete item. Use definite arrays, definite byte strings, definite UTF-8 text, unsigned integers, Booleans and null. Encode every integer and length at its shortest width. Reject other forms, extra members, missing members and trailing bytes. Preserve the original UTF-8 spelling.

`bN` denotes a CBOR byte string of exactly N bytes. An ID is a nonzero `b16`. A digest, enrollment hash or public writer key is a `b32`. Brackets list array positions in order. `list(T)` is a definite array of elements of type T. All positions are required even when empty, false or null. The deepest valid structure is shallower than the reference codec's 16-array limit.

The raw bytes outside CBOR use the [version 3 conventions](scoped-format.md#byte-conventions), including `H`, `S`, `seal`, `sign` and big-endian integers. The address of every packet is `H(packet)`. In a directory or the Rust store API the object name is the lowercase hexadecimal address.

## Signed root

```text
pin       = [packet_digest, writer]
parent    = null or pin
root      = [previous: parent, merged: parent, operation: ID, authority: b32,
             pages: list(b32)]
header    = "VLTUPD\x04\x01" || u16(1) || u32(64)
aad       = S(3) || header
encrypted = seal(group_key, aad, CBOR(root))
packet    = header || encrypted || sign(writer_key, aad || H(encrypted))
```

A group packet is at most 8 MiB. Verify the trusted checkpoint, writer enrollment, packet digest, header, signature and encryption before using the root. `authority` is the [version 3 enrollment digest](scoped-format.md#group-update). Use a fresh random `operation` on each publication. `previous` names the prior head, except at initial publication, conversion or generation change. `merged` may only name a second, distinct parent when `previous` is present. A repair can publish a single-parent successor.

`pages` orders the addresses of the current pages. The empty group has an empty list. Each page contains at least one row. Record IDs increase strictly across the concatenated rows, including across page boundaries. The root commits to the exact page order and bytes by digest. Page boundaries can vary between writers.

## Current pages

```text
current_packet = seal(group_key, S(7), CBOR(list(row)))
row            = [current: ticket, search, trashed: bool, alternatives: list(ticket),
                  tip_depths: list(uint), past_count: uint, next_depth: uint,
                  history_pages: list(b32)]
search         = [title: text, sites: list(text), usernames: list(text),
                  tags: list(text), places: list(text)]
ticket         = [record_id: ID, version_id: ID, length: uint, part_digest: b32,
                  wrapped: b72, proof_scheme: 1, writer: b32, signature: b64]
```

A current page contains 1 to 64 rows. Its packet, including the fresh nonce and authentication tag, must fit in 8 MiB. A ticket in these arrays always represents a record with one part. Its length is the original plaintext length, 1 through 8 MiB. Its version ID differs from its record ID. Reconstruct the [existing record ticket](scoped-format.md#versions-and-tickets) with kind code 1, one digest and the Ed25519 proof. Verify the proof, writer and version binding before using the record. A new proof scheme requires a new specification.

Each search list holds at most 256 terms. Every term and title contains 0 through 4,096 UTF-8 bytes without NUL. For a resolved row the current record's search terms and Trash state must match the index. In a conflict, `current` and `alternatives` are equal candidates in ascending version ID order. Use `["", [], [], [], []]` for search and `false` for Trash. Refuse ordinary current reads until a resolution names exactly the reviewed tips.

`tip_depths` holds one unsigned 16-bit depth per candidate, starting with `current`. Its maximum equals `next_depth`. With no history, `past_count` and `next_depth` are zero and `history_pages` is empty. Otherwise `1 ≤ next_depth ≤ past_count`. The number of history addresses is exactly `ceil(past_count / 64)`.

## History pages

```text
past            = [ticket, depth: uint]
history_packet  = seal(group_key, S(8) || record_id || u32(ordinal), CBOR(list(past)))
```

Number the pages of each record from zero. Every page except the last contains exactly 64 pairs. The last contains the remaining 1 through 64 pairs. Concatenation yields exactly `past_count` pairs. Each ticket belongs to the row's record ID. Record version IDs must be unique across all rows, including deferred history.

Apply the [causal ordering rules](scoped-format.md#concurrent-versions) with explicit unsigned 16-bit depths. History starts at depth zero and increases by zero or one between successive entries. Within each depth, version IDs increase strictly. The last historical depth plus one equals `next_depth`. A new edit retires all reviewed live candidates, sorts history by depth then ID, and creates a fresh tip at one above their maximum depth. Never infer ordering from wall clocks or drop a version to fit.

Readers check each required address before opening its packet, then enforce exact lengths, types, order, identity and scope. Opening a group verifies the root and all current pages. A history request opens the relevant record's history pages. A full check verifies the histories, proofs, record bodies and attachments. A successful current read says nothing about the availability of deferred objects. Failure to read required history must never be interpreted as empty history.

## Bounds and merging

| Resource | Maximum |
| --- | ---: |
| Rows per group | 16,384 |
| Sum of encoded current rows, excluding enclosing page array headers | 33,554,432 bytes |
| Total elements in the four search lists across a group | 3,145,728 |
| Historical revisions plus alternatives plus resolution reserve, per record | 65,535 |
| Alternatives per record | 255 |
| All record versions plus resolution reserves, per group | 131,072 |

Each unresolved row reserves one more version. Its existing current ticket counts toward the group total. The term limit includes empty list members because each takes memory even with an empty payload. The byte limit describes encoded data. Implementations also need memory for decoded strings, indexes and merge state.

For a [saved-copy merge](scoped-format.md#saved-copy-merge), authenticate the common base, both tips and a signed ancestry path from each tip. Only roots are needed for intermediate links. Expand the histories of the three endpoints before joining versions. Apply the table above to the union. For each conflict reserve space for the largest possible resolved row and the greatest number of possible list elements. Check each candidate using a maximum-size prospective record length, retaining every existing version. Refuse the merge if the resulting limits would be exceeded.

The reference implementation bounds an ancestry walk to 1,024 distinct packets and 64 MiB, and a combined store read set to 262,144 object addresses. A long record history can fit while a very old base is beyond the walk limit. Keep a recent independently trusted common checkpoint. A merge needs its ancestor objects, even when both devices have all current secrets.

## Private catalog and conversion

```text
message = "VLTOWN\x02\x01" || catalog_json
packet  = message || sign(writer_key, message)
```

Use the exact [private catalog JSON and grant rules](scoped-format.md#private-catalog), including the 8 MiB limit. The prefix is inside the signature. Every named group must use the matching profile. Record and file ciphertext can be retained byte for byte when converting a complete Scoped 3 catalog. Verify all reachable content in the source, reconstruct the indexes in a fresh private destination, then journal and publish the new catalog. Keep the original until the converted copy has been independently reopened and checked.

Conversion preserves ownership, keys, grants, group generations, version IDs and author proofs. It starts new group ancestry. Merge outstanding changes first, convert once, then create replicas from that same converted checkpoint. Conversion does not revoke earlier copies.

## Evidence

The [independent plaintext vectors](../vectors/scoped4/index.json) each contain one lowercase hexadecimal encoding. To reproduce them, let `B(v,n)` be n identical bytes with decimal value v. Set `T(v) = [B(1,16), B(v,16), 256, B(4,32), B(5,72), 1, B(6,32), B(7,64)]`.

```text
root    = [[B(8,32), B(9,32)], null, B(10,16), B(11,32), [B(12,32)]]
current = [[T(2), ["雪", ["site"], [], [], []], false, [], [1], 1, 1, [B(13,32)]]]
history = [[T(3), 0]]
```

The repeated bytes test layout only. They have no valid signatures or links between packets. The [codec tests](../crates/scoped/src/scoped/paged/tests.rs) check these bytes in both directions. The [public API tests](../tests/paged.rs) and [process restart test](../tests/paged_restart.rs) exercise encrypted objects and conflict resolution. See the [host guide](scoped.md#trying-scoped-4) for local commands. The [Python fixture](../tools/check_paged.py) independently writes one encrypted group. Rust opens it, checks the contents and saves a change into a new store. Python checks the exact parent, page layout, signatures, previous tickets, edited record and file contents, then Rust reopens the result. This checks a narrow one-page example with password factors. The fixture implements fixed field layouts for this test. Broader independent implementation coverage and an external security review remain open.

```sh
cargo build --frozen --features scoped --example scoped_conformance
python3 -I -B tools/check_paged.py target/debug/examples/scoped_conformance
```

Adjust the binary path for a custom target directory or Windows executable extension. Use `SODIUM_LIBRARY` to specify the installed shared library if Python cannot locate it.
