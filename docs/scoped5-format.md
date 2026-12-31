# Scoped 5 draft file format

**Use synthetic data only.** Scoped 5 stores the private catalog, index and record bodies in deterministic CBOR. Each page spells out a writer's public key once. Every signed version keeps its own proof. The [measurements](scoped5-performance.md) cover size, reads, edits and memory.

This specification defines a new profile. Start with the [Scoped 4 paged format](paged-format.md), including its inherited [Scoped 3 byte conventions](scoped-format.md#byte-conventions), trust model, publication rules and limits. Use the [CBOR record layout](cbor-records.md#record-bytes) for each record. The changes below override the group header, page contexts, writer slot, row budget and private catalog. The [package](package-format.md), directory, individual signatures, enrollment, key envelopes, device transfer and attachment bytes are unchanged.

## Selecting a profile

| Rust `Format` | Group prefix | Catalog prefix | Index | Record | Catalog |
| --- | --- | --- | --- | --- | --- |
| `Scoped3` | `VLTUPD\x03\x01` | `VLTOWN\x01\x01` | JSON | JSON | JSON |
| `Scoped4` | `VLTUPD\x04\x01` | `VLTOWN\x02\x01` | CBOR pages | JSON | JSON |
| `CborRecords` | `VLTUPD\x84\x01` | `VLTOWN\x82\x01` | CBOR pages | CBOR | JSON |
| `Scoped5` | `VLTUPD\x05\x01` | `VLTOWN\x05\x01` | CBOR pages with writer references | CBOR | CBOR |
| [`CompactLogin`](compact-login.md) | `VLTUPD\x85\x01` | `VLTOWN\x85\x01` | CBOR pages with writer references | CBOR with short login forms | CBOR |
| [`CompactZstd`, study build](compact-login.md#bounded-compression) | `VLTUPD\x86\x01` | `VLTOWN\x86\x01` | Framed CBOR pages with writer references | CBOR with short login forms | CBOR |

The prefixes are eight bytes each. Use the exact prefix to select the verification rules. The signature binds the selection. Reject unknown identifiers, failed authentication and malformed content. Never retry a different decoder. Require one profile across a catalog and its groups, across all merge participants and along every verified parent path. A shared record encoding alone is insufficient.

An open, ordinary save, copy, merge or password change preserves the profile. The existing conversion from Scoped 3 to Scoped 4 stays separate. The Rust engine creates Scoped 5 explicitly in a new store. It provides no migration to this draft. An older reader must refuse it.

## Deterministic representation

Apply the [encoding rules](paged-format.md#encoding) to each CBOR item, including the catalog and record. They restrict [RFC 8949 core deterministic encoding](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1) to definite arrays, byte strings, UTF-8 text, unsigned integers, Booleans and null. Use the shortest widths. Preserve text byte for byte. Reject extra items, tags and missing positions. The binary headers, envelope bytes, signatures and file parts remain outside CBOR.

### Group publication

```text
header    = "VLTUPD\x05\x01" || u16(1) || u32(64)
aad       = S(3) || header
encrypted = seal(group_key, aad, CBOR(root))
packet    = header || encrypted || sign(writer_key, aad || H(encrypted))

current_packet = seal(group_key, S(9), CBOR(current5))
history_packet = seal(group_key, S(10) || record_id || u32(ordinal), CBOR(history5))
```

Use the existing [signed root](paged-format.md#signed-root), [current rows](paged-format.md#current-pages) and [history pairs](paged-format.md#history-pages). Page addresses are digests of the complete encrypted packets. The history ordinal starts at zero for each record. No compression or compression marker is present.

Opening the group authenticates the root and loads all its current index pages. Opening one record checks its ticket and proof, then reads that record. Its past versions and file parts load separately. For assurance about all reachable content, perform a full inspection.

### Writer slot in a record ticket

Start with an empty ordered table for **every page**. No table is serialized separately. Use the following traversal for both encoding and decoding.

1. In a current page visit rows in stored order. Visit each current ticket and then its alternatives in stored order. In a history page visit each pair's ticket in stored order.
2. On the first occurrence of a public key, encode it as `b32` and append it to the table. The first key has index 0. Allow at most 4,096 distinct keys.
3. On every subsequent occurrence encode the unsigned index of the earlier key. Reject an index outside the table, a repeated full key or a reference into another page. A history page has at most 64 tickets, so its largest possible reference is 62.
4. Expand the slot to the full key before applying the existing [writer and version proof checks](scoped-format.md#versions-and-tickets). The table never grants trust. A record's nested file tickets and root pins always contain full keys.

For example, four tickets written by A, B, A and B encode their slots as `b32(A), b32(B), 0, 1`. If the next page starts with B, its first slot must contain `b32(B)`.

### Capacity and merge

Count the [33,554,432-byte group budget](paged-format.md#bounds-and-merging) by measuring each current row with **every writer expanded to a full byte string**, excluding the enclosing page array header. Use this charge for reads, edits, conflict reserves, merges and capacity reports. Changing page boundaries cannot create capacity. Independently enforce the actual 8 MiB packet limit, including the 40 bytes added by sealing a page. All other row, history and group bounds still apply.

### Private catalog

```text
grant   = [group: ID, generation: uint, checkpoint_head: b32, wrapped: b72]
catalog = [owner: ID, vault: ID, personal: b128, signer: b72, grants: list(grant)]
message = "VLTOWN\x05\x01" || CBOR(catalog)
packet  = message || sign(writer_key, message)
```

The full packet must fit in 8 MiB. Verify its digest and signature against the independently trusted catalog checkpoint before decoding the body. Require the expected owner and vault. Require 1 through 4,096 grants in strictly increasing order of raw group ID. Each generation is between 1 and 2⁶⁴ − 1. The three IDs of each scope must be distinct and nonzero.

A grant inherits the catalog owner and vault. Reconstruct its group checkpoint from `checkpoint_head` and the trusted catalog writer. That writer is the group's sole enrolled writer at revision 1. A writer must check all inherited values before omitting them. Retain the [private catalog envelope rules](scoped-format.md#private-catalog).

**Keep this catalog private.** The identifiers, group count, generations and checkpoints are visible to the store. The personal key, signing seed and group keys are individually wrapped. The application retains the accepted checkpoint separately, authorizes requests and decides how to protect keys.

## Interoperability

The [CDDL schema](../vectors/scoped5/scoped.cddl) describes array positions, types, sizes and ranges using [RFC 8610](https://www.rfc-editor.org/rfc/rfc8610.html) with its [grammar updates](https://www.rfc-editor.org/rfc/rfc9682.html). Select the entry rule for the authenticated component.

| Entry rule | Plaintext | Fixed example |
| --- | --- | --- |
| `root` | Root for any paged profile | [Paged bytes](../vectors/scoped4/index.json) |
| `current`, `history` | Pages with full writer keys | [Paged bytes](../vectors/scoped4/index.json) |
| `current5`, `history5` | Scoped 5 pages with references | [511 and 715 bytes](../vectors/scoped5/examples.json) |
| `record` | CBOR record including a file ticket | [382 bytes](../vectors/scoped5/examples.json) |
| `catalog` | Scoped 5 private catalog body | [367 bytes](../vectors/scoped5/examples.json) |

The examples contain hexadecimal plaintext for byte-level tests. They do not establish a valid chain of signatures. Schema acceptance alone cannot prove deterministic spelling, correct writer references, ID relationships, grant order, history consistency, trust or packet integrity. Enforce those separately.

Run the [local checks](scoped-conformance.md#checking-the-paged-drafts) before changing this draft. The independent Python exchange covers one password-protected group, an edit, prior versions and a file. Multiple writers, interrupted saves and offline merges have Rust coverage. This draft has no production or stability guarantee.
