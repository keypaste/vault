# Indexed group format, version 6

**Experimental. Use synthetic data only.** One signed root commits to a radix tree of encrypted record references. Lookup by ID opens one path. Edits can reuse untouched branches. Text search still visits the entire index.

Enable `scoped` and explicitly choose `IndexedGroup::new` or `IndexedGroup::open` for a standalone group. Existing `Group` and private catalog profiles keep their headers and defaults. Reject unknown headers, mixed ancestry and failed authentication without trying another decoder. This tree maps record IDs to rows. The separate [log file index](log-store.md) maps packet addresses to file offsets.

## Signed root

Keep the scope, group key, writer enrollment and accepted checkpoint (pin) outside the store. The group ID names the namespace. The pin pairs the signed packet digest with the expected writer's public key. An authentic packet can still be stale.

Use the [Scoped byte conventions](scoped-format.md#byte-conventions). Integers outside CBOR are unsigned and big-endian. Packet addresses are SHA-256 digests `H(packet)`, raw in the index and lowercase hex in the store API. `seal` uses XChaCha20-Poly1305-IETF with a fresh 24-byte nonce, associated data `aad` and a 16-byte tag. `sign` is detached Ed25519. Owner, vault and group are distinct nonzero 16-byte IDs. Generation starts at 1.

```text
S(p)       = "VLTSCP\x01\x01" || u8(p) || owner || vault || group || u64(generation)
header     = "VLTUPD\x06\x01" || u16(1) || u32(64)
aad        = S(3) || header
ciphertext = seal(group_key, aad, CBOR(indexed-root))
packet     = header || ciphertext || sign(writer_key, aad || H(ciphertext))

indexed-root = [previous, merged, renewed_from, operation, authority, tree]
pin          = [packet_digest, writer]
edge         = [row_count, packet_digest]
authority    = H(u64(revision) || key_1 || ... || key_n)
```

Limit the signed packet to 512 bytes. Match the head to the trusted pin. Check the address, enrolled writer, header and signature before decryption. Writers generate a fresh nonzero 16-byte operation ID. Check the enrollment digest against a positive revision and 1 through 4,096 distinct nonzero 32-byte public keys sorted by raw bytes.

`previous` is the replaced pin or null at the start of a chain. `merged` is null or a distinct second pin when `previous` exists. Both parents require enrolled writers and neither can name this packet. `tree` is null for an empty group or one edge to the top node. Each edge counts all descendant records, including Trash and conflicts, from 1 through 67,108,864.

`renewed_from` is null except on the first root made by a rotation. A rotation has no same-generation parents. It names the exact accepted pin from the preceding generation, whose writer may have retired. Require generation greater than one, a nonzero previous writer and a distinct digest. Before replacing a group, compare this pin with the independently retained source and the current head. If someone saved another edit first, repeat the rotation from the new source.

## Paths and nodes

Use one complete [deterministic CBOR](paged-format.md#encoding) item per plaintext and embedded page. Allow only definite arrays, byte strings, UTF-8 text, unsigned integers, Booleans and null. Require shortest widths and exact positions. Combine the [base CDDL](../vectors/scoped5/scoped.cddl), [record supplement](../vectors/compact/records.cddl) and [indexed supplement](../vectors/indexed/indexed.cddl).

```text
branch      = [0, [[slot, edge], ...]]
leaf        = [1, byte_string(CBOR(current5))]
node_packet = seal(group_key, S(15) || u8(depth) || u64(prefix), CBOR(branch or leaf))
```

Start at depth 0 with prefix 0. Take successive six-bit digits of `H(raw_record_id)`, most significant bit first. Follow the child with that slot. Increase depth by one and set `prefix = 64 * prefix + slot`. The prefix occupies the low bits of the eight-byte integer. Digits 1, 2, 3 give depth 3 and prefix `0000000000001083` in hex.

- Check the packet digest and 8 MiB sealed size limit before opening each node with its exact path.
- A branch at depth 0 through 9 contains 1 through 64 children with strictly increasing slots in 0 through 63. Their counts must sum to the incoming count. A missing slot means the record is absent. A missing referenced packet is an error.
- A leaf at depth 3 through 10 embeds one uncompressed `current5` page without a second seal. Require 1 through 64 rows matching the incoming count, in strictly increasing raw record ID order within that leaf. Each ID must match the entire route. Compare the full ID at lookup.

A successor preserves branches and can split leaves. Rewrite changed paths from the leaves up. The Rust writer splits at more than 64 rows or 8,388,544 row bytes measured with full writer keys. Refuse a write that cannot fit. Never discard records to make room.

## Rows and versions

```text
row       = [current, search, trashed, alternatives, tip_depths, past_count, next_depth, history_pages]
ticket    = [record_id, version_id, length, part_digest, wrapped_key, 1, writer_slot, signature]
history5  = [[ticket, depth], ...]
history_packet = seal(group_key, S(12) || record_id || u32(ordinal), CBOR(history5))
```

Apply the [current row](paged-format.md#current-pages) and [history ordering](paged-format.md#history-pages) rules. Start an empty [writer table](scoped5-format.md#writer-slot-in-a-record-ticket) for each embedded page and each history page. Visit current then alternatives for each row, or historical tickets in order. Emit the full key on first use and its zero-based index thereafter. Expand the slot before checking enrollment and the [signed version binding](scoped-format.md#versions-and-tickets). Use the [CompactLogin record selection](compact-login.md#reading-and-writing) for every version. File tickets retain full keys.

A resolved current record must match its indexed search data and Trash flag. Competing tips have equal standing in increasing version ID order, empty search data and false Trash. Require an explicit choice against all reviewed tips. An edit retains superseded tickets in history. A restore creates a fresh version.

History ordinals start at zero per record. Each page has 64 pairs except the final page, which has 1 through 64. Require exactly `ceil(past_count / 64)` digests and at most 16,386 plaintext bytes per page. Historical depths start at zero, increase by at most one and break ties by version ID. The maximum tip depth equals `next_depth`, zero without history or one above the last historical depth. Record version IDs must be unique across the group.

The [paged budgets](paged-format.md#bounds-and-merging) for 131,072 version slots, 3,145,728 search list elements and 33,554,432 expanded row bytes apply **per leaf**. Count every current, competing and past version plus one resolution slot per conflict. Each record allows up to 255 alternatives and at most 65,535 past versions, alternatives and resolution slots combined. The tree count replaces the paged group row limit. Store, memory and operation limits can bind earlier.

## Verification and publication

| Operation | What it checks |
| --- | --- |
| `open` | The expected head and signed root. Nodes open on demand. |
| `current`, `history` | Check an ID path. History also checks the record's ordered historical tickets and returns revision IDs. |
| `read`, `read_version`, `read_file` | Verify the selected writer, proof, key, parts and contents. File verification requires its own read. |
| `check_change` | Require the exact immediate first parent from a trusted copy. Skip equal edges by count and digest. Compare changed rows including history, require old IDs, tickets and depths to survive, and verify new versions and their file references. With no parent, require a first publication and inspect all contents. |
| `check_all` | Visit every reachable row, historical and competing version and file. Check group-wide version uniqueness. Require success **and zero issues**. This covers the selected contents. Link targets, older roots and physical storage need separate checks. |

A change check inherits earlier verification of untouched references. It cannot establish their continued availability or compare new revision IDs with every skipped row. Inspect a reopened backup in full. Keep each historical view tied to its own pin and use the live store for current-value operations.

Use `save_with` to [journal the base and candidate](scoped.md#surviving-an-interruption) outside the store before a conditional head change. Verify the staged successor first. A stale head prevents publication. On `commit_uncertain`, retain both possibilities and use `resolve` or `IndexedGroup::resume` to confirm and reopen the observed checkpoint. Advance trust only after confirmation.

## Transfer and migration

- `stage_to` with no base stages a checked snapshot of all retained contents. With an accepted immediate predecessor it stages candidate packets read during change verification, excluding addresses read from the predecessor. Recheck the staged result and publish conditionally against the agreed base. The recipient must retain the inherited objects. `copy_verified` publishes a complete snapshot into an empty destination and checks it again.
- Keep signed ancestor paths and a trusted common checkpoint for [saved-copy merges](scoped-format.md#saved-copy-merge). A snapshot may omit earlier roots. `merge_saved` limits each ancestry walk to 1,024 roots and 64 MiB and its combined reads to 262,144 addresses. Review conflicts and references before publishing.
- `for_device` uses the existing [device transfer](scoped-format.md#device-transfer). Authorize the recipient separately. A group key opens all retained versions. Keep local wrappers, factors and signing keys out of shared stores.
- `import_compact` verifies a saved, current `Format::CompactLogin` group and starts a fresh chain in an empty separate store. Scope, group key, enrollment and signed record and file tickets survive. Merge outstanding changes first, import once and replicate that checkpoint. Reopen and inspect the result before switching. Preserve the original until then.
- `rotate_into` starts the next generation in a separate empty store with a fresh key. It renews all retained version IDs, encryption and proofs. Protect and reopen the new grant before publication. The host must independently authorize the new writers and switch generations. Existing copies remain readable with their old credentials.

## Independent read check

```sh
cargo build --frozen --features scoped --example indexed_vector
python3 -I -B tools/indexed/check.py target/debug/examples/indexed_vector
```

Adjust the binary path for a custom target directory or Windows. Set `SODIUM_LIBRARY` to the installed shared library if needed. Add `--schema` to the Python command to include the project's `cddl-verifier` 1.5.3 checks.

The [Rust fixture](../examples/indexed_vector.rs) generates two synthetic logins in memory, imports them and transfers a snapshot followed by one edit. The [Python reader](../tools/indexed/check.py) verifies both signed roots, every transferred packet, exact path bindings, the reused sibling, retained tickets and four signed bodies. This one-writer example covers two depth-three leaves and a single history page per snapshot. It provides no independent coverage of deeper splits, conflicts, attachments, interruption or deployment security.
