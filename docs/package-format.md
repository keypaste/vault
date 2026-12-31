# Scoped single-file package

`FileStore` holds one namespace in a directly editable file. It supports [all scoped profiles](scoped5-format.md#selecting-a-profile). A private catalog uses the vault ID and can include several groups. A standalone group uses the group ID. The package has its own framing version. The signed packets, object addresses, keys and checkpoints keep their scoped meanings. Use synthetic data pending [security review](../SECURITY.md).

Call `FileStore::open(path)` on a valid package or an absent path in a private local directory. Pass the store to the same scoped operations that use a `DirectoryStore`. The first successful publication creates the package. No extraction or conversion is needed.

Use a stable directory on a trusted local filesystem with atomic replacement and working flushes. All writers must cooperate on the same lock. Keep the trusted checkpoint and credentials outside the package. Follow the [host recovery procedure](scoped.md#surviving-an-interruption) for each save.

## What travels with the file

**Keep the entire package private.** A publication retains every earlier object, including old catalogs, merge ancestors and objects no longer referenced. Changing the password or rotating keys creates a new generation. Earlier generations remain in the same file, even after their heads leave the predecessor slot. Anyone with the old factors may still open their contents.

Moving the file transfers every generation. To copy just the current private catalog and its retained content, use `OwnedVault::copy_to` with a fresh private destination and verify it independently. Use `OwnedVault::copy_replica_to` with a trusted common base to [preserve a future merge](scoped.md#combining-saved-copies). Both copies still contain the signing identity.

A successful publication includes **every object staged on that handle**. Saving an unchanged group returns its existing checkpoint without publishing, so it leaves staged objects pending. A failed password change can leave a complete draft catalog protected by the proposed factors. A later publication on that handle could then include a copy readable with those factors.

When abandoning a draft, first resolve any uncertain publication. Then drop the store and reopen from the accepted checkpoint before starting another edit. This discards all unpublished work on that handle, including other drafts. It cannot remove objects already published.

## Measuring and reducing growth

Use `FileStore::usage()` to inspect the committed package, the staging file on this handle and the projected replacement. Sizes are logical file lengths. The projection counts each address once and includes the package header and index. It includes a proposed head only after staging it. A partial upload can occupy space without contributing a complete packet. Other handles and abandoned temporary files are outside this report. Usage cannot confirm durability. Continue to use the [journal](scoped.md#surviving-an-interruption).

The [repack example](../examples/scoped_repack.rs) makes two private copies of the same file. Run `cargo run --frozen --features scoped --example scoped_repack`. It uses invented data, checks the projected sizes against the files on disk, and checks the original bytes after each operation.

| Choice after 16 saves to one of 1,000 logins | Measured bytes in one run | What the copy keeps |
| --- | ---: | --- |
| Keep the original | 610,430 | All published packets, including earlier heads and the predecessor |
| Copy from a trusted merge base | 511,055 | All 1,016 record versions and the selected ancestry. A peer could still merge an offline edit. |
| Copy the current catalog | 467,574 | All 1,016 versions. A restore worked. The earlier common base was absent. |

The fresh input was 460,950 bytes. Random IDs affect page boundaries. These are file lengths for this workload. Both new files use the original checkpoint and have no predecessor slot populated. Neither automatically replaces the original. Keep a separate verified backup.

1. Save wanted drafts, resolve uncertain writes and suspend competing edits. Use a new path and a fresh handle. Check that its usage is empty.
2. Call `root.copy_with(&destination, &factors, merge_base, retain)`. Supply `Some(trusted_base)` for an offline replica or `None` for an independent current copy. This stages verified packets, including attachments and Trash. It can require a full unlock and inspection.
3. In `retain`, inspect `destination.usage()`. Allow room for the original, staging file and projected replacement together. Refuse by returning an error or durably journal the proposed first publication. The source pin is also the destination candidate. The destination has no prior head.
4. On success, reopen with the trusted checkpoint, verify all groups and test any required merge before switching. On definite failure, discard the target. On uncertainty, confirm the journaled head first.

This operation leaves per-version keys, signatures, all retained revisions and the original access factors intact. It does not revoke old grants or reduce the cost of a full replacement on later saves.

## Bytes on disk

Integers are unsigned and big-endian. IDs and digests use raw bytes. `H` is SHA-256. The fixed header is 125 bytes.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | ASCII `VLTPKG` followed by `01 01` in hex |
| 8 | 32 | `H` of bytes from offset 40 through the last index row, inclusive |
| 40 | 4 | Object count `n`, from 1 through 262,144 |
| 44 | 16 | Nonzero namespace ID |
| 60 | 32 | Current head address |
| 92 | 1 | Predecessor present, either 0 or 1 |
| 93 | 32 | Predecessor address if present, otherwise 32 zero bytes |
| 125 | `36 × n` | Object index |
| `125 + 36 × n` | Variable | Object packets in index order |

Each row holds the 32-byte address followed by a four-byte packet length. Addresses increase strictly in unsigned byte order. Each packet has 1 through 8,388,736 bytes. The address is `H(packet)` over the exact stored bytes. Both the head and any predecessor must have rows. Packets abut without padding. Compute offsets from the lengths with checked 64-bit arithmetic and require the final offset to equal the file size.

Reject unknown framing, missing or duplicate entries, inconsistent sizes, invalid flags, wrong digests and trailing bytes. Bound the count before allocating the index. The encoded rows occupy at most 9 MiB. The [one-object test](../crates/scoped/src/store/package/tests.rs) includes a fixed 164-byte example with a synthetic three-byte packet.

## Reading and publishing

The index exposes addresses, sizes and head relationships. Its checksum detects damage. Authenticity and freshness still depend on the scoped signatures, encryption and the independently retained checkpoint.

- Opening checks the header, index, file size and current head packet. Other packet digests are checked on demand. An intact head can therefore open despite damage to an unrelated packet. Use the scoped inspection operations to check reachable content.
- Each lookup opens the current file. An unchanged header and size let the reader reuse a checked index. The reader fetches the packet from that same open file and checks its digest. A replacement cannot mix an index from one generation with a packet selected from another.
- `put` stages new ciphertext privately in one temporary file per handle. The same handle can read it immediately. Other handles see it after publication. Each distinct object, including retained history and newly staged objects, counts toward the package limit. The store checks capacity before adding an object and again under the publication lock. Leave room for new index and head packets.
- Publication uses the [private directory and writer lock](scoped-format.md#directory-publication). The writer checks the namespace and expected head under the lock. It builds one replacement file in the same directory, verifying every old and staged object. It synchronizes and closes the file, then reads back its index and every packet before rechecking the destination. Allow space for the old package, staged ciphertext and complete replacement together.
- The writer atomically replaces the destination with the new head and its predecessor in the same package. Unix synchronizes the parent directory. Windows requests a write-through move and verifies the destination again. A failure after attempting replacement yields `commit_uncertain`. `confirmed_head` takes the writer lock, rechecks the on-disk package and finishes the directory flush where required. Reopen against the matching journaled checkpoint before accepting it.

## Recovering a predecessor

`store.backup(namespace)` pins the predecessor for read-only historical access. The first publication has none. The view reads only object IDs present in the committed package when captured. Pending drafts and later additions cannot supply a missing packet.

If the current head packet is damaged, normal opening fails. Use `FileStore::open_backup(path, namespace)` to check the package index and predecessor packet independently. Open that historical view against the trusted predecessor checkpoint and its corresponding factors. Verify the required content before copying it to a fresh private destination. The reader never promotes an older head. Both heads depend on the same file, so retain separate backups for damage to the index, shared objects or disk.

An interruption may leave encrypted `.vault-*.pending` files. The reader ignores them. The [interruption test](../crates/scoped/src/store/package/tests.rs) exits a child writer after staging, after checking the replacement and just after renaming it. It verifies the current head, predecessor and packet contents after reopening. Process termination cannot establish power-loss durability.

## Sequential backup

Use `store.export_sequence(destination)` to copy the last **committed** package into a new private file. Use `FileStore::restore_sequence(source, destination)` to reconstruct the editable file at another absent path. Neither step requires a password. Reopen the result against the separately saved checkpoint and check its content before accepting it.

The sequence contains **all** packets, including earlier generations, objects outside the live graph and any predecessor. The [same privacy limits](#what-travels-with-the-file) apply. It excludes pending drafts. A sequence has no lookup table. Restore it before editing.

The [implementation](../crates/scoped/src/store/package/sequence.rs) uses the same 125-byte header as the package, replacing only the first eight bytes with ASCII `VLTSEQ` and hex `01 01`. Keep the original digest, including its commitment to the omitted index. The bytes after the header form a [CBOR Sequence](https://www.rfc-editor.org/rfc/rfc8742.html#section-2).

1. Encode each packet in increasing address order as a single definite CBOR byte string. Use the shortest length encoding. The prefix occupies one, two, three or five bytes for lengths starting at 1, 24, 256 or 65,536. Keep the original count and size bounds.
2. Read exactly `n` packets. Recompute `H(packet)` for every one. Reject any other item type, invalid length, non-increasing address, truncation or extra byte.
3. Recreate each 36-byte index row, reinstate the package magic and check the original digest. Verify the resulting package, including the head, any predecessor and all packets. This detects transport damage. An untrusted sender could generate a new checksum.

Both operations stage, flush and read back the output before publishing without replacement. Retain the source through verification. On Unix an interruption between linking a new file and unlinking the staging name can leave two names for one file. The single-link check refuses such a file. If a destination is uncertain, check it independently or retry from the intact source at a fresh path. A backup never promotes a previous head.

The [round-trip test](../tests/sequence.rs) checks both generations. [Framing tests](../crates/scoped/src/store/package/tests/sequences.rs) cover lengths, packet order, damaged streams and recovery after interrupted link cleanup.
