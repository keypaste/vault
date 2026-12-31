# Scoped single-file package

`FileStore` holds one [Scoped 3](scoped-format.md) or [Scoped 4](paged-format.md) namespace in a directly editable file. A private catalog uses the vault ID and can include several groups. A standalone group uses the group ID. The package has its own framing version. The signed packets, object addresses, keys and checkpoints keep their scoped meanings. Use synthetic data pending [security review](../SECURITY.md).

Call `FileStore::open(path)` on a valid package or an absent path in a private local directory. Pass the store to the same scoped operations that use a `DirectoryStore`. The first successful publication creates the package. No extraction or conversion is needed.

Use a stable directory on a trusted local filesystem with atomic replacement and working flushes. All writers must cooperate on the same lock. Keep the trusted checkpoint and credentials outside the package. Follow the [host recovery procedure](scoped.md#surviving-an-interruption) for each save.

## What travels with the file

**Keep the entire package private.** A publication retains every earlier object, including old catalogs, merge ancestors and objects no longer referenced. Changing the password or rotating keys creates a new generation. Earlier generations remain in the same file, even after their heads leave the predecessor slot. Anyone with the old factors may still open their contents.

Moving the file transfers every generation. To copy just the current private catalog and its retained content, use `OwnedVault::copy_to` with a fresh private destination and verify it independently. Use `OwnedVault::copy_replica_to` with a trusted common base to [preserve a future merge](scoped.md#combining-saved-copies). Both copies still contain the signing identity.

A successful publication includes **every object staged on that handle**. Saving an unchanged group returns its existing checkpoint without publishing, so it leaves staged objects pending. A failed password change can leave a complete draft catalog protected by the proposed factors. A later publication on that handle could then include a copy readable with those factors.

When abandoning a draft, first resolve any uncertain publication. Then drop the store and reopen from the accepted checkpoint before starting another edit. This discards all unpublished work on that handle, including other drafts. It cannot remove objects already published.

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

Reject unknown framing, missing or duplicate entries, inconsistent sizes, invalid flags, wrong digests and trailing bytes. Bound the count before allocating the index. The encoded rows occupy at most 9 MiB. The [one-object test](../src/store/package/tests.rs) includes a fixed 164-byte example with a synthetic three-byte packet.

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

An interruption may leave encrypted `.vault-*.pending` files. The reader ignores them. The [interruption test](../src/store/package/tests.rs) exits a child writer after staging, after checking the replacement and just after renaming it. It verifies the current head, predecessor and packet contents after reopening. Process termination cannot establish power-loss durability.
