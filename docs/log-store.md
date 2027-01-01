# Incremental single-file storage

`LogStore` is an experimental [scoped store](../crates/scoped/src/contract.rs) for one group or one private catalog. Use synthetic data pending independent review. It keeps a directly editable local file and appends changed ciphertext and index pages at each publication. Two small slots at the front identify completed commits. The existing [package](package-format.md) and directory layouts keep their own formats.

## Using the file

Keep an independently protected record of accepted and pending checkpoints. Serialize writers that share this record from the start of preparation through the final receipt update. The store lock protects publication of the file. Each caller’s preparation callback runs before the store takes that lock.

Pass `LogStore::open(path)` an existing log or an absent file in a stable, private local directory. The first publication creates the file. Use a filesystem with working locks, atomic local replacement and durable flushes. Keep ancestors trusted. Unix directory permissions must deny group and other access. On Windows restrict access through the directory's access control list. Every writer must cooperate on the same directory lock.

Keep the file, temporary files and all copies private. Old ciphertext remains after edits, deletions and changes of credentials. An interrupted or rejected append can leave unpublished ciphertext in the file. A person with old or proposed factors may still open that content. Readers ignore leftover `.vault-*.pending` files. Dropping the handle discards its staging area. It cannot revoke access to bytes already written. Prefer a verified fresh copy of the intended contents when a recipient should receive less history.

- A handle stages uploads in a private temporary file. `get` can read them. `get_published` sees only committed objects. A successful publication includes all pending packets on the handle, including other drafts. Resolve uncertain writes before abandoning a draft, then drop the handle.
- Ordinary saves can stage up to 262,144 distinct addresses together. Save larger imports in batches or use [bulk creation](#bulk-creation) for a new file. A file can index up to 4,294,967,295 distinct objects. Each packet contains 1 through 8,388,736 bytes.
- Opening checks the selected manifest and current head packet. A lookup checks the digest of each index page on its path and the exact ciphertext it returns. A normal save checks the old head and the changed paths. Unrelated damage can remain undiscovered.
- `store.inspect()` checks every committed append and the current object tree. It excludes pending files, abandoned tails, padding and unselected slot bytes. This checks storage integrity. Only the scoped engine can verify signatures, decrypt records and check the independently trusted checkpoint. Perform both inspections on a reopened copy before relying on it as a backup.

## Bulk creation

For a large initial import, verified copy or key rotation, prepare a fresh destination with `LogStore::create_bulk(path)`. Supply it as the destination to the same scoped operations. Its first publication can stage up to 33,554,432 distinct packets, including index nodes, attachments, history and the signed root. Repeating an identical packet does not use another slot. An existing destination or a competing first publication returns `stale_snapshot`. After success the handle uses the ordinary staging limit. The resulting file has the same encoding and opens with `LogStore::open`.

Keep space for the source, a private staging file of ciphertext, a temporary address index and the new log until publication. The temporary index uses 44 bytes per address moved to disk. When the in-memory table reaches 262,144 addresses, the next distinct upload moves that table to a sorted run in the temporary index. There are at most 127 disk runs plus the active table. File count stays fixed.

A compact filter skips runs that cannot contain a requested address. A possible match requires the full address, a checked block of index rows and a checked packet. During publication the writer merges the runs in address order, keeping one block of up to 256 rows from each run and up to 65 upcoming rows for the tree. It checks every block, packet and emitted page before publication. At the limit the filters take 63.5 MiB, in addition to the active table, block references, buffers and the scoped operation's own memory. Closing an unpublished handle removes its temporary files during normal operation.

The regular tests exercise small spills. To check the production threshold, run the following optional test. It stages 262,145 distinct three-byte packets, checks when the first run moves to disk, publishes and closes the store, then reopens it and compares every packet with its original bytes.

```sh
cargo test -p vault-scoped --frozen --lib store::log::tests::bulk_spill_at_production_limit_round_trips_every_packet -- --exact --ignored --test-threads=1
```

## Publication and recovery

1. Follow the [host journal procedure](scoped.md#surviving-an-interruption). Retain the expected and proposed checkpoints outside the log.
2. Under the directory lock, compare the namespace and current head with the caller's expectation. A mismatch returns `stale_snapshot`. Check the current head packet before preserving it as the predecessor. Check both sources of any duplicate upload.
3. Start at the next 4,096-byte boundary at or after the physical end. Leave any abandoned append in place. Write new packets, the affected paths through the index and an immutable manifest. Flush the file. Read the manifest and every new packet and page back, checking digests, object count and exact coverage of the append. Check both the proposed head and any predecessor through the new tree.
4. Recheck the destination and switch the alternate slot. Flush and reread the selected commit. The first publication prepares a complete temporary log before renaming it into place. Unix synchronizes the parent directory. Windows uses a write-through move and checks the first append again at the destination.
5. After a publication attempt, failure to confirm the result yields `commit_uncertain`. Use `confirmed_head` under the [same journal procedure](scoped.md#surviving-an-interruption). It takes the lock, finishes the file flush, checks the selected append and finishes the directory flush. Reopen against the matching checkpoint before accepting anything.

Readers capture the slots under the directory lock and release it before reading immutable content. A handle rejects a missing file after observing publication, a different namespace, a lower generation or a conflicting publication at the same generation. A fresh handle cannot establish freshness from the file. An interrupted slot write and damage to a once-valid slot can both leave only an earlier slot readable. Reject any selection that conflicts with the independent journal.

`store.backup(group)` returns a read-only `LogBackup` pinned to the previous manifest and its tree. The first publication has no predecessor. The view excludes later packets. If the current head packet is damaged, `LogStore::open_backup(path, group)` can still read the predecessor through an intact manifest.

If the selected slot points to a damaged or truncated manifest, both normal opening and `open_backup` fail. To inspect the older slot explicitly, call `LogStore::recover_backup(path, group, &checkpoint.address())` with the group and backup checkpoint saved independently of the file. Recovery requires two valid slots with consecutive commit numbers. It reads the older manifest directly and requires the exact group and head digest. It then checks all appends through that commit and its entire object tree. A lone readable slot cannot identify a predecessor this way. Recovery never searches abandoned data, changes the log or selects a live head.

The slots alone cannot establish the older commit's relationship to a damaged newer manifest. Authenticate any historical view with its saved checkpoint and factors in the scoped engine before copying verified contents to a fresh destination. These views depend on the same file and disk. Keep a separate verified backup.

The [interruption tests](../crates/scoped/src/store/log/tests.rs) stop a child writer at publication boundaries and also exercise a partially overwritten slot. On Linux and macOS, one test limits file growth in a separate child process. The test checks refusal of a first save, a partial append followed by an I/O error, visibility of the old commit and retry of the same draft. It restores the normal limit before each retry. These checks cannot establish power-loss behavior on a particular filesystem or device.

## Bytes on disk

Integers are unsigned and big-endian. All digests are SHA-256 over the exact referenced bytes. They detect damage and do not establish authorship. Identifiers use raw bytes. An extent stores an eight-byte absolute offset and a four-byte length. A page reference stores an extent followed by a 32-byte digest. The mutable slots occupy the first 88 bytes of two separate 4,096-byte regions. The first append starts at offset 8,192.

| Slot offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | ASCII `VLTLOG` and hex `01 01` |
| 8 | 8 | Commit number, starting at 1 |
| 16 | 8 | Offset immediately after the manifest |
| 24 | 32 | Manifest digest |
| 56 | 32 | Digest of the preceding 56 slot bytes |

Odd commits use offset 0 and even commits use offset 4,096. Ignore a slot with a failed checksum. Select the highest valid number and reject a file with neither slot valid. When both are valid the selected manifest must point to the other commit. A complete pointer to a damaged or truncated manifest is an error. Never search an abandoned suffix for a head.

Each commit ends with this 152-byte manifest.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Commit number |
| 8 | 16 | Nonzero namespace |
| 24 | 32 | Head packet address |
| 56 | 44 | Root page reference |
| 100 | 4 | Cumulative distinct object count |
| 104 | 8 | Start of this append |
| 112 | 8 | End of preceding manifest |
| 120 | 32 | Preceding manifest digest |

The first manifest uses zeros for both predecessor fields. Each later predecessor has commit number one less than its successor. A commit that only selects an existing packet can reuse the same root.

The radix tree follows successive hexadecimal digits of an object's 32-byte address, high digit first. A leaf begins with byte 0 and contains 1 through 64 rows. Each row holds an address followed by the packet extent. A branch begins with byte 1 and contains 1 through 16 rows. Each row holds a one-byte digit from 0 through 15 and a child page reference. Page lengths determine row counts. Each page is at most 2,817 bytes.

Digits and addresses increase strictly within a page. Every address matches its full path. A branch consumes one of at most 64 digits. All references point backward into the immutable region. Newly written subtrees appear in digit order, children before their parent, and each leaf's new packets precede that leaf in address order. This lets the [reader](../crates/scoped/src/store/log/tree.rs) check a new append in order while skipping old subtrees by their offsets.
