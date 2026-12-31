# Scoped CBOR candidate

**Local review candidate. Use synthetic data only.** `CompactLogin` is the complete storage profile for all record kinds. Each saved version has its own key and Ed25519 signature. A login can omit values that a reader can reconstruct exactly. Other records use the full CBOR layout. The [size study](size-lab.md) compares the costs of keeping those guarantees.

The byte contract below is fixed for this review. It uses the existing identifiers and [MIT license](../LICENSE). A change that reinterprets valid bytes needs a different authenticated identifier. This decision leaves Scoped 3 stable, preserves existing defaults and makes no production assurance. The [review brief](candidate-review.md) identifies the operations checked and the work still needed.

## Profile contract

Start here for a reader or writer. The group and catalog prefixes shown below each contain six ASCII bytes and two single-byte escapes. The [scope prefix](scoped-format.md#byte-conventions) is a separate 65-byte value.

Where inherited rules differ, this page takes precedence, followed by Scoped 5, the paged and CBOR record layouts, then Scoped 3. Apply the Scoped 3 merge rules to the decoded versions. Always encode an explicit depth for each tip and each historical version, even when JSON would omit it. Use the paged limits and the expanded writer charge for capacity and conflict reserves.

| Component | Required rules |
| --- | --- |
| Identity and trust | Use the [byte conventions and scope](scoped-format.md#byte-conventions), [checkpoints](scoped-format.md#objects-and-checkpoints) and [trust boundary](scoped-format.md#trust-boundary). Authenticate the expected writer and checkpoint outside the store. |
| Private vault | Use the [CBOR catalog](scoped5-format.md#private-catalog) with prefix `VLTOWN\x85\x01` and the [local key envelopes](scoped-format.md#local-keys). Each grant names a group with the same profile. |
| Group | Use the [group publication](scoped5-format.md#group-publication) with prefix `VLTUPD\x85\x01`, the [signed root](paged-format.md#signed-root) and the page contexts below. |
| Index | Encode [current rows](paged-format.md#current-pages) and [history](paged-format.md#history-pages) using the [page-local writer table](scoped5-format.md#writer-slot-in-a-record-ticket). Apply the [page limits](paged-format.md#bounds-and-merging) and [expanded writer charge](scoped5-format.md#capacity-and-merge). |
| Content | Use the [signed version and file rules](scoped-format.md#versions-and-tickets). Encode each record by the [selection rules](#reading-and-writing) below. Use the [full body](cbor-records.md#record-bytes) when required. |
| Operations | Follow [validation and preservation](scoped-format.md#validation-and-preservation), [saved-copy merge](scoped-format.md#saved-copy-merge) and the paged limits above. Use the existing [device transfer](scoped-format.md#device-transfer) when that component is supported. |
| Storage | Publish the same packets in a [directory](scoped-format.md#directory-publication) or [single package](package-format.md). The container has its own framing. A [sequential backup](package-format.md#sequential-backup) requires restoration before editing. |

Reject unknown prefixes and mixed profiles. Never retry another decoder after failure. An ordinary save, copy, merge or password change keeps the original profile. A merge also requires compatible scopes, trusted writers and a verified common base. Opening an existing vault never converts it.

State which components, stores, factors and operations a reader or writer supports. Checking one record verifies only its required path. A complete inspection must visit every reachable version and file. Writers must preserve all retained content or refuse the operation. Check both [fixed encrypted packages](../vectors/compact/README.md) and the [exchange cases](scoped-conformance.md#checking-the-paged-drafts) before claiming interoperability.

## Creating a test vault

Pass `Format::CompactLogin` to `OwnedVault::create_with_format` for a private catalog or `Group::with_format` for a single group. Follow the [same publication and checkpoint procedure](scoped.md#trying-scoped-5) as the other paged profiles. A file and a directory can hold the same objects. Existing constructors retain their defaults. To convert a saved private catalog explicitly, use the [migration procedure](scoped.md#converting-an-owned-vault-to-compactlogin).

## Reading and writing

Use `S(11)` for the current page context and `S(12) || record_id || u32(ordinal)` for history. Use the raw 16-byte record ID. Ordinals start at zero for each record. There is no page compression or framing marker. All other contexts follow the inherited rules.

Enforce the [deterministic CBOR subset](paged-format.md#encoding). Combine the [base schema](../vectors/scoped5/scoped.cddl) and [record supplement](../vectors/compact/records.cddl). Use the entry rules `catalog`, `root`, `current5`, `history5` and `compact-record`. The schema checks structure. Also check the allowed item kinds, identity relationships, ordering, proofs, size limits and required form.

Every record body has seven positions. Its first value distinguishes the three cases. IDs are nonzero 16-byte strings. The two field IDs in a short form must be distinct. Carry the original field order and exact bytes, including an empty or non-UTF-8 password. Enforce the normal 8 MiB record limit on the whole encoded item.

A short form requires all of the following.

- The item kind is `Unclassified` or `Login`.
- The only fields are `UserName` and `Password`, in that order and with that exact spelling.
- This version’s own search data has exactly one username. Its UTF-8 bytes equal the `UserName` field bytes. The codec cannot add a username or change who can see it.
- The field-name history and attachments are empty. The flag for withheld names is false.

Select the form separately for each current, historical and competing version. Only a resolved current version must match its index row's search data and Trash flag. A conflict has an empty search row even when its alternatives contain usernames.

### Simple login

Use this form when the sites, tags and places are empty and the item metadata and both field descriptions equal their complete defaults. The item is unclassified. Both fields use the default text type and have no display protection hint. Encryption still applies to the entire record.

```text
[0, record-id, title, username, password-bytes, username-id, password-id]
```

Restore the search title and sole username, the two field labels and the omitted defaults exactly. Field names alone cannot set a kind, origin or protection flag.

### Login with details

Use this form for every other eligible login. Keep the [full search value](scoped5-format.md#deterministic-representation) and [original metadata and field descriptions](cbor-records.md#record-bytes) including null for each fully default value. Copy the sole search username into the first field on decode.

```text
[1, record-id, search, [metadata, username-info, password-info],
 password-bytes, username-id, password-id]
```

### General record

Use the [complete record body](cbor-records.md#record-bytes) beginning with the record ID byte string when a short form cannot reproduce the record. This includes extra or reversed fields, renamed labels, a second search username, a database item, attachments and withheld names.

After reconstruction, validate the record and its version binding. Recheck the choice of form. Reject any noncanonical alternative, unexpected tag or extra bytes. An edit can change form without rewriting a previous version. The [independent examples](../vectors/compact/examples.json) contain a 107-byte simple login and a 151-byte login with a site, a tag and a protected secret field.

## Page sizing

The wire limit stays at 64 entries per current or history page. The [writer](../crates/scoped/src/scoped/paged/write.rs) balances the cost of a larger changed page against the cost of a longer root. For `n` current rows take the integer square root, halve it rounding up, then clamp to 8 through 64. This is a writer choice. Readers accept every valid layout within the original bounds.

Keep unchanged pages. Divide new or changed spans as evenly as possible under the target and the existing byte budget. Keep 64 tickets per full history page. A smaller target can reduce growth from one edit while adding overhead to a fresh package. A direct file save still rewrites the entire package.

The [independent exchange and restart checks](scoped-conformance.md#checking-the-paged-drafts) exercise both short forms, ordinary records, older readers, merges and exact restores.

## Bounded compression

This separate study is outside the candidate.

`Format::CompactZstd` is a separate [local study build](size-lab.md#reproduce-the-study) with [its own signed prefixes](scoped5-format.md#selecting-a-profile). An ordinary reader refuses the file. Use page contexts `S(13)` and `S(14)` in place of `S(11)` and `S(12)`. Frame each current or history page independently before encryption. Catalogs, roots, version tickets, record bodies and file contents keep their original layout. Search metadata shares a page with other entries. A change in ciphertext length can reveal something about their similarity.

Each encrypted unit contains a one-byte kind, a four-byte big-endian expanded byte count and a nonempty payload. Kind `00` carries exactly that many bytes. Kind `02` carries a strictly smaller [Zstandard frame](https://www.rfc-editor.org/rfc/rfc8878.html#section-3.1.1). The writer tries level 3 and uses `00` if compression fails to shorten the payload. A codec error fails the save.

Require one ordinary frame with a known content size equal to the count, no dictionary ID field, at most an 8 MiB window and no trailing frame or bytes. Reject unknown kinds, zero sizes, mismatched lengths and excess expansion. Compression output can vary. The deterministic CBOR requirement applies to the expanded bytes.

The [bounded codec](../crates/base/src/zstd.rs) uses the pinned static Zstandard 1.5.7 library. It limits the entire frame, expanded value and each codec workspace separately to 8 MiB. The encoder can reserve a slightly larger temporary output buffer using the library's compression bound. An encrypted scoped page must also fit in 8 MiB including its 40-byte nonce and tag. Reserve the five frame bytes when packing current pages so a raw fallback will fit.

Check the address and authenticate the ciphertext before decompression. The [page reader](../crates/scoped/src/scoped/paged/read.rs) checks the expanded size against the remaining row budget plus the page header allowance for current pages. History blocks have a separate 16,386-byte expansion limit. The signed collection uses the same frame rules on a single index, with no page table. These limits bound individual values. The ciphertext, decrypted frame, expanded bytes, workspace and decoded model can coexist. A traversal reuses its decoding workspace and clears it on drop.
