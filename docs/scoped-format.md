# Scoped vault format, version 3

**Stable wire format. Use synthetic data with this implementation pending independent security review.** A group has an encrypted search index. The index locates signed, separately encrypted record versions. A record points to individual versions of attached files. A private catalog can publish several group checkpoints together. The [verification guide](scoped-conformance.md) lists the evidence and its limits. The [MIT License](../LICENSE) covers this specification and the [public fixtures](../vectors/scoped/README.md).

## Compatibility

Version 3 names the signed group update already identified by `VLTUPD\x03\x01`. The components have independent identifiers. No extra version field, outer container or filename extension is required.

| Component | Identifier | What an implementation claiming support must handle |
| --- | --- | --- |
| Group | `VLTUPD\x03\x01`, scope prefix `VLTSCP\x01\x01` | Checkpoints, enrollment, index, records, history, conflicting versions and file parts |
| Private vault | `VLTOWN\x01\x01`, personal envelope `VLTLK\x01\x01` | Group format plus catalog, local key wrappers and the stated unlock factors |
| Device transfer | `VLTXFR\x01\x01` | One signed X-Wing transfer bound to one recipient, group generation and checkpoint |
| Directory store | Addressed objects and named head files | The layout and publication rules below |

State the components, read or write support, factor combinations and operations implemented. A reader can load a single version on demand. A claim of complete verification covers every reachable version and attachment. A writer must preserve all retained content and identities, including fields it cannot present, or refuse the write. An implementation with a smaller operational limit must report that limit and leave the source intact.

These rules apply to every implementation of this version. Incompatible changes require a new component identifier. Reject unknown headers, scheme numbers, kinds, required lengths and members. Never fall back to a different profile on a failed check. Older experimental indexes, including version 2 with digest-only parents, require a separate reader. The [v1 snapshot](../FORMAT.md) is a different format. No implicit conversion exists between them. Rust API releases, the native interface and exchange adapters have separate compatibility boundaries.

## Byte conventions

In the formulas, `||` concatenates bytes without separators, quoted text is ASCII and `\xNN` denotes one byte. `u8`, `u16`, `u32` and `u64` encode unsigned integers of that many bits, big-endian. All lengths count bytes. One MiB is 1,048,576 bytes.

- `H(x)` is the full 32-byte SHA-256 digest of `x`. `hex(x)` writes two lowercase ASCII hex digits per byte, including leading zeros. IDs are 16 bytes each. The all-zero ID is invalid.
- `sign(key, x)` is a detached 64-byte [Ed25519 signature](https://doc.libsodium.org/public-key_cryptography/public-key_signatures) over exactly `x`. A writer is the raw 32-byte Ed25519 public key. A signing seed is 32 bytes.
- `seal(key, aad, plain)` uses [XChaCha20-Poly1305-IETF](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction) with a 32-byte key. It returns a fresh random 24-byte nonce, the ciphertext and the 16-byte tag, in that order. Its output is 40 bytes longer than the plaintext, which ranges from 1 byte through 8 MiB. The caller reconstructs the additional authenticated data `aad` to bind the context to the ciphertext.

The scope identifies one group generation. Owner, vault and group are distinct IDs. Generation starts at 1 and increases on rotation. The 65-byte prefix below uses raw IDs. Its purpose byte separates uses of the same scope.

```text
S(p) = "VLTSCP\x01\x01" || u8(p) || owner || vault || group || u64(generation)
```

### JSON encoding

Decode exactly one UTF-8 JSON value with no byte order mark. Every object below is a map with named members. Reject positional arrays in its place, duplicate names after escape decoding, unknown names, invalid UTF-8, unpaired surrogates and trailing data. Kinds are exact strings. Integers use base ten with no fraction, exponent, leading zeroes or negative zero. Parse them without loss in the specified range. Booleans are `true` and `false`. Fixed-size byte strings, including IDs, digests, keys, wrapped secrets and signatures, use lowercase hex in JSON.

Writers use this compact encoding. It also defines the byte count for an index entry.

1. Use the listed member order. Write no whitespace outside strings. Keep array order and multiplicity unless a specific rule below forbids a duplicate.
2. In strings, escape double quote as `\"` and backslash as `\\`. Use `\b`, `\t`, `\n`, `\f` and `\r` for the five corresponding controls. Use lowercase `\u00xx` for all other U+0000 through U+001F controls. Write every other character directly as UTF-8, including `/`.
3. Compare decoded strings exactly, preserving case and Unicode spelling. Text limits count the decoded UTF-8 bytes before JSON escaping.
4. In tables, `?` marks a nullable member. Write `null` for absence. Readers also accept a missing nullable member. Other members are required unless a default is specified. Only omit defaults where the type explicitly says to omit them.

Readers accept alternate valid whitespace, member order and equivalent string escapes except for the private catalog, whose JSON must be byte-for-byte compact. Authenticate the original bytes before interpreting them. Apply all packet, plaintext, count and decoded-value limits independently.

## Objects and checkpoints

An object's address is `hex(H(packet))` over the complete stored bytes. Objects are immutable and contain 1 byte through 8 MiB plus 128 bytes. The allowance accommodates framing around a full record. A directory store writes `<address>.object`. Each `<namespace>.head` contains exactly 64 ASCII address bytes with no newline. A `<namespace>.backup` stores a previous head in the same form and shares its objects.

The namespace is the group ID in hex for a direct group, or the vault ID in hex for a private catalog. In the latter case, group checkpoints come from the catalog. A head contains no signing key. The host retains the expected checkpoint independently to detect replacement or replay.

| JSON object | Members in order | Meaning |
| --- | --- | --- |
| Scope | `owner, vault, group, generation` | Three IDs and a positive unsigned 64-bit generation |
| Checkpoint | `head, writer` | Digest of the complete packet and its signing public key |
| Prepared | `namespace, base?, candidate` | Host journal entry with a namespace ID and two checkpoints. The base is absent on first publication |

### Directory publication

Use a dedicated private directory on a trusted local filesystem. Each object, head and backup is a regular file with one link. Reject links and reparse points. Unix directories exclude group and other access. The Windows host restricts the access control list. Cooperating writers serialize publication, using the directory itself for the Unix lock or the reserved empty file `.vault.lock` on Windows. A lock file and staging files are local coordination data. Never infer contents or freshness from a directory listing.

1. Write immutable objects, verify their complete bytes and make them durable before publishing a reference. Reuse an existing object only when it matches exactly.
2. Retain the accepted checkpoint and journal the intended transition independently. Under the publication lock compare the current head with the expected address, or require absence for a new namespace. Refuse any other state. Under that same lock re-read the candidate object and any predecessor by their expected addresses before changing either pointer.
3. If there is a previous head, atomically replace the backup with that address and flush it before atomically replacing the head. Require completion of the final flush or report an uncertain result. The reference store synchronizes directory changes on Unix and uses write-through moves and readback on Windows.
4. After an uncertain result, confirm the observed head and reopen against the corresponding independently retained checkpoint before advancing trust. A backup is a historical pointer sharing the same objects. Preserve objects reached by backups and merge bases as well as the live head.

The [recovery procedure](scoped.md#surviving-an-interruption) describes host responsibilities. An alternative store can implement the same object and checkpoint semantics without exposing these filenames.

## Group update

The group key is a fresh random 32-byte secret for this generation. The 14-byte header selects signature scheme 1 and a 64-byte signature. Reject other profiles or lengths. The signature covers the hash of the entire sealed body, including nonce and tag.

```text
header    = "VLTUPD\x03\x01" || u16(1) || u32(64)
aad       = S(3) || header
encrypted = seal(group_key, aad, index_json)
packet    = header || encrypted || sign(writer_key, aad || H(encrypted))
```

The packet is at most 8 MiB, including 118 bytes of overhead. Verify its address and signature against the expected checkpoint before opening it. A signed index commits to the approved writers through `authority`. The host supplies an enrollment revision greater than zero and 1 to 4,096 distinct, nonzero writer public keys. Sort the raw keys lexicographically.

```text
authority = H(u64(revision) || key_1 || ... || key_n)
```

| JSON object | Members in order | Meaning |
| --- | --- | --- |
| Index | `previous?, merged?, operation, authority, rows` | Two parent checkpoints, fresh operation ID, enrollment digest and array of entries |
| Entry | `current, search, trashed, history, alternatives, depths` | Record ticket, search terms, Trash flag, two arrays of record tickets and an array of unsigned 16-bit depths |
| Search | `title, sites, usernames, tags, places` | One string followed by four arrays of strings |

`previous` is the checkpoint being replaced, or null for the first publication. A rotation starts a fresh ancestry with both fields null. Publication still compares against the preceding generation's head. `merged` is null except on a merge, which requires both parents. It holds the other branch's distinct checkpoint.

Entries are strictly ordered by record ID. Each entry holds one record ID across all its tickets. Record version IDs are unique throughout the index. The writer omits `trashed` when false and `alternatives` and `depths` when empty. These are also their defaults.

The index allows 16,384 entries. Each entry holds at most 256 tickets across `history` and `alternatives` combined. Rows with alternatives reserve one of these slots for a resolution, leaving at most 255. To bound draft size and reserve room for framing, the sum of each compact encoded entry's length plus one byte must fit in 8 MiB minus 1,024 bytes.

For this sum, decode each entry, apply defaults and re-encode it compactly. Omit false `trashed`, empty `alternatives` and empty `depths`. Charge a nonempty `depths` array even when it repeats the implicit order. The budget is 8,387,584 bytes. A row with a 608-byte record ticket, empty search terms, empty history and all omitted defaults costs 704 bytes including its extra byte. Changing only the indexed title to `é` costs two more bytes. The spelling `e` followed by U+0301 costs three. The separate packet limit measures the actual bytes on disk. Capacity depends on both limits.

Each search list holds at most 256 terms. Each term and the title permit 0 to 4,096 UTF-8 bytes without NUL. These strings are visible to every reader of the group index. Only the sole current ticket of a resolved record must match the indexed search terms and Trash status when read. Historical versions may have different values. A non-null `metadata.trash`, including `{}`, means the record is in Trash.

### Concurrent versions

When `alternatives` is nonempty, `current` followed by `alternatives` lists all competing versions in strictly increasing version ID order. Each keeps its signed ticket. No version has priority. The entry uses an empty title, four empty search lists and a false Trash flag. Reading the record requires an explicit version ID.

A first version has depth zero. An edit or resolution has depth one greater than the greatest depth it replaced. Sort `history` by depth, then by version ID. History depths start at zero and cannot skip a level. The greatest depth among the competing versions, or the sole current version's depth, is one above the last historical depth, or zero with no history.

When present and nonempty, `depths` supplies one number per ticket in the order `history`, `current`, `alternatives`. Otherwise each history ticket's zero-based position gives its depth and every remaining ticket has depth equal to the history length.

## Versions and tickets

Each version has a fresh ID distinct from its object ID and a fresh random 32-byte key. A ticket carries the material needed to locate, authenticate and open that version with the group key. Personal, group and version keys must be nonzero both on generation and after unwrapping.

| JSON object | Members in order | Meaning |
| --- | --- | --- |
| Ticket | `descriptor, wrapped, proof` | Version descriptor, 72-byte sealed version key and authorship proof |
| Descriptor | `kind, id, version, length, parts` | Kind string, object ID, version ID, original plaintext length and ordered array of part digests |
| Proof | `ed25519-v1` | Single member whose value is an object with `writer, signature` in that order |

Kind `record` has binary code 1 and a single part of 1 byte through 8 MiB. Kind `file` has code 2 and holds 0 through 64 MiB of raw bytes. Split a nonempty file into consecutive 1 MiB parts, with a possibly shorter final part. An empty file has length zero and one part containing the single byte `\x00`. Verify and discard that byte on read. The 64-part limit bounds both the ticket and the buffer for a complete file.

For a descriptor with `n` parts, number them from zero. Store each sealed part as a separate object. The binding uses the raw part digests in order, with no count or text encoding. The proof includes both scope prefixes shown here.

```text
D(p)      = S(p) || u8(kind_code) || id || version || u64(length)
part_i    = seal(version_key, D(1) || u32(i) || u32(n), plain_i)
digest_i  = H(part_i)
binding   = D(2) || digest_0 || ... || digest_(n-1)
wrapped   = seal(group_key, binding, version_key)
message   = S(5) || "ed25519-v1" || writer || binding || wrapped
signature = sign(writer_key, message)
```

The update signer and a version's writer may differ. Verify the version proof and writer enrollment when reading that version. Check each part's expected length, digest and tag before releasing the complete plaintext. Opening the index alone leaves these checks outstanding.

## Record plaintext

Each record version encodes one JSON object. Its `id` must match the ticket. Its version ID lives in the ticket. The 8 MiB limit includes JSON escaping, Base64 expansion and all embedded file tickets. File contents have their own objects.

| JSON object | Members in order |
| --- | --- |
| Record | `id, search, metadata, fields, names, names_withheld, files` |
| Field | `id, label, value, info` |
| Field info | `kind, protected, inferred, origin?, reference?, external_id?` |
| Reference | `group, record, field?` |
| Origin | `supplier, supplied_at` |
| Names | `id, labels` |
| Attachment | `name, ticket` |
| Metadata | `kind, creator?, folder?, created_at?, modified_at?, expires_at?, trash?, project?, external_id?, former_names, retired_ids` |
| Trash | `deleted_at?, original_folder?` |

Writers include all these members. Readers default missing `names` and `files` to empty arrays and `names_withheld` to false. Missing `metadata` or field `info` takes the first kind listed below, false flags, null optional members and empty lists. When these objects are present their non-nullable members are required.

| Kind | Exact string values |
| --- | --- |
| Record | `unclassified`, `login`, `api_key`, `database`, `server`, `secure_note`, `card`, `identity`, `ssh_key`, `wifi`, `project`, `folder`, `trash_folder`, `project_definition`, `environment` |
| Field | `text`, `secret`, `url`, `email`, `date`, `note`, `otp`, `checkbox`, `file`, `passkey`, `private_key`, `certificate`, `reference` |

Labels, attachment names, supplier strings, external IDs, former names and retired IDs are strings of 1 to 4,096 UTF-8 bytes without NUL. All times are signed 64-bit Unix seconds. `creator` and `origin` are Origin objects containing claims by the writer.

- `fields` is an ordered array of up to 256 fields with distinct IDs and distinct labels. `value` is a standard Base64 string using `A–Z`, `a–z`, `0–9`, `+` and `/` with required `=` padding, zero unused bits and no whitespace. Empty input encodes as the empty string. `protected` and `inferred` are booleans. The version key opens every field.
- A reference contains group and record IDs and optionally a field ID. Only a field of kind `reference` may carry this object. The kind alone does not establish a target. Folder, original folder and project are record IDs distinct from the containing record. A project ID is present exactly for an environment.
- `names` holds up to 4,096 distinct field IDs, including removed fields. Each Names object stores 1 to 256 earlier labels. `former_names` holds up to 256 record names. `retired_ids` holds up to 4,096 reserved field identifiers. Retired identifiers and current field external IDs must all be distinct within the record. A true `names_withheld` signals incomplete history. The record’s own `metadata.external_id` belongs to a separate namespace.
- `files` holds up to 256 attachments with distinct display names and distinct file IDs. Each ticket has kind `file`.

## Local keys

The personal envelope is exactly 128 bytes. It protects a fresh random 32-byte personal key for distinct owner and vault IDs. The final prefix byte is a nonzero mask combining `0x01` for password, `0x02` for key file and `0x04` for hardware. Reject any other bits or a mismatch with the supplied factors.

```text
prefix    = "VLTLK\x01\x01" || u8(mask)
header    = prefix || salt_16 || nonce_24
slot(t,v) = u8(t) || u32(length(v)) || v
input     = prefix || owner || vault || challenge_32
            || slot(1,password) || slot(2,key_file) || slot(4,response)
packet    = header || ciphertext_32 || tag_16 || challenge_32
```

All three slots appear even when absent, with zero length and no value for an absent factor. Password and key file are exact byte sequences of 1 byte through 8 MiB each. With hardware, use a fresh random 32-byte challenge and a repeatable secret response of 20 to 64 bytes. Otherwise the challenge is 32 zero bytes.

Generate the salt and nonce randomly. Derive a 32-byte key with [libsodium password hashing](https://doc.libsodium.org/password_hashing/default_phf) `crypto_pwhash`, using the entire input above as the password, the header salt, Argon2id v1.3 (algorithm 2), operations limit 2 and memory limit 64 MiB. Encrypt the personal key using XChaCha20-Poly1305-IETF with the header nonce and the complete 48-byte header as additional authenticated data. The nonce occurs only once in this packet.

Every local wrapper is `seal(personal_key, aad, secret)`, exactly 72 bytes. Verify that each recovered seed gives the expected public key.

| Secret | Additional authenticated data, concatenated left to right |
| --- | --- |
| Group key | `S(4)` |
| Ed25519 signing seed | `"VLTLSG\x01\x01"`, owner, vault, 32-byte writer |
| X-Wing receiving seed | `"VLTLDK\x01\x01"`, owner, vault, 1,216-byte recipient public key |

## Private catalog

```text
message = "VLTOWN\x01\x01" || catalog_json
packet  = message || sign(writer_key, message)
```

The packet is at most 8 MiB with 72 bytes of overhead. Its JSON is visible to the private storage provider. It exposes identifiers, generations, checkpoints and group count. The personal key, signing seed and group keys remain individually wrapped.

| JSON object | Members in order | Meaning |
| --- | --- | --- |
| Catalog | `owner, vault, personal, signer, grants` | Two IDs, 128-byte personal envelope, 72-byte signing seed wrapper and array of grants |
| Grant | `scope, checkpoint, wrapped` | Group scope, group update checkpoint and 72-byte group key wrapper |

There are 1 to 4,096 grants, strictly ordered by group ID. Each scope matches the catalog owner and vault. Each checkpoint names the root writer, the sole enrolled writer at revision 1 for these groups. Verify the complete packet against the trusted root checkpoint and require the catalog JSON to match its compact re-encoding exactly.

## Device transfer

This profile transfers one group key to one X-Wing recipient. The recipient public key is 1,216 bytes. The receiving seed, secret key and shared secret are each 32 bytes. Encapsulation yields a 1,120-byte ciphertext and the shared secret, which directly keys the seal. The context uses the checkpoint address as **64 ASCII hex bytes**. Both public signing keys are raw bytes.

```text
context = S(6) || recipient_public || hex(checkpoint.head) || checkpoint.writer || approver
header  = "VLTXFR\x01\x01" || u32(1120) || u32(72) || u32(64)
aad     = context || header || encapsulation
sealed  = seal(shared_secret, aad, group_key)
packet  = header || encapsulation || sealed || sign(approver_key, aad || sealed)
```

The 1,276-byte packet includes a 20-byte header. Use the [libsodium X-Wing](https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation) `crypto_kem_xwing` interface represented by the [fixed transfer](../vectors/scoped/README.md#device-transfer). A future incompatible encapsulation requires a different profile. The receiver reconstructs the context from the expected scope, recipient key, checkpoint and approver. Check the exact header and verify the signature before decapsulation.

## Validation and preservation

A signature authenticates its specified message. Before relying on it, check the signing key against independently approved keys for that role. A host must establish the expected scope, enrollment and checkpoint through trusted state. A reader must distinguish the following operations.

| Operation | Required checks |
| --- | --- |
| Open a private catalog | Compare the current root to the trusted checkpoint, verify packet address and signature, enforce canonical encoding and validate every grant. At this stage the envelope and wrappers are fixed-size byte strings. Check the factor prefix, mask, challenge and requested keys on unlock. |
| Open a group | Verify the pinned address, enrolled signer, signature, scope and authenticated encryption. Check the enrollment digest, parent shape, row ordering, version IDs, ticket layouts, depths, search terms and limits. |
| Read a record | Verify its ticket proof and enrollment, unwrap the key, verify the part, decode and validate the record, its identity and any applicable index match. Embedded file tickets require structural validation. |
| Read an attachment | Verify its ticket proof and enrollment, unwrap the file key and verify every part and total length, including the empty-file rule. Release the complete file only after these checks. |
| Inspect the complete saved contents | Cover all groups in scope and every current, competing, trashed and historical record and its attachment versions. Require equal decoded tickets for every use of a file version ID within a record. Report incomplete verification if any check fails. Checking link targets, proving ancestry, validating a separate backup and inspecting unreachable objects are separate operations. |

A reader can defer verification of content it has not requested. It must report which checks succeeded. A historical view opens the exact historical checkpoint without treating it as current. Recheck the live head before using a version as current or publishing edits. A broken link, unavailable group or conflict cannot silently select a replacement.

### Edits and rotation

An ordinary edit changes a saved record as follows.

- Preserve object IDs for edits and renames. Replacing an existing file’s bytes keeps its file ID and display name and creates a new version. Removing a field or file and adding a different one requires a fresh ID. Preserve the complete signed ticket for each retained version, including its part digests, wrapper and proof.
- Preserve the record creator. Retain the previous label by field ID when renaming or removing a field. Clearing or changing a field’s external ID, including removing the field, reserves the old ID in `retired_ids`. Never reassign it. When `names_withheld` is true, refuse new external field ID assignments. An explicit literal replacement clears the previous origin and reference, even if the bytes are identical. Editing only other metadata preserves the existing origin.
- Add a signed version and move superseded versions to history. Moving a record to Trash is an edit. Refuse over-limit saves without silently trimming history.

A restore creates a new version against the reviewed current and historical IDs. Keep the selected contents and attachments. Carry forward known field spellings and any indication of withheld names. Refuse the restore if any active or retired external field ID in the current version is missing or bound differently in the selected version. With incomplete current name history, also refuse any additional active external field ID.

A new generation uses a fresh key and starts a new index ancestry. Reissue retained versions with new keys, version IDs and proofs. Keep the record, field and file identities. Reissue each shared file version once per record. The new signature identifies the renewing writer.

| Rotation scope | Contents of the new generation |
| --- | --- |
| All | Keep all revisions, files, Trash, name history and conflicting versions. Preserve depths and reorder ties by new version IDs. |
| Current | Require resolved rows. Keep live versions with all current files. Omit trashed records, `trash_folder` records and historical versions. |
| Selected | Apply the current rules and include explicitly selected historical revisions for live records in their existing history order. Each prior revision includes only the requested pairs of file ID and file version ID. Build a new linear history ending at the live revision. |

Current and selected rotation clear `names`, `metadata.former_names` and `metadata.retired_ids` in each copied revision. Set `names_withheld` if it was already true or any of these lists had entries. Refuse duplicate or unavailable selections. Never infer approval from a matching label or date.

### Saved-copy merge

A merge requires separately trusted base and tip checkpoints in the same scope and enrollment. Verify the base and a signed path to it from each tip. A missing side branch is tolerable if another verified path reaches the base. An invalid packet on a traversed path is an error. A portable copy of current contents alone need not retain the ancestry necessary for a later merge.

1. Match rows by record ID and versions by version ID. Both sides must retain the base rows and versions. For a repeated version require equal decoded tickets and depth. A historical base version cannot become a tip. When two sides expose index metadata for the same sole tip it must agree.
2. For each ordered pair of left and right, and for each side against the base, find the greatest depth of a historical version on that side absent from the other history. If such a version exists, the side must have a tip absent from the other version set with strictly greater depth. This prevents assigning new ancestors to a known tip.
3. Retain the union of versions. Preserve an entry added by just one side, including any explicit depths. When combining a row found on both sides, recompute the depth array and omit it if it equals the implicit order. Any version in either history remains historical. The remaining versions are the competing tips. Apply the ordering, search, depth and capacity rules above. Verify all retained contents before publishing. Record both parent checkpoints for a changed merge result. No timestamp selects a winner.
4. Before accepting a join of different group checkpoints, reserve index space for one resolution per conflict. For each conflicting row, compare its charge with the charges for every possible choice. For each choice move all tips to history, compute the new depth, omit implicit depths, use the chosen version's search and Trash status and size the new ticket with a record length of 8,388,608. Sum the largest charge per row, including unchanged rows at their normal cost. Refuse a merge beyond the row budget. This check applies to the merge operation. It does not change the validity of a stored index.
5. Resolution names the complete reviewed list in version ID order and one choice. Start with the chosen revision. Keep known previous field spellings, former record names and any indication of withheld names from all tips. Reserve external field IDs omitted by the choice. A name bound to different field IDs or both bound and retired across tips needs explicit retirement, even if the chosen version omits it. Preserve a name already retired on the chosen version without a second retirement. Require exactly the needed retirement list with no duplicates. Retain all tips in history and sign the resolution as a new version.

The base and both private replicas must share one owner, vault ID and root writer. They must preserve the exact personal envelope, signing seed wrapper and each base grant's scope and group key wrapper. Only the group's checkpoint changes in an ordinary save. Merge newly added groups by ID at generation 1. For an addition with the same ID on both sides, require identical grants or a separate common base. Publish all accepted changes through one catalog. The [engine guide](scoped.md#combining-saved-copies) gives operational bounds.

## Trust boundary

The shared store contains group updates and encrypted parts. Keep personal envelopes, local wrappers and private catalogs outside it. Factor bytes, device secrets, enrollment decisions, trusted checkpoints and publication journals belong to the host. A signature identifies the signing key. The host determines its authority and which checkpoint is current.
