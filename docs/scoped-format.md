# Scoped vault wire format

**Experimental. Use invented data only.** This reference describes the bytes written by the scoped engine. A group head identifies a signed, encrypted index. Its tickets locate encrypted record versions. Each record can carry tickets for separate file versions. A private vault can publish several group heads together in a signed catalog.

## Byte conventions

In the formulas, `||` concatenates bytes without separators, quoted text is ASCII and `\xNN` denotes one byte. `u8`, `u16`, `u32` and `u64` encode unsigned integers of that many bits, big-endian. All lengths count bytes. One MiB is 1,048,576 bytes.

- `H(x)` is the full 32-byte SHA-256 digest of `x`. `hex(x)` writes two lowercase ASCII hex digits per byte, including leading zeros. IDs are 16 bytes each. The all-zero ID is invalid.
- `sign(key, x)` is a detached 64-byte Ed25519 signature over exactly `x`. A writer is the raw 32-byte Ed25519 public key. A signing seed is 32 bytes.
- `seal(key, aad, plain)` uses XChaCha20-Poly1305-IETF with a 32-byte key. It returns a fresh random 24-byte nonce, the ciphertext and the 16-byte tag, in that order. Its output is 40 bytes longer than the plaintext, which ranges from 1 byte through 8 MiB. The caller reconstructs the additional authenticated data `aad` to bind the context to the ciphertext.

The scope identifies one group generation. Owner, vault and group are distinct IDs. Generation starts at 1 and increases on rotation. The 65-byte prefix below uses raw IDs. Its purpose byte separates uses of the same scope.

```text
S(p) = "VLTSCP\x01\x01" || u8(p) || owner || vault || group || u64(generation)
```

Writers emit compact UTF-8 JSON in the member order listed below. Fixed-size byte strings, including IDs, digests, keys, wrapped secrets and signatures, use lowercase hex in JSON. Integers are decimal numbers. Object members have unique names and unknown names are invalid. Only the catalog requires byte-for-byte equality with its re-encoding.

In the tables, `?` marks a nullable member. Writers emit `null` for absence and readers also accept a missing nullable member. Other members are required unless a default is specified. Count limits bound the number of entries a reader must allocate and validate, even when many small entries fit within a byte limit.

## Objects and checkpoints

An object's address is `hex(H(packet))` over the complete stored bytes. Objects are immutable and contain 1 byte through 8 MiB plus 128 bytes. The allowance accommodates framing around a full record. A directory store writes `<address>.object`. Each `<namespace>.head` contains exactly 64 ASCII address bytes with no newline. A `<namespace>.backup` stores a previous head in the same form and shares its objects.

The namespace is the group ID in hex for a direct group, or the vault ID in hex for a private catalog. In the latter case, group checkpoints come from the catalog. A head contains no signing key. The host retains the expected checkpoint independently to detect replacement or replay.

| JSON object | Members in order | Meaning |
| --- | --- | --- |
| Scope | `owner, vault, group, generation` | Three IDs and a positive unsigned 64-bit generation |
| Checkpoint | `head, writer` | Digest of the complete packet and its signing public key |
| Prepared | `namespace, base?, candidate` | Host journal entry with a namespace ID and two checkpoints. The base is absent on first publication |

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

Each search list holds at most 256 terms. Each term and the title permit 0 to 4,096 UTF-8 bytes without NUL. These strings are visible to every reader of the group index. For a record with one current version, its search terms and Trash status must match the index when read.

### Concurrent versions

When `alternatives` is nonempty, `current` followed by `alternatives` lists all competing versions in strictly increasing version ID order. Each keeps its signed ticket. No version has priority. The entry uses an empty title, four empty search lists and a false Trash flag. Reading the record requires an explicit version ID.

A first version has depth zero. An edit or resolution has depth one greater than the greatest depth it replaced. Sort `history` by depth, then by version ID. History depths start at zero and cannot skip a level. The greatest depth among the competing versions, or the sole current version's depth, is one above the last historical depth, or zero with no history.

When present and nonempty, `depths` supplies one number per ticket in the order `history`, `current`, `alternatives`. Otherwise each history ticket's zero-based position gives its depth and every remaining ticket has depth equal to the history length.

## Versions and tickets

Each version has a fresh ID distinct from its object ID and a fresh random 32-byte key. A ticket carries the material needed to locate, authenticate and open that version with the group key. The engine rejects all-zero values when generating personal, group and version keys.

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

- `fields` is an ordered array of up to 256 fields with distinct IDs and distinct labels. `value` is a standard padded Base64 string for arbitrary bytes, including empty input. `protected` and `inferred` are booleans. The version key opens every field.
- A reference contains group and record IDs and optionally a field ID. Only a field of kind `reference` may carry this object. The kind alone does not establish a target. Folder, original folder and project are record IDs distinct from the containing record. A project ID is present exactly for an environment.
- `names` holds up to 4,096 distinct field IDs, including removed fields. Each Names object stores 1 to 256 earlier labels. `former_names` holds up to 256 record names. `retired_ids` holds up to 4,096 reserved field identifiers. Retired identifiers and current field external IDs must all be distinct within the record. A true `names_withheld` signals incomplete history.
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

Generate the salt and nonce randomly. Derive a 32-byte key with libsodium `crypto_pwhash`, using the entire input above as the password, the header salt, Argon2id v1.3 (algorithm 2), operations limit 2 and memory limit 64 MiB. Encrypt the personal key using XChaCha20-Poly1305-IETF with the header nonce and the complete 48-byte header as additional authenticated data. The nonce occurs only once in this packet.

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

The 1,276-byte packet includes a 20-byte header. The receiver reconstructs the context from the expected scope, recipient key, checkpoint and approver. Check the exact header and verify the signature before decapsulation.

The shared store contains group updates and encrypted parts. Keep personal envelopes, local wrappers and private catalogs outside it. Factor bytes, device secrets, enrollment decisions, trusted checkpoints and publication journals belong to the host. A signature identifies the signing key. The host determines its authority and which checkpoint is current.
