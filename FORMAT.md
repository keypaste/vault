# Vault File Format Specification, version 1

**Experimental draft. Use synthetic data only.** This specification is available under the [MIT License](LICENSE).

This draft covers the v1 snapshot only. Independently encrypted groups use the [Scoped version 3 specification](docs/scoped-format.md) and [engine guide](docs/scoped.md).

One file holds a complete snapshot for one audience. With the password, a reader can recover records, retained revisions, attachments, projects and settings offline. The `.vault` extension is optional. Identify the file by its header. A local review receipt is a separate application file and cannot serve as a snapshot.

## Scope

A reader must authenticate the entire file and validate the complete document, including history, before exposing any part of the snapshot. A writer must validate the complete snapshot and use fresh encryption whenever it encodes a document, even if the contents are unchanged. A byte-for-byte backup or recovery preserves the existing ciphertext without encoding a document. Reject unsupported versions, profiles and required features. If authentication, validation, encoding or any other step before publication fails, return no partial result and publish no replacement. After a replacement attempt, report any uncertainty about whether the filesystem applied or persisted the change.

The envelope, document and relationship rules define a valid file. The [editing rules](#portable-edits) apply when an editor offers the corresponding operations. A reader need not implement edits. File paths, command names, error strings and evidence of a person's approval belong to applications.

## Envelope

Count bytes from offset zero. Let `N` be the total file length and `P = N − 64` the plaintext length. Require `65 ≤ N ≤ 8,388,672` and the exact first eight bytes below before allocating the payload or deriving a key. This leaves `1 ≤ P ≤ 8,388,608` bytes for the document. The lower bound applies to the envelope alone.

| Offset | Length | Contents |
|---:|---:|---|
| 0 | 6 | ASCII `VLTEXP`, hex `56 4c 54 45 58 50` |
| 6 | 1 | Version `01` in hex |
| 7 | 1 | Encryption profile `01` in hex |
| 8 | 16 | Salt |
| 24 | 24 | Public nonce |
| 48 | `P` | Ciphertext |
| `48 + P` | 16 | Authentication tag |

The first 48 bytes form the header. There is no length field, compression or trailing section. Treat all remaining bytes as one combined ciphertext and tag. Never ignore an appended suffix.

### Encryption profile 1

The following libsodium operations define the required output bytes for a given password, header and plaintext. Byte ranges include the start and exclude the end.

1. Use the exact password bytes and their length. For a text password, encode as UTF-8 without trimming, normalization, an added byte-order mark or a terminator.
2. On write, generate fresh salt and nonce bytes from a cryptographically secure random source. On read, take both from the header.
3. Derive a 32-byte key with `crypto_pwhash`. Use the password, salt `header[8:24]`, operations limit 2, memory limit 67,108,864 bytes and `crypto_pwhash_ALG_ARGON2ID13` (algorithm 2). These parameters are fixed.
4. Use XChaCha20-Poly1305 in IETF combined mode with the derived key, public nonce `header[24:48]`, no secret nonce and the full 48-byte header as additional authenticated data.
   - **Write** with `crypto_aead_xchacha20poly1305_ietf_encrypt` over exactly `P` plaintext bytes. Append the `P + 16` result bytes to the header.
   - **Read** with `crypto_aead_xchacha20poly1305_ietf_decrypt` over the final `P + 16` bytes. Require authentication and exactly `P` output bytes before parsing.
5. Stop on any operation failure or unexpected output length. Report authentication failure without distinguishing an incorrect password from a damaged tag. Clear the derived key when finished, including on failure.

## Decrypted document

The plaintext is one UTF-8 JSON object of type Vault, without a byte-order mark. The byte limit includes whitespace, escaped characters, base64 text and history. Only JSON whitespace may surround the object. Object member order and insignificant whitespace have no meaning.

This is a minimal valid plaintext. Its fixed ID is for illustration. A writer creating a vault generates its own ID.

```json
{"id":"00000000000000000000000000000000","required":[],"records":[],"projects":[],"blobs":[],"extras":[]}
```

Require each listed property exactly once. Compare property names after decoding JSON escapes. Reject duplicate names at any depth, unknown or missing properties, invalid Unicode including unpaired surrogates, nulls and type mismatches. Do not coerce values. Compare decoded strings exactly, preserving case, whitespace and Unicode normalization.

### Types

| Type | JSON representation |
|---|---|
| ID | String of exactly 32 lowercase hexadecimal digits, `0` through `9` and `a` through `f`. Each pair encodes one byte in order. |
| Name | String containing at least one character outside the Unicode `White_Space` property. Forbid U+0000 through U+001F and U+007F anywhere in the string. |
| Value | Any Unicode string. The empty string is a value. |
| Kind | String equal to `text`, `secret` or `note`. The entire document shares one encryption boundary. |
| Bytes | String containing standard base64 with alphabet `A–Z`, `a–z`, `0–9`, `+`, `/` in that order. Use required `=` padding, zero unused bits and no whitespace. Empty bytes encode as `""`. |
| Time | Unix seconds from 0 through 253402300799 inclusive. Use an unsigned JSON integer matching `0` or `[1-9][0-9]*` in full. Reject signs, fractions and exponents. Ties are allowed. |

Require canonical base64. A decoder can enforce the alphabet, padding and unused-bit rules directly or compare the input with an exact re-encoding of the decoded bytes.

### Objects and limits

`[T] n` means an array of zero through `n` objects of type `T`, per containing object. Each record has exactly one current revision in addition to its history. Version 1 recognizes no required features, so `required` must be `[]`.

| Object | Required properties |
|---|---|
| Vault | `id` ID, `required` empty array, `records` `[Record] 4096`, `projects` `[Project] 4096`, `blobs` `[Blob] 4096`, `extras` `[Extra] 64` |
| Record | `id` ID, `current` Revision, `history` `[Revision] 256`, `extras` `[Extra] 64` |
| Revision | `id` ID, `modified` Time, `title` Name, `fields` `[Field] 256`, `attachments` `[Attachment] 256` |
| Field | `id` ID, `label` Name, `kind` Kind, `value` Value |
| Attachment | `id` ID, `name` Name, `blob` ID |
| Blob | `id` ID, `data` Bytes |
| Project | `id` ID, `title` Name, `bindings` `[Binding] 4096`, `extras` `[Extra] 64` |
| Binding | `stage` Name, `variable` Name, `owner` ID, `field_id` ID, `kind` Kind |
| Extra | `name` Name, `data` Bytes |

### Identities and relationships

Apply constraints within the indicated scope. IDs in separate namespaces may have the same spelling.

| Scope | Required relationships |
|---|---|
| Vault | Record and project IDs together form one set of unique IDs. Blob IDs are unique in a separate set. |
| Record | Revision IDs are unique across `current` and `history`. A field ID always has the same kind across those revisions. Attachment IDs have their own namespace, separate from field IDs. |
| Revision | Field IDs and field labels are each unique. Attachment IDs and attachment names are each unique. |
| Project | Each pair `(stage, variable)` occurs at most once. |
| Each Vault, Record or Project | Extra names are unique within that object's `extras` array. |

Every `Attachment.blob` in every revision must identify exactly one Blob in this vault. Every Blob must be referenced at least once. Several attachments or revisions can share a Blob. A reference from history alone is sufficient. An attachment name is a display label. The file specifies no filesystem path to read or write.

### Project references

A binding records the intended target even when the target is unavailable. A missing record, missing current field or mismatched kind leaves a valid snapshot with a broken binding. Preserve the binding for repair.

Resolve a request for a project ID, stage and variable in the following order. Stop at the first failure and return the indicated outcome without a value.

| Step | On failure |
|---|---|
| Find the project by ID and its binding with that exact stage and variable. | Missing assignment |
| Find the Record whose `id` equals the binding's `owner`. | Missing record |
| Find the Field in that record's `current.fields` whose `id` equals `field_id`. | Missing field |
| Require the field's `kind` to equal the binding's `kind`. | Wrong kind |

On success the binding resolves to that current field, even when its value is empty. Never fall back to another stage, a matching label or an older revision.

## Portable edits

Preserve the vault ID and all unrelated data, including the relative order of array members. Keep projects, bindings and unknown extras even if the editor has no use for them. Preserve each unknown extra's name and opaque bytes. A feature essential to interpretation cannot be carried solely in an optional extra.

Generate each fresh ID from 16 cryptographically random bytes. Do not reuse an identity still present in its scope, retained in history or reserved by a surviving binding. A binding reserves its owner and the field ID within that owner. When continuity is uncertain, require confirmation before reconnecting a reference.

Before changing record content, check the expected vault, record and current revision IDs against the snapshot being edited. Reject a stale target or a missing field or attachment named by the operation. Give the new current revision a fresh ID and set `modified` to the time of the edit. Retain the displaced revision intact in history. If the result exceeds a limit, refuse the write. Any decision to discard retained data must be explicit.

| Operation | Effect |
|---|---|
| Rename a field | Change its label and keep its identity, kind and value. |
| Rotate a value | Change the value and keep the field's identity, kind and label. |
| Replace a field | Give the replacement a fresh identity even if the label stays the same. Existing bindings still point to the old ID. |
| Delete a field | Remove it from the current revision. Keep retained versions and leave existing bindings pointing to the old ID. |
| Change attachment bytes | Store the new bytes under a fresh blob ID. The attachment may keep its ID. Preserve the immutable bytes of every blob still referenced. |

### Whole-record restore

1. Identify the source by historical revision ID within the same vault and record. Identify the destination by current revision ID. Time and position never select a revision.
2. Review both complete revisions and all blob bytes referenced by either. Before applying the restore, recheck the vault and record IDs and compare both revisions and their bytes with the review. Include IDs, modification times, titles, ordered fields and ordered attachments. Match the referenced blobs by ID. Property order, blob table order and unrelated history do not affect this comparison.
3. Refuse a restore without matching review evidence, including when the source disappears or either revision or its referenced bytes change under the same IDs. A newer current revision requires a fresh review. Duplicate revision IDs already invalidate the snapshot.
4. Copy the selected title, fields and attachment references into a fresh current revision. Retain both the selection and the displaced current revision. Preserve unrelated settings and history.

## Implementation boundaries

The Rust engine takes nonempty password bytes from the caller. A password change writes the same logical snapshot with a fresh salt and nonce under the new password. It does not invalidate earlier files or change the format.

The Rust prototype additionally requires the same set of `(field ID, kind)` pairs in the two revisions so a restore cannot silently revive a deleted field. Different field sets across history are valid on disk. It keeps a [local review receipt](README.md#exact-restore-after-restart) separately. Other editors can keep their own evidence or repeat review after a restart.

The file reveals its size, version and profile. A valid old snapshot can be replayed. Anyone with the password can rewrite the file, including its IDs. One snapshot cannot establish continuity across copies or prove that anyone approved a restore. This experiment has had no production security assessment.

## Interoperability examples

The [Shop example](example/Shop.vault) uses the public test password `public-test-only-vault-01`. Its five records include Handover, whose two revisions have equal times. The current attachment contains hex `00 42 0a ff` and the earlier attachment contains `00 41 0a ff`.

The Shop project has five bindings. For `PAYMENTS_KEY`, `dev` and `staging` share a field while `prod` targets another record with the same field label. For `MAIL_FROM`, `dev` resolves to the empty string and `prod` has no assignment.

Use the [interoperability vectors](vectors/README.md) to check acceptance and refusal. For a rewrite with fresh encryption, compare decoded contents and relationships. The encrypted bytes are expected to differ.
