# Single-writer collection experiment

**Synthetic data only.** This is a [standalone Rust example](../tools/size_lab/driver.rs). The [size study](size-lab.md#signed-collection) compares it with the full vault on the same login values and IDs. The library cannot open these files. No step converts a user's vault.

## Trust and scope

One password opens one group's secret **and** its writer seed. Keep a trusted checkpoint with the group ID, writer public key, sequence number and 32-byte snapshot digest outside the file. Opening an older valid file with the matching older checkpoint is possible. A caller who loses track of the latest checkpoint cannot establish freshness from this file alone.

Every version still has a distinct key. Anyone with the group secret and the index can derive the keys for the whole group. There is no separate reader role, independent device enrollment, author history, password rotation, recovery secret, access revocation or concurrent merge in this example. The only edit appends a new password to a login. The title, username and field IDs remain stable over all versions. Selection by title requires exactly one match.

A reader loads the entire file, authenticates and expands the index, and checks a signed tree over all version ciphertexts. A lookup decrypts the requested password. Damage to one ciphertext prevents verification of the whole snapshot. A save signs the new ordered set, stages it under a fresh name, checks all versions from disk, publishes without replacement and compares the published bytes. The previous snapshot stays on disk. Keep its checkpoint until the next file and checkpoint have both been accepted.

## File layout

Use [Scoped byte conventions](scoped-format.md#byte-conventions) for unsigned big-endian integers, IDs, SHA-256 `H`, XChaCha20-Poly1305 and Ed25519. All offsets are zero-based. `seal(key, aad, value)` stores a fresh 24-byte nonce followed by ciphertext and a 16-byte authentication tag.

| Offset | Size in bytes | Field |
| ---: | ---: | --- |
| 0 | 128 | Password envelope |
| 128 | 16 | Nonzero group ID |
| 144 | 8 | Sequence, starting at 1 |
| 152 | 32 | Previous snapshot digest, all zeros exactly at sequence 1 |
| 184 | 4 | Total number of versions |
| 188 | 4 | Sealed index size `s` |
| 192 | 64 | Signature for the root |
| 256 | `s` | Sealed index |
| `256 + s` | Variable | Sealed passwords in index order with no gaps or trailer |

The [envelope](../tools/size_lab/keys.rs) starts with `VLTSET\x01\x01` for plain CBOR or `VLTSET\x01\x02` for the [framed index](compact-login.md#bounded-compression). Both index layouts are encrypted. Only a study build with Zstandard accepts the second prefix. Generate a fresh 16-byte salt and 24-byte nonce. Derive a 32-byte key using the password bytes and salt with Argon2id v1.3, 64 MiB, two passes and one lane. Authenticate these 48 header bytes as associated data. Encrypt the concatenation of an independent random 32-byte group secret and 32-byte signing seed, storing the ciphertext and tag immediately after the header.

## Index and payloads

[HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) extracts a pseudorandom key from the group secret using the 16-byte group ID as the salt. Below, `expand(info)` uses that key and returns 32 bytes. Seal the index using `expand("VLTLIDX1")` and the complete 192-byte file header as associated data. Authenticate before expanding.

The [index codec](../tools/size_lab/index.rs) accepts one deterministic CBOR array of rows. Each row is a six-element array. Text terms are UTF-8 with no NUL, IDs are nonzero 16-byte strings and lengths are unsigned integers.

```text
[record-id, username-field-id, password-field-id, title, username,
 [[version-id, sealed-length], ...]]
```

Sort rows by strictly increasing binary record ID. Enforce unique IDs across records, fields and versions. Each list runs from oldest to current. The zero-based ordinal starts over in each row. The global position starts at zero and continues across rows. A change in global position leaves the version context unchanged.

```text
context = H("VLTLVER1" || group-id || record-id || username-field-id
            || password-field-id || version-id || u32(ordinal)
            || u16(len(title)) || title || u16(len(username)) || username)
sealed-password = seal(expand(context), context, password)
entry = u32(position) || context || H(sealed-password)
```

Bound the [file](../tools/size_lab/collection.rs) at 32 MiB, the unsealed frame and expanded index at 8 MiB each, and each term or password at 4,096 bytes. Passwords must be nonempty. Require 1 through 4,096 records, 1 through 65,536 versions per record and at most 131,072 versions in total. Require exact counts and complete consumption of every field, including the concatenated payload.

## Verifying the snapshot

Compute the ordered tree over the entries above. Use the [receipt rules and signature input](size-receipts.md#bytes-on-the-wire) with the following associated data. The signature alone is stored at offset 192. A separate proof can be generated for a selected entry in a collection with two or more entries.

```text
aad = "VLTLSET1" || H(password-envelope) || header[128..192] || H(sealed-index)
snapshot-digest = H(aad || signature)
```

The header slice excludes offset 192. Verify the group, derived writer, sequence and snapshot digest against the trusted checkpoint and verify the signature over the reconstructed tree root. An append increments the sequence by one and uses the prior checkpoint digest as its parent. Verifying a single snapshot cannot check a missing chain of predecessors. The [retention check](../tools/metrics/growth.py) checks each parent against the previous accepted digest.

The [independent Python reader](../tools/size_lab/check.py) reconstructs the expected index from synthetic input, uses Python HMAC for key derivation, recomputes the tree from the leaves up and verifies the receipt bytes. The two programs share libsodium primitives. This is an interoperability check within a restricted profile. It provides no independent security audit.
