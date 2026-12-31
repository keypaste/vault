# CompactLogin test packages

Both files contain public, invented data for the [compact CBOR profile](../../docs/compact-login.md). The fixture generator uses reproducible keys and nonces. Never use them in a vault. The password for both packages is the UTF-8 text `scoped conformance only`, with no terminator or newline.

Each [package](../../docs/package-format.md) contains a private catalog, one group at generation 1, one writer and one login with two signed versions. There is no predecessor. Read the adjacent `identity.json` for the owner, vault and group IDs, the accepted catalog address (`head`) and the writer's public key. These values are lowercase hexadecimal. The file supplies known inputs to this test. A host must protect its accepted checkpoint separately.

| Package | Bytes | SHA-256 |
| --- | ---: | --- |
| [Simple](simple/store.vlt) · [identity](simple/identity.json) | 1,907 | `85abce4c861569c502f34e51e3c95eaff5624f15947f4bd89b1f45880844f4ad` |
| [Detailed with files](detailed-files/store.vlt) · [identity](detailed-files/identity.json) | 2,752 | `7f39ee7d7714056dd380bba983c339f28c79cfd6687940feaa39bef86dd596a6` |

## Expected contents

The title is `Café ☕`. The fields in order are `UserName` and `Password`. The username is `user@example.test`. The binary password is the 23 consecutive bytes from hex `00` through `16`, followed by `ff`. Preserve the original record and field IDs across both versions.

- **Simple** starts with an empty password. The current version has the binary password. Both versions use the simple form with default metadata.
- **Detailed with files** starts with the binary password, item kind `Login`, site `example.test`, tag `test` and a protected `Secret` password field. The current version adds `empty.bin` (zero bytes) and `sample.bin` (hex `00 7f 80 ff 0a`). That change requires the full form. The earlier version still uses the detailed short form.

## Reproduce the check

Run the [paged exchange](../../docs/scoped-conformance.md#checking-the-paged-drafts). Python independently rebuilds both packages and compares every byte. Rust opens each file and edits a fresh directory copy. The new password is hex `00`, the ASCII bytes of `edited by Rust` and hex `ff`. Python verifies the saved versions and file contents. A new Rust process then opens the result. The original packages must stay unchanged.

For plaintext body examples use [examples.json](examples.json) with [records.cddl](records.cddl) and the [base schema](../scoped5/scoped.cddl). These examples exercise encoding independently of the encrypted files.
