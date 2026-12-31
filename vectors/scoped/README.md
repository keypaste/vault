# Scoped vault test vectors

These files contain only invented data. Every password, seed, secret and nonce in the fixed vectors is public. Never use the fixture generators, the simulated hardware response or their values for real vaults. See the [format](../../docs/scoped-format.md) for the byte rules and the [test guide](../../docs/scoped-conformance.md) for the complete checks.

## Private vault

Start with [basic/identity.json](basic/identity.json). The fixture keeps the expected owner, vault, group and root checkpoint next to [the directory](basic/store) for testing. An application must retain trusted state independently. The exact password is the ASCII bytes of `scoped conformance only` without a newline. No key file or hardware is enrolled. There is one generation-1 group, one writer at enrollment revision 1, one live login and two revisions. The first index has no parents.

| Object | Stored bytes | SHA-256 address prefix |
| --- | ---: | --- |
| Catalog | 1,074 | `ec99d93c07db48d6` |
| Group update | 1,613 | `0d372bf3727b5256` |
| Earlier record | 1,426 | `00fd459d1540829f` |
| Current record | 2,062 | `bcaebb3e94499730` |
| Empty file | 41 | `087f05062694dd6b` |
| Sample file | 45 | `5690d51638983772` |

Use the complete 32-byte digest from the filename for checks. The prefixes help locate each object. Record `4ab53bc2d383973ceed02686014f3edd` has prior revision `0622a64e4f7b20fac9e56fb02bade7a5` and current revision `d0ac94e5c0fd35fdf98429bb472a9967`. Both have the title `Café ☕` with U+00E9, tag `demo` and creation time −1. All other search lists are empty. Field order and IDs are unchanged.

| Name | Earlier bytes in hex | Current bytes in hex |
| --- | --- | --- |
| `Token`, protected secret | `00 01 02 ff` | `00 41 ff 0a 42` |
| `Note`, unprotected text | `6c 69 6e 65 20 31 0a e9 9b aa` | Same |
| `empty.bin` | Empty | Same file ticket |
| `sample.bin` | Absent | `00 7f 80 ff 0a` |

### Reproduction

Run the following from the repository root with Python and libsodium configured as in the [test guide](../../docs/scoped-conformance.md). The independent Python reader checks the public sample. It deliberately expects this content. Its `vector DIR` and `write DIR` modes require a path that does not yet exist. The first reproduces the fixed bytes and the second generates fresh keys and IDs.

```sh
python3 -I -B tools/scoped_reference.py check vectors/scoped/basic
python3 -I -B tools/scoped_transfer.py
```

For byte-exact reproduction of `basic`, draw the first `n` bytes of `SHA-256("scoped public fixture v1" || u32(counter))` for each item below. Increment the big-endian counter once per draw, starting from zero. Only this test uses deterministic inputs. The [writer](../../tools/scoped_reference.py) specifies every member including defaults.

| Counters | Draws in order |
| --- | --- |
| 0–2 | Ed25519 seed, personal key and group key, 32 bytes each |
| 3–8 | Owner, vault, group, record, Token and Note IDs, 16 bytes each |
| 9–13, 14–18 | First `empty.bin` then `sample.bin`. Each consumes a file ID (16), version key (32), version ID (16), part nonce (24) and wrapping nonce (24) |
| 19–22, 23–26 | Earlier record then current record. Each consumes a version key (32), version ID (16), part nonce (24) and wrapping nonce (24) |
| 27–32 | Operation ID (16), index nonce (24), personal salt (16), personal nonce (24), signing seed wrapping nonce (24), group key wrapping nonce (24) |

## Device transfer

[transfer.bin](transfer.bin) is a separate, 1,276-byte packet. Its SHA-256 digest is `97eeab96f11c87ac3318cc84f51ac24f00600910ac57bedb3d2a99a755be5017`. The synthetic checkpoint has no backing group index. Its role is to fix the context for both implementations.

Use consecutive byte values in each inclusive hex range below. Generation is `0x0102030405060708`. The context uses the 64 lowercase ASCII hex digits of the checkpoint digest. Derive each public key from its own seed.

| Input | Bytes |
| --- | --- |
| Checkpoint digest | `00–1f` |
| Owner, vault and group IDs | `20–2f`, `30–3f`, `40–4f` |
| X-Wing recipient seed | `50–6f` |
| Checkpoint writer and approver Ed25519 seeds | `70–8f` and `90–af` |
| Expected group key | `b0–cf` |
| Nonce for the sealed group key | `d0–e7` |
| Deterministic X-Wing encapsulation input for this test | `00–3f` |

The [Python check](../../tools/scoped_transfer.py) verifies and opens the committed packet and reproduces all bytes. The [Rust receiver](../../crates/scoped/src/scoped/device/tests.rs) independently checks the scope and recovered group key.

For the reverse direction, pass the example executable to the Python check. It supplies the recipient public key derived from the same public seed. The sender creates a disposable direct group containing the basic sample and rotates it with full history to generation 2. It writes `store`, `transfer.bin`, the separate approval public key in `approver.bin` and `identity.json`. Here the identity contains a group checkpoint in place of a catalog checkpoint. Use the raw group ID in hex as the head filename stem. The recipient must open the committed group using the transferred key, with both parent fields null, and verify the retained sample contents.

## Earlier Rust writer

[6fb3468](6fb3468) was generated by the unmodified `abi_fixture` example built from [the earlier engine](https://github.com/keypaste/vault/commit/6fb34683bd234530ef174bb0d95147579606e79f). That writer used random inputs. Keep these original bytes for compatibility checks. A new invocation produces a different vault.

The ASCII password is `synthetic password` with no newline. Both groups share the catalog and signer. The 112-byte `scope.bin` and `other.bin` are test descriptors containing the raw owner ID, vault ID, selected group ID, catalog digest and public writer key in order. The unique login titles in the two groups are `Demo login` and `Separate login` respectively, each accompanied by two records named `Duplicate`. The field `Password` contains `41 00 42 ff`. The [native probes](../../bindings/c/tests/check.py) edit temporary copies only.

## Transient exchanges

The [exchange driver](../../tools/check_scoped.py) also generates fresh samples to compare readers and writers. For the factor tests, bit 1 selects the basic password, bit 2 selects the bytes `00 ff 4b 45 59 0d 0a` as the key file and bit 4 selects a test double returning the 32 challenge bytes in reverse order. The response is publicly computable and provides no protection. For the multipart test, prepend 1 MiB of `55` bytes followed by 1 MiB of `aa` bytes to `sample.bin`. The expected length is 2,097,157 bytes. The edit check replaces the current Note with the ASCII bytes of `edited by Rust`, keeping the earlier versions and attachment tickets.
