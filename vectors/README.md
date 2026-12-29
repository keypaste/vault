# Version 1 interoperability vectors

These synthetic files use [profile 1](../FORMAT.md) with the public password `public-test-only-vault-01` in ASCII, with no terminator or newline. Fixed salts and nonces apply only to these tests. Ordinary writes need fresh random bytes.

## Exact input

Use this line as 434 UTF-8 bytes with no byte-order mark or final newline. The last letter of `Café` is `c3 a9` in hex.

```json
{"blobs":[{"data":"AP8=","id":"44444444444444444444444444444444"}],"extras":[],"id":"00000000000000000000000000000000","projects":[],"records":[{"current":{"attachments":[{"blob":"44444444444444444444444444444444","id":"33333333333333333333333333333333","name":"a.bin"}],"fields":[],"id":"22222222222222222222222222222222","modified":0,"title":"Café"},"extras":[],"history":[],"id":"11111111111111111111111111111111"}],"required":[]}
```

## Reproduction and expected results

Start each row from the exact input above. Apply the indicated byte change before encryption. After the eight-byte prefix `56 4c 54 45 58 50 01 01`, fill each range with consecutive hex bytes including both endpoints. Authenticate all 48 header bytes. Compare the entire output with the file in that row.

| File | Salt | Nonce | Change | Expected result |
|---|---|---|---|---|
| [valid.vault](valid.vault) | `00–0f` | `10–27` | None | Accept the exact document. Resolve `a.bin` to bytes `00 ff`. |
| [duplicate.vault](duplicate.vault) | `28–37` | `38–4f` | Insert `"titl\u0065":"x",` immediately before `"title"` | Reject the repeated key after decoding the escape. |
| [missing-blob.vault](missing-blob.vault) | `50–5f` | `60–77` | Empty the `blobs` array, leaving `[]` | Reject the attachment with no matching blob. |
| [required.vault](required.vault) | `78–87` | `88–9f` | Replace `"required":[]` with `"required":["future"]` | Refuse the unknown required feature. |

The 498 bytes of `valid.vault` have SHA-256 `0ab6b675834994799f65ce9d6664e93cdf3350824c6e14d6aae25ee5109dd9d4`. The final 16 bytes are the tag `0cd9e474d4199a0eae1693efbec4a415`.

All four files above must authenticate. For [damaged.vault](damaged.vault), copy `valid.vault` and change only the last byte from `15` to `14` in hex. Authentication must fail before decoding. A wrong password on `valid.vault` must give the same failure. No refusal returns a partial document.
