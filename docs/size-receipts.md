# Inclusion receipts for synthetic collections

The [size lab](size-lab.md#signed-collection) measures what it costs to verify one entry away from its collection. The writer signs one root for the ordered collection. A receipt carries that signature and the hashes needed to reconstruct the root from the selected entry. This experiment leaves the vault formats and public API unchanged.

## What the verifier needs

The caller supplies the expected writer’s public key, the entry, its zero-based position, the entry count and the external authenticated data (AAD). The [collection format](size-lab.md#signed-collection) defines the entry and AAD bytes. The signature covers the AAD and the root. The count and position in the proof are unprotected, so the verifier checks them against the caller’s expectations. The caller must bind the count in the AAD and the position in the entry.

The [implementation](../tools/size_lab/proof.rs) hashes each entry once with SHA-256 after prefixing it with byte `00`. An internal node hashes byte `01`, the left hash and the right hash, in that order. The left subtree takes the largest power of two strictly below the number of entries. An unpaired node advances unchanged. These are the [RFC 9162 tree and inclusion rules](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1).

A batch holds 1 to 131,072 entries. One entry is its own root after hashing. Verify that batch directly because [RFC 9942 §5.2](https://www.rfc-editor.org/rfc/rfc9942.html#section-5.2) requires at least one sibling in the receipt. For larger batches the verifier consumes exactly the siblings implied by the position and count, then checks the signature against the reconstructed root.

## Bytes on the wire

The lab accepts one [tagged COSE_Sign1 inclusion receipt](https://www.rfc-editor.org/rfc/rfc9942.html#section-5.2.1) in [deterministic CBOR](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1). In the notation below, `<< >>` encloses CBOR encoded inside a byte string.

```text
18([
  <<{1: -19, 395: 1}>>,
  {396: {-1: [<<[count, index, siblings]>>]}},
  null,
  signature
])
```

The protected map selects [Ed25519](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2) and `RFC9162_SHA256`. The unprotected map carries one inclusion proof. The count and index are unsigned integers. The siblings array holds 1 to 17 byte strings of 32 bytes each, from leaf to root. The signature is a 64-byte string. The verifier rejects extra headers, additional proofs, alternate encodings and trailing bytes.

The payload is detached. The [COSE signature input](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) encodes `["Signature1", <<{1: -19, 395: 1}>>, aad, root]` with byte strings for the AAD and the 32-byte root. Only the receipt carries `null`.

A standalone receipt occupies 124 to 677 bytes. Each sibling adds 34 bytes including its byte-string header. The encoded lengths of the count, index and proof also vary. These totals include the signature and exclude the entry, external context, public key and any enclosing transport. Constructing one receipt reads the other leaf hashes once. Verification needs at most 17 node hashes and one signature check.

## Disclosure and limits

The [privacy considerations](https://www.rfc-editor.org/rfc/rfc9942.html#section-6) matter even with the root detached. The headers identify the algorithms. The proof reveals the collection size and position. Sibling hashes can reveal repeated subtrees or allow guesses about predictable entries. Receipts from the same signed batch share a signature and can be linked.

Successful verification establishes inclusion under the supplied key and context. Writer authorization, freshness, revocation and consistency across batches remain outside this experiment. Use synthetic data only.
