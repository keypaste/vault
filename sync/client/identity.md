# Recovering one encrypted group

Use synthetic data pending independent review. The [host identity adapter](../server/identity.md) requires a fresh sign-in as the original subject and checks signatures from the replacement device and the offline owner kit. The client can then recover without a private key from any previous device.

## What has to survive device loss

- The owner keeps the kit offline, separate from the account and devices. Its 141 printable ASCII bytes contain two independent random secrets, one for Ed25519 approvals and one for opening encrypted grants. The checksum detects copying mistakes.
- A trusted host keeps a recoverable record outside the packet service and releases it only after fresh authentication. Bind the sign-in issuer and subject to the exact owner, vault, group, generation, kit public key, current owner proof key, encrypted grant, enrolled writer set and revision, accepted checkpoint and sequence. Protect the record against substitution and rollback. The checkpoint includes both the encrypted head digest and its writer.
- The sync service handles sessions, public metadata, proofs and encrypted packets. Keep kit bytes, encrypted recovery grants, device secrets and clear content outside that service.

Sign-in gates service access and release of the host record. Someone with copies of the kit, matching grant and encrypted packets can decrypt them offline. Changing devices cannot erase those copies. The host supplies sign-in, protected record storage and an independent recovery channel. A journal saved only on a lost device cannot serve that purpose.

## Set up and prove access

1. Generate a separate content signer and request proof. For a persistent proof, protect a dedicated random 32-byte seed and use `DeviceProof::from_seed`. `DeviceProof::generate` creates an ephemeral key.
2. Call `OwnerKit::generate(scope)` once for this group. Save `export()` offline exactly as returned. Reimport the saved bytes with the independently retained scope and kit public key. Use `wrap_group` to protect the group key and verify `open_group` from the saved envelope before relying on it. The kit and its export clear their secret buffers on drop. The host must protect and clear other copies.
3. Each signer prepares an `Intent` independently of the challenge. Use the reviewed operation and device keys, the host's accepted state, the intended role and the [wire token digest](../server/wire.md). For creation, use generation one, sequence zero, no head and the first device's proof as owner. For rotation approval, use the verified proposed head as `next`.
4. Send `intent.begin()?` through the trusted host. Give each required signer the original challenge JSON bytes and trusted current Unix seconds. Pass the lowercase hex results from `sign_proof`, `sign_owner` or `sign_kit` to the adapter's `finish` under the corresponding names. Signers check every reviewed field and require an unexpired challenge with at most two minutes remaining. The adapter checks provider freshness and consumes the challenge.

## Replace every device

Sign in again and import the offline kit using the recovered host record. Obtain temporary access with `recover` for a fresh proof and writer. Open the saved grant at the exact trusted scope. Verify the published group against the independent checkpoint, writer enrollment and sequence before rotating.

Use `IndexedGroup::rotate_into` with newly authorized writers. Every rotation needs a new encrypted grant for its generation. In the retention callback, durably save and reopen that grant with the same kit. Keep the accepted record and the pending successor separately until the outcome is known. Stage the new packets, authorize only the exact successor with `approve` and follow the [rotating commit and reconciliation procedure](../server/identity.md#replace-a-lost-owner). Advance the host record only after verifying publication. A successful replacement removes previous memberships and retains the original kit authority.
