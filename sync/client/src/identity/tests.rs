use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use vault::scoped::{GroupKey, Id, SigningKey as Writer};

const NOW: u64 = 1_800_000_000;

fn approval() -> Result<(DeviceProof, OwnerKit, Intent)> {
    let scope = GroupKey::generate(Id::random()?, Id::random()?)?.scope();
    let device = DeviceProof::generate()?;
    let kit = OwnerKit::generate(scope)?;
    let intent = Intent {
        op: Operation::Approve,
        scope,
        sequence: 7,
        head: Some([1; 32]),
        owner: Some(DeviceProof::generate()?.public_key()),
        recovery_key: kit.public_key(),
        proof: device.public_key(),
        writer: Writer::generate()?.writer(),
        role: Role::Recovery,
        token_hash: [2; 32],
        next: Some([3; 32]),
    };
    Ok((device, kit, intent))
}

fn challenge(intent: Intent, op: &str, role: &str) -> Value {
    let s = intent.scope;
    json!({
        "id": "ab".repeat(32), "op": op,
        "scope": format!("{}/{}/{}", s.owner.hex(), s.vault.hex(), s.group.hex()),
        "generation": s.generation.to_string(), "sequence": intent.sequence,
        "head": intent.head.map(|key| crypto::hex(&key)),
        "owner": intent.owner.map(|key| crypto::hex(&key)),
        "recoveryKey": crypto::hex(&intent.recovery_key), "proof": crypto::hex(&intent.proof),
        "writer": crypto::hex(&intent.writer), "role": role,
        "tokenHash": crypto::hex(&intent.token_hash),
        "next": intent.next.map(|key| crypto::hex(&key)), "expiresAt": NOW + 120,
    })
}

fn verify(public: [u8; 32], signature: &str, bytes: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(&public).map_err(|_| INVALID)?;
    let signature = Signature::from_bytes(&crypto::unhex(signature)?);
    key.verify_strict(bytes, &signature).map_err(|_| INVALID)
}

#[test]
fn restored_proof_only_signs_transport_requests_in_the_request_domain() -> Result<()> {
    let seed = Zeroizing::new([7; 32]);
    let proof = DeviceProof::from_seed(&seed)?;
    let restored = DeviceProof::from_seed(&seed)?;
    let request = b"vault-request-v1\nPOST\nsynthetic\n";
    verify(
        proof.public_key(),
        &crypto::hex(&restored.sign_request(request)?),
        request,
    )?;
    assert!(DeviceProof::from_seed(&[0; 32]).is_err());
    assert!(proof.sign_request(b"vault-request-v10\nPOST\n").is_err());
    assert!(proof.sign_request(b"[\"vault-identity-v1\"]").is_err());
    Ok(())
}

#[test]
fn exact_begin_fields_signer_roles_and_javascript_signature_order() -> Result<()> {
    use Operation::*;
    use Role::*;
    let (device, kit, base) = approval()?;
    let owner = DeviceProof::generate()?;
    for (op, name, role, label, signers) in [
        (Create, "create", Owner, "owner", [true, false, true]),
        (Enroll, "enroll", Reader, "reader", [true, true, false]),
        (Revoke, "revoke", Writer, "writer", [false, true, false]),
        (Refresh, "refresh", Owner, "owner", [true, false, false]),
        (
            Recover,
            "recover",
            Recovery,
            "recovery",
            [true, false, true],
        ),
        (
            Approve,
            "approve",
            Recovery,
            "recovery",
            [true, false, true],
        ),
        (Cancel, "cancel", Recovery, "recovery", [true, false, false]),
    ] {
        let intent = Intent {
            op,
            role,
            owner: Some(if role == Owner {
                base.proof
            } else {
                owner.public_key()
            }),
            sequence: if op == Create { 0 } else { 7 },
            head: (op != Create).then_some([1; 32]),
            next: (op == Approve).then_some([3; 32]),
            ..base
        };
        let c = challenge(intent, name, label);
        let raw = c.to_string();
        let mut begin = json!({
            "op": name, "scope": c["scope"], "proof": c["proof"], "writer": c["writer"],
        });
        match op {
            Create => begin["recoveryKey"] = c["recoveryKey"].clone(),
            Enroll => begin["role"] = c["role"].clone(),
            Approve => begin["next"] = c["next"].clone(),
            _ => {}
        }
        assert_eq!(intent.begin()?, begin);
        let message = json!([
            "vault-identity-v1",
            c["id"],
            name,
            c["scope"],
            "1",
            c["sequence"],
            c["head"],
            c["owner"],
            c["recoveryKey"],
            c["proof"],
            c["writer"],
            label,
            c["tokenHash"],
            c["next"],
            NOW + 120,
        ])
        .to_string();
        let signatures = [
            (
                device.public_key(),
                device.sign_proof(&intent, raw.as_bytes(), NOW),
            ),
            (
                owner.public_key(),
                owner.sign_owner(&intent, raw.as_bytes(), NOW),
            ),
            (kit.public_key(), kit.sign_kit(&intent, raw.as_bytes(), NOW)),
        ];
        for ((key, signature), required) in signatures.into_iter().zip(signers) {
            assert_eq!(signature.is_ok(), required, "{name}");
            if let Ok(signature) = signature {
                verify(key, &signature, message.as_bytes())?;
            }
        }
        assert!(owner.sign_proof(&intent, raw.as_bytes(), NOW).is_err());
        assert!(device.sign_owner(&intent, raw.as_bytes(), NOW).is_err());
    }
    Ok(())
}

#[test]
fn deny_substitutions_and_expired_or_ambiguous_challenges() -> Result<()> {
    let (device, kit, intent) = approval()?;
    let c = challenge(intent, "approve", "recovery");
    let rejects = |raw: &str| {
        assert!(device.sign_proof(&intent, raw.as_bytes(), NOW).is_err());
        assert!(kit.sign_kit(&intent, raw.as_bytes(), NOW).is_err());
    };
    for (field, value) in [
        ("id", json!("AB".repeat(32))),
        ("op", json!("recover")),
        (
            "scope",
            json!(
                c["scope"]
                    .as_str()
                    .unwrap()
                    .replace(&intent.scope.group.hex(), &"ef".repeat(16))
            ),
        ),
        ("generation", json!("2")),
        ("sequence", json!(8)),
        ("head", json!("04".repeat(32))),
        ("owner", Value::Null),
        ("recoveryKey", json!("05".repeat(32))),
        ("proof", json!("06".repeat(32))),
        ("writer", json!("07".repeat(32))),
        ("role", json!("owner")),
        ("tokenHash", json!("08".repeat(32))),
        ("next", json!("09".repeat(32))),
        ("expiresAt", json!(NOW)),
        ("expiresAt", json!(NOW + 121)),
        ("unknown", json!(false)),
    ] {
        let mut modified = c.clone();
        modified[field] = value;
        rejects(&modified.to_string());
    }
    let raw = c.to_string();
    rejects(&format!("{{\"op\":\"approve\",{}", &raw[1..]));
    rejects(&format!("{raw} null"));
    let absent_owner = Intent {
        owner: None,
        ..intent
    };
    let mut c = challenge(absent_owner, "approve", "recovery");
    kit.sign_kit(&absent_owner, c.to_string().as_bytes(), NOW)?;
    c.as_object_mut().unwrap().remove("owner");
    assert!(
        kit.sign_kit(&absent_owner, c.to_string().as_bytes(), NOW)
            .is_err()
    );
    Ok(())
}

#[test]
fn matching_challenge_and_intent_still_require_the_right_kit_and_group() -> Result<()> {
    let (_, kit, mut intent) = approval()?;
    let other = OwnerKit::generate(intent.scope)?;
    let raw = challenge(intent, "approve", "recovery").to_string();
    assert!(other.sign_kit(&intent, raw.as_bytes(), NOW).is_err());
    intent.scope.group = Id::random()?;
    let raw = challenge(intent, "approve", "recovery").to_string();
    assert!(kit.sign_kit(&intent, raw.as_bytes(), NOW).is_err());
    Ok(())
}

#[test]
fn refuse_invalid_local_bindings_before_requesting_a_challenge() -> Result<()> {
    let (_, _, intent) = approval()?;
    for invalid in [
        Intent {
            writer: intent.proof,
            ..intent
        },
        Intent {
            recovery_key: intent.writer,
            ..intent
        },
        Intent {
            owner: Some(intent.proof),
            ..intent
        },
        Intent {
            owner: Some(intent.recovery_key),
            ..intent
        },
        Intent {
            proof: [0; 32],
            ..intent
        },
        Intent {
            sequence: 0,
            ..intent
        },
        Intent {
            sequence: 1 << 53,
            ..intent
        },
        Intent {
            next: None,
            ..intent
        },
        Intent {
            next: intent.head,
            ..intent
        },
        Intent {
            role: Role::Writer,
            ..intent
        },
        Intent {
            op: Operation::Recover,
            ..intent
        },
    ] {
        assert!(invalid.begin().is_err());
    }
    Ok(())
}

#[test]
fn offline_import_and_exact_grant_survive_loss_of_every_old_device_key() -> Result<()> {
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let scope = key.scope();
    let signer = Writer::generate()?;
    let writer = signer.writer();
    let packet = key.seal_update(&signer, b"synthetic")?;
    let kit = OwnerKit::generate(scope)?;
    let expected = kit.public_key();
    let print = kit.export();
    let mut envelope = kit.wrap_group(&key)?;
    drop((signer, key, kit));

    assert!(print.is_ascii());
    let restored = OwnerKit::import(&print, scope, expected)?;
    let opened = restored.open_group(&envelope, scope)?;
    assert_eq!(
        opened.open_update(&writer, &packet)?.as_slice(),
        b"synthetic"
    );
    assert!(OwnerKit::import(&print, scope, writer).is_err());
    let mut damaged = print.clone();
    damaged[75] = if damaged[75] == b'a' { b'b' } else { b'a' };
    assert!(OwnerKit::import(&damaged, scope, expected).is_err());
    let mut other = scope;
    other.group = Id::random()?;
    assert!(OwnerKit::import(&print, other, expected).is_err());
    assert!(restored.open_group(&envelope, other).is_err());
    let mut next = scope;
    next.generation += 1;
    let still_valid = OwnerKit::import(&print, next, expected)?;
    assert!(still_valid.open_group(&envelope, next).is_err());
    *envelope.last_mut().unwrap() ^= 1;
    assert!(restored.open_group(&envelope, scope).is_err());
    Ok(())
}
