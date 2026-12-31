use super::*;
use crate::scoped::{
    Group, Id, Writers,
    testing::{Memory, keys},
};

fn committed() -> Result<(GroupKey, Checkpoint, Memory, Writers)> {
    let store = Memory::default();
    let (key, writers, publisher) = keys()?;
    let pin = Group::new(key.clone(), writers.clone()).save(&store, &publisher)?;
    Ok((key, pin, store, writers))
}

#[test]
fn receives_the_independent_device_transfer_vector() -> Result<()> {
    fn ascending<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|i| start + i as u8)
    }

    let packet = include_bytes!("../../../../../vectors/scoped/transfer.bin");
    let scope = Scope {
        owner: Id::from_bytes(ascending(0x20))?,
        vault: Id::from_bytes(ascending(0x30))?,
        group: Id::from_bytes(ascending(0x40))?,
        generation: 0x0102_0304_0506_0708,
    };
    let device = DeviceKey::from_seed(&ascending(0x50))?;
    let writer = SigningKey::from_seed(&ascending(0x70))?.writer();
    let approver = SigningKey::from_seed(&ascending(0x90))?.writer();
    let pin = Checkpoint::from_parts(ascending(0x00), writer);
    let received = device.receive(packet, scope, pin, approver)?;
    assert_eq!(received.scope(), scope);
    assert_eq!(**received.key.0, ascending(0xb0));
    Ok(())
}

#[test]
fn restored_device_opens_the_committed_group_with_separate_approval() -> Result<()> {
    let (key, pin, store, writers) = committed()?;
    let approver = SigningKey::generate()?;
    let device = DeviceKey::generate()?;
    let packet = deliver(&key, pin, &device.public_key(), &approver)?;
    let restored = DeviceKey::from_seed(device.seed())?;
    assert_eq!(device.public_key(), restored.public_key());
    let received = restored.receive(&packet, key.scope(), pin, approver.writer())?;
    let opened = Group::open(&store, received, writers, pin)?;
    assert_eq!(opened.checkpoint(), Some(pin));
    assert_eq!(opened.scope(), key.scope());
    Ok(())
}

#[test]
fn recipient_scope_checkpoint_and_approver_are_independently_required() -> Result<()> {
    let (key, pin, _, _) = committed()?;
    let scope = key.scope();
    let approver = SigningKey::generate()?;
    let device = DeviceKey::generate()?;
    let packet = deliver(&key, pin, &device.public_key(), &approver)?;
    let issuer = approver.writer();
    assert!(device.receive(&packet, scope, pin, pin.writer()).is_err());
    let other = DeviceKey::generate()?;
    assert!(other.receive(&packet, scope, pin, issuer).is_err());
    for changed in [
        Scope {
            owner: Id::random()?,
            ..scope
        },
        Scope {
            vault: Id::random()?,
            ..scope
        },
        Scope {
            group: Id::random()?,
            ..scope
        },
        Scope {
            generation: scope.generation + 1,
            ..scope
        },
    ] {
        assert!(device.receive(&packet, changed, pin, issuer).is_err());
    }
    for field in ["head", "writer"] {
        let mut value = serde_json::to_value(pin).unwrap();
        value[field] = serde_json::Value::String(crypto::hex(&issuer));
        let changed = serde_json::from_value(value).unwrap();
        assert!(device.receive(&packet, scope, changed, issuer).is_err());
    }
    Ok(())
}

#[test]
fn reject_other_profiles_lengths_truncation_and_modified_bytes() -> Result<()> {
    let (key, pin, _, _) = committed()?;
    let device = DeviceKey::generate()?;
    let signer = SigningKey::generate()?;
    let packet = deliver(&key, pin, &device.public_key(), &signer)?;
    let receive = |bytes: &[u8]| device.receive(bytes, key.scope(), pin, signer.writer());
    let altered = |offset: usize| {
        let mut bytes = packet.clone();
        bytes[offset] ^= 1;
        bytes
    };
    for offset in [0, 6, 7] {
        assert_eq!(receive(&altered(offset)).err(), Some(UNSUPPORTED));
    }
    for offset in [11, 15, 19] {
        assert_eq!(receive(&altered(offset)).err(), Some(INVALID));
    }
    for len in 0..packet.len() {
        assert!(receive(&packet[..len]).is_err());
    }
    let mut extended = packet.clone();
    extended.push(0);
    assert_eq!(receive(&extended).err(), Some(INVALID));
    let kem = header().len();
    let nonce = kem + CIPHERTEXT;
    for offset in [kem, nonce, nonce + 24, nonce + SEALED - 1, packet.len() - 1] {
        assert_eq!(receive(&altered(offset)).err(), Some(FAILURE));
    }
    Ok(())
}

#[test]
fn valid_signature_cannot_relabel_the_encrypted_key() -> Result<()> {
    let (key, pin, _, _) = committed()?;
    let device = DeviceKey::generate()?;
    let signer = SigningKey::generate()?;
    let mut packet = deliver(&key, pin, &device.public_key(), &signer)?;
    let mut changed = key.scope();
    changed.generation += 1;
    let mut message = context(changed, pin, &device.public_key(), &signer.writer());
    let boundary = packet.len() - SIGNATURE;
    let (unsigned, signature) = packet.split_at_mut(boundary);
    message.extend_from_slice(unsigned);
    signature.copy_from_slice(&signer.sign(&message)?);
    assert_eq!(
        device.receive(&packet, changed, pin, signer.writer()).err(),
        Some(FAILURE)
    );
    Ok(())
}
