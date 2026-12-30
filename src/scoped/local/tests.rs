use super::*;
use crate::scoped::sign;
use std::cell::Cell;

struct Device {
    reply: Result<usize>,
    value: u8,
    challenge: Cell<Option<[u8; 32]>>,
    calls: Cell<usize>,
}

fn device(reply: Result<usize>) -> Device {
    Device {
        reply,
        value: 0x5a,
        challenge: Cell::default(),
        calls: Cell::default(),
    }
}

impl Hardware for Device {
    fn respond(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.calls.set(self.calls.get() + 1);
        self.challenge.set(Some(*challenge));
        // A constant reply lets the test detect whether the challenge itself is bound.
        Ok(Zeroizing::new(vec![self.value; self.reply?]))
    }
}

#[test]
fn each_nonempty_factor_set_restores_the_exact_generation_and_key() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let mut grant = GroupKey::generate(owner, vault)?;
    grant.scope.generation = 0x1020_3040_5060_7080;
    let token = device(Ok(20));
    let mut previous = None;
    for mask in 1..=7 {
        let factors = Factors {
            password: (mask & PASSWORD != 0).then_some(&b"synthetic"[..]),
            key_file: (mask & KEY_FILE != 0).then_some(&b"\0file\xff"[..]),
            hardware: (mask & HARDWARE != 0).then_some(&token as &dyn Hardware),
        };
        let (personal, bytes) = PersonalKey::create(owner, vault, &factors)?;
        let wrapped = personal.wrap_group(&grant)?;
        drop(personal);
        assert_eq!(bytes.len(), 128);
        assert_eq!(bytes[7], mask);
        let challenge = token.challenge.take();
        if mask & HARDWARE != 0 {
            assert_ne!(challenge, previous);
            assert_eq!(challenge.as_ref(), bytes.last_chunk::<32>());
            previous = challenge;
        } else {
            assert_eq!(challenge, None);
            assert_eq!(bytes.last_chunk::<32>(), Some(&[0; 32]));
        }
        let opened = PersonalKey::unlock(&bytes, owner, vault, &factors)?;
        let restored = opened.open_group(&wrapped, grant.scope())?;
        assert_eq!(token.challenge.take(), challenge);
        assert_eq!(restored.scope(), grant.scope());
        assert!(restored.key.0.as_slice() == grant.key.0.as_slice());
    }
    Ok(())
}

#[test]
fn combined_factors_bind_boundaries_challenge_and_payload() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let token = device(Ok(64));
    let other = Device {
        value: 0x5b,
        ..device(Ok(64))
    };
    let all = Factors {
        password: Some(b"ab"),
        key_file: Some(b"cd"),
        hardware: Some(&token),
    };
    let (_, bytes) = PersonalKey::create(owner, vault, &all)?;
    for wrong in [
        Factors {
            password: Some(b"a"),
            key_file: Some(b"bcd"),
            ..all
        },
        Factors {
            password: Some(b"xy"),
            ..all
        },
        Factors {
            key_file: Some(b"xy"),
            ..all
        },
        Factors {
            hardware: Some(&other),
            ..all
        },
        Factors {
            hardware: None,
            ..all
        },
    ] {
        assert!(PersonalKey::unlock(&bytes, owner, vault, &wrong).is_err());
    }
    for offset in [crypto::HEADER, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        assert!(PersonalKey::unlock(&damaged, owner, vault, &all).is_err());
    }
    let cancelled = device(Err("cancelled"));
    let stopped = Factors {
        hardware: Some(&cancelled),
        ..all
    };
    for offset in [0, 5, 6, 7] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        assert!(PersonalKey::unlock(&damaged, owner, vault, &stopped).is_err());
    }
    assert!(PersonalKey::unlock(&bytes[..bytes.len() - 1], owner, vault, &stopped).is_err());
    let mut previous_writer_format = bytes.clone();
    previous_writer_format[..7].copy_from_slice(b"VLTLW\x01\x01");
    assert!(PersonalKey::unlock(&previous_writer_format, owner, vault, &stopped).is_err());
    assert_eq!(cancelled.challenge.get(), None);
    assert_eq!(
        PersonalKey::unlock(&bytes, owner, vault, &stopped).err(),
        Some("cancelled")
    );
    assert_eq!(
        PersonalKey::create(owner, vault, &stopped).err(),
        Some("cancelled")
    );
    Ok(())
}

#[test]
fn invalid_factors_cannot_silently_drop_a_requirement() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let none = Factors {
        password: None,
        key_file: None,
        hardware: None,
    };
    assert_eq!(
        PersonalKey::create(owner, vault, &none).err(),
        Some(INVALID)
    );
    let token = device(Err("cancelled"));
    let empty = Factors {
        hardware: Some(&token),
        ..Factors::password(b"")
    };
    assert_eq!(
        PersonalKey::create(owner, vault, &empty).err(),
        Some("empty_password")
    );
    let empty = Factors {
        key_file: Some(b""),
        ..Factors::password(b"x")
    };
    assert_eq!(
        PersonalKey::create(owner, vault, &empty).err(),
        Some(INVALID)
    );
    assert_eq!(token.challenge.get(), None);
    for len in [19, 65] {
        let token = device(Ok(len));
        let invalid = Factors {
            hardware: Some(&token),
            ..none
        };
        assert_eq!(
            PersonalKey::create(owner, vault, &invalid).err(),
            Some(INVALID)
        );
    }
    Ok(())
}

#[test]
fn one_device_response_opens_multiple_grants_and_signers() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let token = device(Ok(32));
    let factors = Factors {
        hardware: Some(&token),
        ..Factors::password(b"synthetic\0writer")
    };
    let (personal, bytes) = PersonalKey::create(owner, vault, &factors)?;
    let mut grants = Vec::new();
    for _ in 0..12 {
        let grant = GroupKey::generate(owner, vault)?;
        grants.push((personal.wrap_group(&grant)?, grant));
    }
    let first = SigningKey::generate()?;
    let second = SigningKey::generate()?;
    let signer = personal.wrap_signer(&first)?;
    let other = personal.wrap_signer(&second)?;
    drop(personal);
    assert_eq!(token.calls.replace(0), 1);

    let opened = PersonalKey::unlock(&bytes, owner, vault, &factors)?;
    for (wrapped, grant) in &grants {
        let restored = opened.open_group(wrapped, grant.scope())?;
        assert!(restored.key.0.as_slice() == grant.key.0.as_slice());
    }
    let restored = opened.open_signer(&signer, first.writer())?;
    sign::verify(&first.writer(), b"test", &restored.sign(b"test")?)?;
    assert_eq!(
        opened.open_signer(&other, second.writer())?.writer(),
        second.writer()
    );
    assert!(opened.open_signer(&other, first.writer()).is_err());
    assert!(opened.open_signer(&grants[0].0, first.writer()).is_err());
    assert!(opened.open_group(&signer, grants[0].1.scope()).is_err());
    assert_eq!(token.calls.get(), 1);
    Ok(())
}

#[test]
fn enrollment_and_local_envelopes_require_the_expected_identity() -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let other = Id::random()?;
    let factors = Factors::password(b"synthetic\0writer");
    let (key, bytes) = PersonalKey::create(owner, vault, &factors)?;
    assert!(PersonalKey::unlock(&bytes, other, vault, &factors).is_err());
    assert!(PersonalKey::unlock(&bytes, owner, other, &factors).is_err());
    assert!(PersonalKey::unlock(&bytes, owner, vault, &Factors::password(b"synthetic")).is_err());
    let grant = GroupKey::generate(owner, vault)?;
    let wrapped = key.wrap_group(&grant)?;
    let scope = grant.scope();
    assert_eq!(wrapped.len(), 72);
    assert_ne!(wrapped, key.wrap_group(&grant)?);
    for foreign in [
        GroupKey::generate(other, vault)?,
        GroupKey::generate(owner, other)?,
    ] {
        assert!(key.wrap_group(&foreign).is_err());
        assert!(
            key.open_group(
                &wrapped,
                Scope {
                    group: scope.group,
                    ..foreign.scope()
                }
            )
            .is_err()
        );
    }
    for expected in [
        Scope {
            group: other,
            ..scope
        },
        Scope {
            generation: 2,
            ..scope
        },
    ] {
        assert!(key.open_group(&wrapped, expected).is_err());
    }
    let writer = SigningKey::generate()?;
    let signer = key.wrap_signer(&writer)?;
    assert_eq!(signer.len(), 72);
    let (fresh, _) = PersonalKey::create(owner, vault, &factors)?;
    assert!(fresh.open_group(&wrapped, scope).is_err());
    assert!(fresh.open_signer(&signer, writer.writer()).is_err());
    let mismatched = key.key.seal(
        &key.writer_context(&writer.writer()),
        SigningKey::generate()?.seed(),
    )?;
    assert!(key.open_signer(&mismatched, writer.writer()).is_err());
    Ok(())
}
