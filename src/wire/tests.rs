use super::*;
use crate::contract::{MAX_UNLOCK_BOX, MAX_UNLOCK_HEADER};
use crate::crypto::{Cost, opening_public, random};
use crate::testing::hex;

fn numbers() -> Key {
    let bytes: Vec<u8> = (0..32).collect();
    Key::from_slice(&bytes).unwrap()
}

fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at] ^= 1;
    changed
}

fn error<T>(result: Result<T>) -> Option<Error> {
    result.err()
}

#[test]
fn padding_has_one_form_for_each_length() {
    for (length, size) in [
        (0, 256),
        (252, 256),
        (253, 512),
        (16_380, 16_384),
        (16_381, 20_480),
        (20_476, 20_480),
        (20_477, 24_576),
    ] {
        let plain = vec![7; length];
        let padded = pad(&plain).unwrap();
        assert_eq!(padded.bytes().len(), size);
        assert_eq!(unpad(padded.bytes()).unwrap(), plain);
    }
    let padded = pad(b"ab").unwrap();
    for at in [0, 1, 2, 6, 255] {
        assert_eq!(error(unpad(&flipped(padded.bytes(), at))), Some(DAMAGED));
    }
    let longer = [padded.bytes(), &[0; 256]].concat();
    for wrong in [
        &[] as &[u8],
        &[0; 3],
        &padded.bytes()[..255],
        &longer,
        &[255; 256],
    ] {
        assert_eq!(error(unpad(wrong)), Some(DAMAGED));
    }
}

#[test]
fn a_lock_of_the_model_opens() {
    let locked = hex(
        "c4c67735ef87eb724add8082ddbed5b91bcc81f8469f8ab008450255118676274041424344454647\
         48494a4b4c4d4e4f50515253545556573e0d300cf688e5501804f5b7a60cd05b638f3c55c1702f83\
         27dd51483abc30877a67ff9af3851f1efcf618c7feec8cbcf5779443c00d0adf482a04b7a70c9388\
         f0c5c9ef7b68f14d2ba8b78b50a02a3b5c34bf1b258159cf71ae152de2ee62ef7f6fb0363ac78e97\
         114ec860b5be625093e6326f9f6fb03e33e19f65b891a3a1f230b396f5312d40176dbd25d15e171e\
         a8e6c067bb235015f49df3002f0fe6af68b696258410d0ed39e7f5e4fbbee778e4c316935d6a3d1e\
         1cee67c1dd520d34d895518ebe5a17896ad950f88d51511c41dc24a011da32411ce4e70df4cf96a0\
         00e6603294cfbeff5668eee02b63a318226ba845592b9d5b9410708cbd9f1e577dc54078d5c5d2e7\
         d0e10a795e93f24e",
    );
    let plain = unlock(&numbers(), LockLabel::Current, b"context", &locked).unwrap();
    assert_eq!(unpad(plain.bytes()).unwrap(), b"synthetic");
}

#[test]
fn a_lock_refuses_every_change() {
    let (key, context) = (Key::random(), b"context");
    let locked = lock(&key, LockLabel::Current, context, b"synthetic").unwrap();
    let open = |locked: &[u8]| unlock(&key, LockLabel::Current, context, locked);
    assert_eq!(open(&locked).unwrap().bytes(), b"synthetic");
    for at in 0..locked.len() {
        let expected = if at < MARK + NONCE {
            Error::DidNotOpen
        } else {
            DAMAGED
        };
        assert_eq!(error(open(&flipped(&locked, at))), Some(expected), "{at}");
        let shorter = error(open(&locked[..at])).unwrap();
        assert_eq!(shorter, DAMAGED, "{at}");
    }
    let wrong = [
        unlock(&Key::random(), LockLabel::Current, context, &locked),
        unlock(&key, LockLabel::History, context, &locked),
        unlock(&key, LockLabel::Current, b"contexT", &locked),
    ];
    for result in wrong {
        assert_eq!(error(result), Some(Error::DidNotOpen));
    }
    assert_eq!(error(open(&vec![0; MAX_BLOCK + 1])), Some(DAMAGED));
}

#[test]
fn a_wrap_refuses_every_change() {
    let seed = Key::random();
    let public = opening_public(&seed);
    let wrapped = wrap(&public, LockLabel::Section, b"context", b"synthetic").unwrap();
    let open = |wrapped: &[u8]| unwrap(&seed, LockLabel::Section, b"context", wrapped);
    assert_eq!(open(&wrapped).unwrap().bytes(), b"synthetic");
    for at in 0..wrapped.len() {
        assert!(open(&flipped(&wrapped, at)).is_err(), "{at}");
    }
    for length in [0, 1, CIPHERTEXT, CIPHERTEXT + 1, wrapped.len() - 1] {
        assert_eq!(error(open(&wrapped[..length])), Some(DAMAGED));
    }
    let mut newer = wrapped.clone();
    newer[0] = 2;
    assert_eq!(error(open(&newer)), Some(Error::NeedsNewerApp));
    let other = unwrap(&Key::random(), LockLabel::Section, b"context", &wrapped);
    assert_eq!(error(other), Some(Error::DidNotOpen));
}

#[test]
fn a_member_copy_has_the_size_of_the_format() {
    let public = opening_public(&numbers());
    for (keys, size) in [(64, 1_257), (32, 1_225)] {
        let copy = wrap(&public, LockLabel::Section, b"", &vec![0; keys]).unwrap();
        assert_eq!(copy.len(), size);
    }
}

#[test]
fn a_seal_is_the_one_of_the_model_and_refuses_every_change() {
    let data = encode(|e| {
        e.array(3)?;
        e.uint(1)?;
        e.bytes(b"ab")?;
        e.null()
    })
    .unwrap();
    let seal = sign(&numbers(), SignLabel::Save, &data).unwrap();
    assert_eq!(
        seal,
        hex(
            "83468301426162f6582003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc86641255\
            31b85840994f8f5e453b4b70d5319b6426615a0cf200e1d3e19461e4ccbfcb037f6e5fe823b33477\
            55f24b2a3f7010782478695060fec2abe3cd58822fb7176c3c548f0f"
        )
    );
    let Seal {
        data: opened,
        signer,
        ..
    } = open_seal(&seal, SignLabel::Save).unwrap();
    assert_eq!(opened, data);
    assert_eq!(signer, crypto::signing_public(&numbers()));
    for at in 0..seal.len() {
        assert_eq!(
            error(open_seal(&flipped(&seal, at), SignLabel::Save)),
            Some(DAMAGED),
            "{at}"
        );
    }
    assert_eq!(error(open_seal(&seal, SignLabel::Access)), Some(DAMAGED));
}

#[test]
fn a_longer_seal_needs_a_newer_app_only_with_a_valid_signature() {
    let seal = sign(&numbers(), SignLabel::Save, &[0]).unwrap();
    let mut longer = [seal.as_slice(), &[0x41, 9]].concat();
    longer[0] = 0x84;
    assert_eq!(
        error(open_seal(&longer, SignLabel::Save)),
        Some(Error::NeedsNewerApp)
    );
    let signature = seal.len() - 1;
    for wrong in [flipped(&longer, signature), longer[..seal.len()].to_vec()] {
        assert_eq!(error(open_seal(&wrong, SignLabel::Save)), Some(DAMAGED));
    }
}

const PASSWORD: Factors<'static> = Factors {
    password: Some("synthetic"),
    file: None,
    hardware: None,
};

fn cheap() -> Cost {
    Cost::new(3, 65_536).unwrap()
}

#[test]
fn an_unlock_box_of_the_model_opens_with_all_its_factors() {
    let bytes = hex(
        "4b5042320000003b8501031a0001000050404142434445464748494a4b4c4d4e4f58204041424344\
         45464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f520efff6719f383b61bb29b16c\
         24548c2b871edf1593bc4b2df5e30d06c14e23404142434445464748494a4b4c4d4e4f5051525354\
         55565744ab5d8cbfc913a3cad805c5609dc5369405e228158b0515c6896c72691bf0d71f8df13c54\
         4df24de30f09652f1d874f5487f7b746797ddd1159583ea4b4a6a810702eada2e1465128f1de810e\
         bba28e2ecc0666120702e2d918fbedc3e66640635378fe694fc039f1a48c825f5313e5a5de6e0e40\
         47078ae27ceeee9eb2f362b16edac5925e2fdefd5bcc9dc9b13a857434824156dea9dbbc9166befa\
         09a43e79163a309e6b4949856d9ed83276c0c2072c990c02f1101d30152f37e4f313b529e879630e\
         cb69be5c24571be5c9ac425148582a3e9533bb16e5b29a360a22567c116b06e3ff4ac4a1bccb3acc\
         d42c826eed300875006f41f9c20ca2a818c2eb5f0bf2b7352df7c5f218b933d6be2083",
    );
    let found = UnlockBox::read(&bytes).unwrap();
    assert_eq!(found.cost(), cheap());
    let all = Factors {
        password: Some("synthetic caf\u{e9}"),
        file: Some(b"file"),
        hardware: None,
    };
    let keyring = encode(|ring| {
        ring.array(3)?;
        ring.bytes(&[1; 32])?;
        ring.array(2)?;
        ring.bytes(&[2; 32])?;
        ring.bytes(&[3; 32])?;
        ring.array(0)
    })
    .unwrap();
    assert_eq!(found.open(&all).unwrap().bytes(), keyring);
    let part = Factors { file: None, ..all };
    assert_eq!(error(found.open(&part)), Some(Error::DidNotOpen));
}

#[test]
fn a_new_unlock_box_opens_and_keeps_its_challenge() {
    let factors = Factors {
        hardware: Some(&[5; 20]),
        ..Factors::default()
    };
    let challenge = random();
    let bytes = seal_unlock_box(b"keyring", &factors, cheap(), &challenge).unwrap();
    let found = UnlockBox::read(&bytes).unwrap();
    assert_eq!(found.challenge(), &challenge);
    assert_eq!(found.open(&factors).unwrap().bytes(), b"keyring");
    let large = seal_unlock_box(&[0; MAX_UNLOCK_BOX], &factors, cheap(), &challenge);
    assert_eq!(error(large), Some(Error::TooLarge));
}

#[test]
fn a_password_opens_in_each_form_that_a_system_types() {
    let typed = |text| Factors {
        password: Some(text),
        ..Factors::default()
    };
    let bytes = seal_unlock_box(b"keyring", &typed("caf\u{e9}"), cheap(), &random()).unwrap();
    let found = UnlockBox::read(&bytes).unwrap();
    assert!(found.open(&typed("cafe\u{301}")).is_ok());
    assert!(found.open(&typed("cafe")).is_err());
}

#[test]
fn a_factor_is_present_and_not_empty() {
    let empty = Factors {
        password: Some(""),
        ..PASSWORD
    };
    for factors in [Factors::default(), empty] {
        let result = seal_unlock_box(b"keyring", &factors, cheap(), &[0; 32]);
        assert_eq!(error(result), Some(Error::InvalidInput));
    }
}

fn header(first: u64, passes: u64, memory: u64) -> Vec<u8> {
    let header = encode(|h| {
        h.array(5)?;
        h.uint(first)?;
        h.uint(passes)?;
        h.uint(memory)?;
        h.bytes(&[1; 16])?;
        h.bytes(&[2; 32])
    })
    .unwrap();
    boxed(&header)
}

fn boxed(header: &[u8]) -> Vec<u8> {
    [
        b"KPB2",
        length(header).unwrap().as_slice(),
        header,
        &[0; 72],
    ]
    .concat()
}

// `read` never derives a key, so a hostile cost is refused before it takes memory.
#[test]
fn an_unlock_header_outside_the_limits_is_refused_before_any_key_is_derived() {
    assert!(UnlockBox::read(&header(1, 16, 1_048_576)).is_ok());
    for (first, passes, memory, expected) in [
        (1, 2, 65_536, DAMAGED),
        (1, 17, 65_536, DAMAGED),
        (1, 3, 65_535, DAMAGED),
        (1, 3, 1_048_577, DAMAGED),
        (1, 3, u64::MAX, DAMAGED),
        (0, 3, 65_536, DAMAGED),
        (2, 3, u64::MAX, Error::NeedsNewerApp),
    ] {
        let found = error(UnlockBox::read(&header(first, passes, memory)));
        assert_eq!(found, Some(expected), "{first} {passes} {memory}");
    }
    assert_eq!(
        error(UnlockBox::read(&boxed(&[0x81, 2]))),
        Some(Error::NeedsNewerApp)
    );
    let valid = header(1, 3, 65_536);
    let long = [valid.as_slice(), &[0; MAX_UNLOCK_BOX]].concat();
    for wrong in [
        &[] as &[u8],
        b"KPB1",
        &valid[..40],
        &long,
        &boxed(&[0x80]),
        &boxed(&[0; MAX_UNLOCK_HEADER + 1]),
        b"KPB2\xff\xff\xff\xff",
        &valid[..valid.len() - 1],
    ] {
        assert_eq!(error(UnlockBox::read(wrong)), Some(DAMAGED));
    }
}
