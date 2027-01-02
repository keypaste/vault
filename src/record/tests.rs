#![allow(clippy::arithmetic_side_effects)]
use super::*;
use crate::contract::Hash;
use crate::crypto::random;
use crate::testing::{Numbers, refused};
use std::fmt::Debug;

const ROUNDS: u64 = 40;
const CHANGES: usize = 60;

/// An encoded record decodes to the same record. Changed bytes are refused, or encode again
/// to the same bytes.
fn has_one_form<T: Record + PartialEq + Debug>(make: impl Fn(&mut Numbers) -> T) {
    let seed = Key::random();
    let mut accepted = 0;
    for round in 0..ROUNDS {
        let mut numbers = Numbers::new(round);
        let record = make(&mut numbers);
        let found = open::<T>(&seal(&seed, &record).unwrap()).unwrap();
        assert_eq!(found.body, record);
        assert_eq!(found.signer, crate::crypto::signing_public(&seed));
        let bytes = encode_record(&record).unwrap();
        for _ in 0..CHANGES {
            let changed = numbers.change(&bytes);
            let sealed = wire::sign(&seed, T::LABEL, &changed).unwrap();
            if let Ok(found) = open::<T>(&sealed) {
                assert_eq!(encode_record(&found.body).unwrap(), changed);
                accepted += 1;
            }
        }
    }
    assert!(accepted > 0);
}

fn hash(numbers: &mut Numbers) -> Hash {
    Hash(numbers.bytes())
}

fn sorted(numbers: &mut Numbers, limit: usize) -> Vec<Hash> {
    let mut hashes = numbers.list(limit, hash);
    hashes.sort();
    hashes
}

fn identity_record(numbers: &mut Numbers) -> IdentityRecord {
    let mut devices = numbers.list(3, |numbers| Device {
        public: numbers.bytes(),
        delivery: hash(numbers),
    });
    devices.sort_by_key(|device| device.public);
    IdentityRecord {
        id: hash(numbers),
        previous: numbers.maybe(hash),
        signing: numbers.bytes(),
        opening: numbers.bytes(),
        code: CodeKeys {
            opening: numbers.bytes(),
            proving: numbers.bytes(),
        },
        recovery_box: hash(numbers),
        keyring: hash(numbers),
        devices,
        home: Home {
            vault: hash(numbers),
            section: hash(numbers),
        },
        device_receipt: numbers.maybe(hash),
    }
}

fn owner_record(numbers: &mut Numbers) -> OwnerRecord {
    OwnerRecord {
        previous: numbers.maybe(hash),
        salt: numbers.bytes(),
        id: hash(numbers),
        signing: numbers.bytes(),
        opening: numbers.bytes(),
        roster: numbers.maybe(|numbers| Roster {
            owners: numbers.list(4, |numbers| OwnerRow {
                identity_record: hash(numbers),
                key_copy: hash(numbers),
            }),
            count: numbers.number(),
        }),
        receipt: numbers.maybe(hash),
    }
}

fn access_list(numbers: &mut Numbers) -> AccessList {
    let mut owner_copy = vec![1; 1_257];
    owner_copy[1..33].copy_from_slice(&numbers.bytes::<32>());
    AccessList {
        vault: hash(numbers),
        owner_record: hash(numbers),
        previous_list: numbers.maybe(hash),
        previous_save: numbers.maybe(hash),
        salt: numbers.bytes(),
        owner_copy,
        members: numbers.list(4, |numbers| {
            let role = [Role::Reader, Role::Editor, Role::Manager][numbers.below(3)];
            MemberRow {
                identity_record: hash(numbers),
                role,
                history: role != Role::Reader || numbers.flip(),
                copy: hash(numbers),
            }
        }),
        receipt: numbers.maybe(hash),
        is_first_section: numbers.flip(),
        source: numbers.maybe(hash),
        history_limit: 1 + numbers.below(1_000) as u64,
    }
}

fn save(numbers: &mut Numbers) -> Save {
    Save {
        section: hash(numbers),
        revision: numbers.number(),
        previous: numbers.maybe(hash),
        list: hash(numbers),
        current_top: hash(numbers),
        history_top: hash(numbers),
        is_check: numbers.flip(),
    }
}

fn terms(numbers: &mut Numbers) -> Terms {
    let purpose = [Purpose::Member, Purpose::Device, Purpose::Owner][numbers.below(3)];
    Terms {
        purpose,
        vault: hash(numbers),
        section: hash(numbers),
        issuer: hash(numbers),
        target: if purpose == Purpose::Device {
            Target::Device {
                signing: numbers.bytes(),
                opening: Box::new(numbers.bytes()),
            }
        } else {
            Target::IdentityRecord(hash(numbers))
        },
        role: numbers.number(),
        history: numbers.flip(),
        expiry: numbers.number(),
    }
}

#[test]
fn each_record_has_one_encoded_form() {
    has_one_form(identity_record);
    has_one_form(owner_record);
    has_one_form(access_list);
    has_one_form(save);
    has_one_form(|numbers| Vote(hash(numbers)));
    has_one_form(|numbers| KitProof {
        id: hash(numbers),
        service: "sync.example".into(),
        purpose: "recover".into(),
        challenge: numbers.bytes(),
    });
    has_one_form(|numbers| BlockList {
        section: hash(numbers),
        save: hash(numbers),
        part: 2,
        parts: 2 + numbers.number() / 2,
        added: sorted(numbers, 5),
        dropped: sorted(numbers, 5),
    });
    has_one_form(|numbers| Offer {
        terms: terms(numbers),
        check: hash(numbers),
        wrapped: numbers.bytes(),
    });
    has_one_form(|numbers| Answer {
        offer: hash(numbers),
        challenge: numbers.bytes(),
        check: hash(numbers),
        wrapped: numbers.bytes(),
    });
    has_one_form(|numbers| Confirmation {
        offer: hash(numbers),
        answer: hash(numbers),
        challenge: numbers.bytes(),
        time: numbers.number(),
    });
}

/// Changes one valid record and requires the refusal of one rule.
fn breaks<T: Record>(reason: &str, mut record: T, change: impl FnOnce(&mut T)) {
    change(&mut record);
    refused(reason, open::<T>(&seal(&Key::random(), &record).unwrap()));
}

#[test]
fn each_rule_inside_a_record_refuses() {
    let mut numbers = Numbers::new(1);
    let numbers = &mut numbers;
    let device = |first: u8| Device {
        public: [first; 1_216],
        delivery: Hash([1; 32]),
    };
    breaks("devices", identity_record(numbers), |record| {
        record.devices = vec![device(2), device(1)];
    });
    breaks("devices", identity_record(numbers), |record| {
        record.devices = vec![device(1), device(1)];
    });
    breaks("too many devices", identity_record(numbers), |record| {
        record.devices = (0..33).map(device).collect();
    });
    let member = |role, history| MemberRow {
        identity_record: Hash([1; 32]),
        role,
        history,
        copy: Hash([2; 32]),
    };
    breaks("role", access_list(numbers), |list| {
        list.members = vec![member(Role::Editor, false)];
    });
    breaks("people", access_list(numbers), |list| {
        list.members = vec![member(Role::Reader, false); 257];
    });
    breaks("history limit", access_list(numbers), |list| {
        list.history_limit = 0
    });
    breaks("history limit", access_list(numbers), |list| {
        list.history_limit = 1_001
    });
    breaks("wrap method", access_list(numbers), |list| {
        list.owner_copy = vec![2; 5]
    });
    breaks("owner copy", access_list(numbers), |list| {
        list.owner_copy.truncate(1_225)
    });
    let blocks = |added: &[u8], dropped: &[u8]| BlockList {
        section: Hash([1; 32]),
        save: Hash([2; 32]),
        part: 1,
        parts: 1,
        added: added.iter().map(|&byte| Hash([byte; 32])).collect(),
        dropped: dropped.iter().map(|&byte| Hash([byte; 32])).collect(),
    };
    breaks("block list order", blocks(&[2, 1], &[]), |_| {});
    breaks("block list order", blocks(&[], &[1, 1]), |_| {});
    breaks("block added and dropped", blocks(&[1, 2], &[2, 3]), |_| {});
    breaks("block list part", blocks(&[1], &[]), |list| list.part = 2);
}

#[test]
fn a_record_with_more_positions_needs_a_newer_app() {
    let seed = Key::random();
    let record = save(&mut Numbers::new(3));
    let longer = encode(|positions| {
        positions.array(8)?;
        record.write(positions)?;
        positions.text("new rule")
    })
    .unwrap();
    let sealed = wire::sign(&seed, SignLabel::Save, &longer).unwrap();
    assert_eq!(open::<Save>(&sealed).err(), Some(Error::NeedsNewerApp));
    let (known, is_newer) = open_known::<Save>(&sealed).unwrap();
    assert!(is_newer);
    assert_eq!(known.unwrap().body, record);

    let seal = wire::sign(&seed, SignLabel::Save, &encode_record(&record).unwrap()).unwrap();
    let later_method = [&[0x84], &seal[1..], &[0x41, 9]].concat();
    assert_eq!(
        open::<Save>(&later_method).err(),
        Some(Error::NeedsNewerApp)
    );
    let (known, is_newer) = open_known::<Save>(&later_method).unwrap();
    assert!(is_newer);
    assert_eq!(known.unwrap().body, record);

    let shorter = encode(|positions| {
        positions.array(1)?;
        positions.bytes(&[1; 32])
    })
    .unwrap();
    let sealed = wire::sign(&seed, SignLabel::Save, &shorter).unwrap();
    refused("signed fields", open::<Save>(&sealed));
}

fn ring() -> Keyring {
    let current = KeyPair::random();
    Keyring {
        id: identity_id(&crate::crypto::signing_public(&current.signing)),
        current,
        earlier: vec![KeyPair::random(), KeyPair::random()],
    }
}

fn same_ring(a: &Keyring, b: &Keyring) -> bool {
    a.encode().unwrap().bytes() == b.encode().unwrap().bytes()
}

#[test]
fn a_keyring_has_one_form_and_no_repeated_pair() {
    let ring = ring();
    let bytes = ring.encode().unwrap();
    assert!(same_ring(&Keyring::decode(bytes.bytes()).unwrap(), &ring));
    let mut numbers = Numbers::new(5);
    for _ in 0..500 {
        let changed = numbers.change(bytes.bytes());
        if let Ok(found) = Keyring::decode(&changed) {
            assert_eq!(found.encode().unwrap().bytes(), changed);
        }
    }
    for repeated in [&ring.earlier[0], &ring.current] {
        let mut changed = ring.clone();
        changed.earlier[1] = repeated.clone();
        let bytes = changed.encode().unwrap();
        refused("repeated pair", Keyring::decode(bytes.bytes()));
    }
    let party = ring.party();
    assert!(ring.pair(&party.signing, &party.opening).is_ok());
    refused("no matching keys", ring.pair(&party.signing, &[0; 1_216]));
}

#[test]
fn a_printed_code_reads_back_in_any_case_and_has_one_form() {
    let id = Hash(random());
    for _ in 0..20 {
        let code = RecoveryCode::new(&id, Key::random());
        let text = code.print();
        for text in [text.text(), &text.text().to_lowercase()] {
            let found = RecoveryCode::parse(text).unwrap();
            assert_eq!(found.finder, code.finder);
            assert_eq!(found.secret.bytes(), code.secret.bytes());
        }
    }
    let zero = RecoveryCode::new(&Hash([0; 32]), Key::from_slice(&[0; 32]).unwrap()).print();
    let zero = zero.text();
    assert_eq!(zero, format!("{} {}", "A".repeat(26), "A".repeat(52)));
    for wrong in [
        "",
        " ",
        &zero[1..],
        &zero[..78],
        &format!("{zero}A"),
        &format!("{}B", &zero[..78]),
        &zero.replacen('A', "1", 1),
        &zero.replacen(' ', "  ", 1),
        &zero.replacen("AA ", "AB ", 1),
    ] {
        let found = RecoveryCode::parse(wrong);
        assert_eq!(found.err(), Some(Error::InvalidInput), "{wrong}");
    }
}

#[test]
fn a_recovery_box_a_delivery_and_a_key_copy_open_only_for_their_holder() {
    let ring = ring();
    let code = RecoveryCode::new(&ring.id, Key::random());
    let sealed = seal_recovery_box(&code.keys(), &ring).unwrap();
    assert!(same_ring(
        &open_recovery_box(&code, &ring.id, &code.keys(), &sealed).unwrap(),
        &ring
    ));
    let other = RecoveryCode::new(&ring.id, Key::random());
    let wrong = open_recovery_box(&other, &ring.id, &other.keys(), &sealed);
    assert_eq!(wrong.err(), Some(Error::DidNotOpen));

    let device = Key::random();
    let public = crate::crypto::opening_public(&device);
    let sealed = seal_delivery(&public, &ring.id, b"KPB2 box").unwrap();
    let found = open_delivery(&device, &ring.id, &sealed).unwrap();
    assert_eq!(found.bytes(), b"KPB2 box");
    let wrong = open_delivery(&device, &Hash([1; 32]), &sealed);
    assert_eq!(wrong.err(), Some(Error::DidNotOpen));

    let owner = self::ring();
    let sealed = seal_key_copy(&owner.party().opening, &owner.id, &ring).unwrap();
    let seed = &owner.current.opening;
    assert!(same_ring(
        &open_key_copy(seed, &ring.id, &owner.id, &sealed).unwrap(),
        &ring
    ));
    let wrong = open_key_copy(seed, &owner.id, &owner.id, &sealed);
    assert_eq!(wrong.err(), Some(Error::DidNotOpen));
}

#[test]
fn a_section_copy_has_the_history_key_only_with_that_right() {
    let (list, holder) = (access_list(&mut Numbers::new(7)), ring());
    let public = holder.party().opening;
    for history in [true, false] {
        let keys = SectionKeys {
            current: Key::random(),
            history: history.then(Key::random),
        };
        let copy = seal_copy(&public, &list.vault, &list.salt, &holder.id, &keys).unwrap();
        assert_eq!(copy.len(), if history { 1_257 } else { 1_225 });
        let seed = &holder.current.opening;
        let found = open_copy(seed, &list, &holder.id, history, &copy).unwrap();
        assert_eq!(found.current.bytes(), keys.current.bytes());
        assert_eq!(
            found.history.as_ref().map(Key::bytes),
            keys.history.as_ref().map(Key::bytes)
        );
        refused(
            "locked copy",
            open_copy(seed, &list, &holder.id, !history, &copy),
        );
        let wrong = open_copy(seed, &list, &Hash([1; 32]), history, &copy);
        assert_eq!(wrong.err(), Some(Error::DidNotOpen));
    }
}

#[test]
fn only_valid_votes_for_the_record_count() {
    let (record, other) = (Hash([1; 32]), Hash([2; 32]));
    let (a, b, c) = (Key::random(), Key::random(), Key::random());
    let votes = encode_votes(&[
        seal(&a, &Vote(record)).unwrap(),
        seal(&b, &Vote(other)).unwrap(),
        b"no vote".to_vec(),
        seal(&c, &Vote(record)).unwrap(),
        seal(&c, &Vote(record)).unwrap(),
    ])
    .unwrap();
    let keys = [&a, &c].map(crate::crypto::signing_public);
    assert!(
        valid_votes(&votes, &record)
            .into_keys()
            .eq(std::collections::BTreeSet::from(keys))
    );
    assert!(valid_votes(b"", &record).is_empty());
    assert!(valid_votes(b"\x01", &record).is_empty());
}

#[test]
fn a_complete_exchange_gives_the_terms_and_keys() {
    let (issuer, target, secret) = (ring(), ring(), Key::random());
    let terms = terms(&mut Numbers::new(2));
    let (x, y) = (random(), random());
    let hash_of = |bytes: &[u8]| crate::crypto::sha256(&[bytes]);
    let offer = Offer {
        check: hash_of(&x),
        wrapped: seal_offer_challenge(&target.party().opening, &terms, &x).unwrap(),
        terms: terms.clone(),
    };
    assert_eq!(open_offer_challenge(&target.current.opening, &offer), Ok(x));
    let package = seal_double(&issuer.current.signing, &secret, &offer).unwrap();
    let named = hash_of(&package);
    let answer = Answer {
        offer: named,
        challenge: x,
        check: hash_of(&y),
        wrapped: seal_answer_challenge(&issuer.party().opening, &named, &y).unwrap(),
    };
    assert_eq!(
        open_answer_challenge(&issuer.current.opening, &answer),
        Ok(y)
    );
    let proof = seal_double(&target.current.signing, &secret, &answer).unwrap();
    let confirmation = Confirmation {
        offer: named,
        answer: hash_of(&proof),
        challenge: y,
        time: 0,
    };
    let confirmation = seal(&issuer.current.signing, &confirmation).unwrap();
    let receipt = Receipt::open(&seal_receipt(&package, &proof, &confirmation).unwrap()).unwrap();
    assert_eq!(receipt.terms, terms);
    assert_eq!(receipt.issuer, issuer.party().signing);
    assert_eq!(receipt.target, target.party().signing);
    assert_eq!(receipt.proof_key, crate::crypto::signing_public(&secret));
}
