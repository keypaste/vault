//! Devices: invited, added, delivered and removed.
use super::sync::{Device, pair};
use super::*;
use crate::crypto::Key;
use crate::record::RecoveryCode;
use crate::record::Target;
use crate::testing::refused;

#[test]
fn a_second_device_opens_everything_with_its_own_key() {
    let (service, mut a, mut b) = pair();
    let item = a.vault.add(&a.home, "from A");
    let mut service = service;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    b.home = b.vault.open(b.vault.home());
    assert_eq!(b.vault.secret(&b.home, item), Ok("from A".into()));
    assert_eq!(b.vault.identity(), a.vault.identity());
    assert_eq!(b.vault.devices().len(), 2);

    // The copy opens with the device key and the factors, and with the code.
    let Device {
        file, key, vault, ..
    } = b;
    let (path, known) = (file.path("b.vault"), vault.remembered());
    vault.lock().unwrap();
    let open = |unlock| Vault::unlock(&path, LastSeen::Known(&known), unlock, AcceptedBy::ThisFile);
    assert!(open(Unlock::Device(&key, factors(PASSWORD))).is_ok());
    let wrong = open(Unlock::Device(&key, factors("wrong"))).err();
    assert_eq!(wrong, Some(Error::DidNotOpen));
    let other = open(Unlock::Device(&a.key, factors(PASSWORD))).err();
    assert_eq!(other, Some(Error::DidNotOpen));
    assert!(open(by(PASSWORD)).is_err());
    let code = RecoveryCode::parse(&a.code).unwrap();
    let mut vault = open(Unlock::Code(code)).unwrap().value;
    let home = vault.open(vault.home());
    assert_eq!(vault.secret(&home, item), Ok("from A".into()));

    // A backup of a device opens without the device.
    let copy = file.path("backup.vault");
    let refused = vault.back_up(&copy, by(PASSWORD)).err();
    assert_eq!(refused, Some(Error::NotAllowed));
    let mut vault = open(Unlock::Device(&key, factors(PASSWORD))).unwrap().value;
    vault
        .back_up(&copy, Unlock::Device(&key, factors(PASSWORD)))
        .unwrap();
    assert!(Backup::open(&copy, by(PASSWORD)).is_ok());
    let cost = vault.raise_cost(factors(PASSWORD), lock("").cost).err();
    assert_eq!(cost, Some(Error::NotAllowed));
}

#[test]
fn an_invitation_works_once_for_one_device_in_time() {
    let mut mine = made();
    let blocks = |vault: &Vault, block| vault.block(block);
    let mut device = NewDevice::prepare();
    let late = mine.vault.invite_device(device.target(), 9, 9).err();
    assert_eq!(late, Some(Error::InvitationExpiredOrUsed));
    let invitation = mine.vault.invite_device(device.target(), 1, 9).unwrap();
    let (package, secret) = (&invitation.package, &invitation.secret);
    let accept = |device: &mut NewDevice, secret: &Key, time| {
        device.accept(package, secret, time, &|block| blocks(&mine.vault, block))
    };
    let other = Key::random();
    refused("proof secret", accept(&mut device, &other, 2));
    refused("after expiry", accept(&mut device, secret, 9));
    refused(
        "invitation of another target",
        accept(&mut NewDevice::prepare(), secret, 2),
    );
    assert!(device.identity_record().is_err());
    let proof = accept(&mut device, secret, 2).unwrap();

    let vault = &mut mine.vault;
    let place = DevicePlace::Elsewhere;
    refused(
        "after expiry",
        vault.add_device(&invitation, &proof, 9, place),
    );
    let another = vault.invite_device(device.target(), 1, 9).unwrap();
    refused("proof secret", vault.add_device(&another, &proof, 3, place));
    vault.add_device(&invitation, &proof, 3, place).unwrap();
    assert_eq!(vault.devices().len(), 1);
    // The record that invited is not the present one any more.
    let again = vault.prepare(&ServiceHeads::new(), |vault| {
        vault.add_device(&invitation, &proof, 3, place)
    });
    refused("device invitation used", again);
}

#[test]
fn a_removed_device_opens_nothing_that_is_saved_afterwards() {
    let (mut service, mut a, mut b) = pair();
    let side = a.vault.create_section().unwrap().value;
    service.send_all(&mut a.vault).unwrap();
    service.give_to(&mut b.vault).unwrap();
    let side = a.vault.open(side);
    let item = a.vault.add(&side, "before");
    service.send_all(&mut a.vault).unwrap();

    let gone = crate::crypto::opening_public(&b.key);
    let pending = a.vault.prepare(&service.heads, |vault| {
        vault.remove_device(&gone, &lock(PASSWORD), None)
    });
    let pending = pending.unwrap();
    // Nothing changed before the service has accepted.
    assert_eq!(a.vault.devices().len(), 2);
    assert_eq!(a.vault.secret(&side, item), Ok("before".into()));
    service.finish(&mut a.vault, &pending).unwrap();
    assert_eq!(pending.value, [side.id()]);
    assert_eq!(a.vault.devices().len(), 1);
    // Until the renewal, the old section keys still work, so nothing is saved there.
    let frozen = a.vault.set(&side, item, "after").err();
    assert_eq!(frozen, Some(Error::NotAllowed));
    let renewal = a
        .vault
        .prepare(&service.heads, |vault| vault.renew(side.id()));
    service.finish(&mut a.vault, &renewal.unwrap()).unwrap();
    a.vault.set(&side, item, "after").unwrap();
    service.send_all(&mut a.vault).unwrap();

    let old = b.vault.session.keyring.clone();
    let unlock = Unlock::Device(&b.key, factors(PASSWORD));
    refused(
        "device removed",
        service.give_with(&mut b.vault, Some(unlock)),
    );
    let reader = Reader::new(&service.blocks);
    for section in [a.vault.home(), side.id()] {
        let line = reader.line(
            a.vault.session.home().vault,
            section,
            service.heads[&section],
        );
        let line = line.unwrap();
        assert!(Contents::open(&reader, line.head().unwrap(), &old).is_err());
    }
    let own = crate::crypto::opening_public(&a.key);
    let itself = a.vault.prepare(&service.heads, |vault| {
        vault.remove_device(&own, &lock(PASSWORD), None)
    });
    refused("the device in use", itself);
}

#[test]
fn a_lost_device_comes_back_with_the_code() {
    let (mut service, mut a, _) = pair();
    let item = a.vault.add(&a.home, "kept");
    service.send_all(&mut a.vault).unwrap();
    let known = a.vault.session.address;
    let changes = Changes {
        heads: &service.heads,
        block: &|block| service.block(block),
        votes: &|_| Err(Error::Missing),
    };
    let path = a.file.path("new.vault");
    let wrong = NewVault::prepare().code().print();
    let by_code = |text: &str| Unlock::Code(RecoveryCode::parse(text).unwrap());
    let refused = Vault::download(&path, known, &changes, by_code(wrong.text())).err();
    assert_eq!(refused, Some(Error::DidNotOpen));
    assert!(!path.exists());
    let (mut vault, _) = Vault::download(&path, known, &changes, by_code(&a.code))
        .unwrap()
        .value;
    let home = vault.open(vault.home());
    assert_eq!(vault.secret(&home, item), Ok("kept".into()));
    assert_eq!(vault.ways_in().factors, Err(Error::Missing));
    let pending = vault.prepare(&service.heads, |vault| {
        vault.change_keys(&lock("new"), None)
    });
    service.finish(&mut vault, &pending.unwrap()).unwrap();
    vault.lock().unwrap();
    assert!(Vault::unlock(&path, LastSeen::FirstUse, by("new"), AcceptedBy::ThisFile).is_ok());
}

#[test]
fn an_offer_names_its_own_signer_home_and_challenge() {
    use crate::record::{Offer, Purpose, Terms, seal_double, seal_offer_challenge};
    let mine = made();
    let device = NewDevice::prepare();
    let (secret, other) = (Key::random(), Key::random());
    let home = mine.vault.session.home();
    let signer = mine.vault.session.keyring.current.signing.clone();
    let offer = |signer: &Key, section, challenge: [u8; 32]| {
        let Target::Device { opening, .. } = device.target() else {
            panic!("another target");
        };
        let terms = Terms {
            purpose: Purpose::Device,
            vault: home.vault,
            section,
            issuer: mine.vault.session.address,
            target: device.target(),
            role: 0,
            history: false,
            expiry: 9,
        };
        let wrapped = seal_offer_challenge(&opening, &terms, &challenge).unwrap();
        let check = crate::crypto::sha256(&[&[5; 32]]);
        let offer = Offer {
            terms,
            check,
            wrapped,
        };
        seal_double(signer, &secret, &offer).unwrap()
    };
    let good = offer(&signer, home.section, [5; 32]);
    let by_another = offer(&other, home.section, [5; 32]);
    let elsewhere = offer(&signer, Hash([1; 32]), [5; 32]);
    let other_challenge = offer(&signer, home.section, [6; 32]);
    let mut device = device;
    let mut accept =
        |package: Vec<u8>| device.accept(&package, &secret, 1, &|block| mine.vault.block(block));
    assert!(accept(good).is_ok());
    refused("offer signer", accept(by_another));
    refused("device invitation scope", accept(elsewhere));
    refused("offer answer", accept(other_challenge));
}

#[test]
fn a_device_that_opened_with_the_code_cannot_invite() {
    let (_, a, _) = pair();
    let (path, known) = (a.file.path("a.vault"), a.vault.remembered());
    a.vault.lock().unwrap();
    let code = Unlock::Code(RecoveryCode::parse(&a.code).unwrap());
    let done = Vault::unlock(&path, LastSeen::Known(&known), code, AcceptedBy::ThisFile);
    let mut vault = done.unwrap().value;
    let mut device = NewDevice::prepare();
    let invitation = vault.invite_device(device.target(), 1, 9).unwrap();
    let block = |block| vault.block(block);
    let (package, secret) = (&invitation.package, &invitation.secret);
    let proof = device.accept(package, secret, 2, &block).unwrap();
    let result = vault.add_device(&invitation, &proof, 3, DevicePlace::Elsewhere);
    assert_eq!(result.err(), Some(Error::NotAllowed));
}
