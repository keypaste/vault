//! The devices of an identity: invite, accept, add and remove.
use super::change::{Change, NextList};
use super::{Done, NewCode, NewLock, Vault};
use crate::contract::{Error, Hash, HeadName, Result, SectionId, Source, ensure};
use crate::crypto::{self, Key, opening_public, sha256, signing_public};
use crate::record::{
    Answer, Confirmation, Device, IdentityRecord, Offer, OpeningPublic, Purpose, Target, Terms,
    open_answer_challenge, open_double, open_offer_challenge, seal, seal_answer_challenge,
    seal_delivery, seal_double, seal_offer_challenge, seal_receipt,
};
use crate::verify::Reader;

/// Where the device is that gets a copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DevicePlace {
    /// This computer. From now on, this file opens only with the device key and the factors.
    Here,
    Elsewhere,
}

/// An offer for one new device. Give the secret and the package to it in two separate ways.
pub struct Invitation {
    pub secret: Key,
    pub package: Vec<u8>,
}

/// A device that does not belong to an identity yet.
pub struct NewDevice {
    signing: Key,
    opening: Key,
    /// The record of the identity that invited this device, after it accepted.
    identity_record: Option<Hash>,
}

impl Default for NewDevice {
    fn default() -> Self {
        Self::prepare()
    }
}

impl NewDevice {
    /// Makes the keys. Nothing is written.
    pub fn prepare() -> Self {
        Self {
            signing: Key::random(),
            opening: Key::random(),
            identity_record: None,
        }
    }

    /// The keys that the other device invites.
    pub fn target(&self) -> Target {
        Target::Device {
            signing: signing_public(&self.signing),
            opening: Box::new(opening_public(&self.opening)),
        }
    }

    /// The key that opens this device's copy. Keep it where only this device can read it.
    pub fn key(&self) -> &Key {
        &self.opening
    }

    /// Answers an invitation. `block` gives the records of the identity from the service.
    pub fn accept(
        &mut self,
        package: &[u8],
        secret: &Key,
        time: u64,
        block: &dyn Fn(Hash) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let offer = open_double::<Offer>(package)?;
        proven(offer.proof_key == signing_public(secret), "proof secret")?;
        let terms = &offer.part.terms;
        let is_for_me = terms.purpose == Purpose::Device && terms.target == self.target();
        proven(is_for_me, "invitation of another device")?;
        in_time(time, terms)?;
        let records = Records(block);
        let issuer = Reader::new(&records).identity(terms.issuer)?;
        proven(issuer.body.signing == offer.signer, "offer signer")?;
        let home = (issuer.body.home.vault, issuer.body.home.section);
        proven(
            (terms.vault, terms.section) == home,
            "device invitation scope",
        )?;
        let challenge = open_offer_challenge(&self.opening, &offer.part)?;
        proven(sha256(&[&challenge]) == offer.part.check, "offer answer")?;
        let (named, mine) = (sha256(&[package]), crypto::random());
        let answer = Answer {
            offer: named,
            challenge,
            check: sha256(&[&mine]),
            wrapped: seal_answer_challenge(&issuer.body.opening, &named, &mine)?,
        };
        self.identity_record = Some(terms.issuer);
        seal_double(&self.signing, secret, &answer)
    }

    /// The record of the identity that invited this device, for [`Vault::download`].
    pub fn identity_record(&self) -> Result<Hash> {
        self.identity_record.ok_or(Error::InvitationNotProven)
    }
}

/// Signed records from elsewhere. Each one is checked against its address.
struct Records<'a>(&'a dyn Fn(Hash) -> Result<Vec<u8>>);

impl Source for Records<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        let block = (self.0)(address)?;
        let is_it = sha256(&[&block]) == address;
        let damaged = Error::Damaged(crate::contract::Place::Block(address));
        ensure(is_it, damaged, "another block")?;
        Ok(block)
    }

    fn head(&self, _: HeadName) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

fn proven(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::InvitationNotProven, reason)
}

fn in_time(time: u64, terms: &Terms) -> Result<()> {
    let is_open = time < terms.expiry;
    ensure(is_open, Error::InvitationExpiredOrUsed, "after expiry")
}

impl Vault {
    /// The devices that have a copy of this identity.
    pub fn devices(&self) -> Vec<OpeningPublic> {
        let devices = self.session.identity.body.devices.iter();
        devices.map(|device| device.public).collect()
    }

    /// Offers a copy to one new device. Nothing is written.
    pub fn invite_device(&self, target: Target, time: u64, expiry: u64) -> Result<Invitation> {
        let is_device = matches!(target, Target::Device { .. });
        ensure(is_device, Error::InvalidInput, "a device")?;
        let Target::Device { opening, .. } = &target else {
            return Err(Error::InvalidInput);
        };
        let opening = opening.clone();
        let home = self.session.home();
        let terms = Terms {
            purpose: Purpose::Device,
            vault: home.vault,
            section: home.section,
            issuer: self.session.address,
            target,
            role: 0,
            history: false,
            expiry,
        };
        in_time(time, &terms)?;
        let (secret, challenge) = (Key::random(), crypto::random());
        let wrapped = seal_offer_challenge(&opening, &terms, &challenge)?;
        let offer = Offer {
            terms,
            check: sha256(&[&challenge]),
            wrapped,
        };
        let signer = &self.session.keyring.current.signing;
        let package = seal_double(signer, &secret, &offer)?;
        Ok(Invitation { secret, package })
    }

    /// Adds the device that answered. It can then open the copy with the same factors as here.
    ///
    /// With a service, use it in [`Vault::prepare`].
    pub fn add_device(
        &mut self,
        invitation: &Invitation,
        proof: &[u8],
        time: u64,
        place: DevicePlace,
    ) -> Result<Done<()>> {
        let package = &invitation.package;
        let offer = open_double::<Offer>(package)?;
        let answer = open_double::<Answer>(proof)?;
        let terms = offer.part.terms;
        let signer = &self.session.keyring.current;
        let is_mine = terms.purpose == Purpose::Device
            && terms.issuer == self.session.address
            && offer.signer == self.session.identity.body.signing;
        proven(is_mine, "device inviter")?;
        proven(
            answer.proof_key == signing_public(&invitation.secret),
            "proof secret",
        )?;
        in_time(time, &terms)?;
        let confirmation = Confirmation {
            offer: sha256(&[package]),
            answer: sha256(&[proof]),
            challenge: open_answer_challenge(&signer.opening, &answer.part)?,
            time,
        };
        let confirmation = seal(&signer.signing, &confirmation)?;
        let receipt = seal_receipt(package, proof, &confirmation)?;
        let Target::Device { opening, .. } = terms.target else {
            return Err(Error::InvitationNotProven);
        };
        let factor_box = self.factor_box.clone();
        ensure(
            factor_box.is_some(),
            Error::NotAllowed,
            "unlock with the factors first",
        )?;
        let factor_box = factor_box.ok_or(Error::NotAllowed)?;
        self.change(|change| change.add_device(*opening, &receipt, factor_box, place))
    }

    /// Takes the copy of a device out, with new keys for everything. An old copy there still
    /// opens what it has. The factors can be the same as before.
    ///
    /// The sections in the result are not done: see [`Vault::renew`].
    pub fn remove_device(
        &mut self,
        device: &OpeningPublic,
        lock: &NewLock<'_>,
        code: Option<(&NewCode, &str)>,
    ) -> Result<Done<Vec<SectionId>>> {
        let is_listed = self.devices().contains(device);
        ensure(is_listed, Error::Missing, "no such device")?;
        self.replace_locks(lock, code, Some(device))
    }
}

impl Change<'_> {
    fn add_device(
        &mut self,
        public: OpeningPublic,
        receipt: &[u8],
        factor_box: Vec<u8>,
        place: DevicePlace,
    ) -> Result<()> {
        self.may_change_access()?;
        let old = self.session.identity.body.clone();
        let delivery = seal_delivery(&public, &old.id, &factor_box)?;
        let device = Device {
            public,
            delivery: self.writer.add_block(&delivery)?,
        };
        let mut devices = old.devices.clone();
        devices.push(device);
        devices.sort_by_key(|device| device.public);
        let record = IdentityRecord {
            previous: Some(self.session.address),
            devices,
            device_receipt: Some(self.writer.add_block(receipt)?),
            ..old
        };
        let address = self.signed(&self.session.keyring.current.signing, &record)?;
        let identity = self.reader.identity(address)?;
        let set = |name, value| {
            let before = self.writer.head(name)?;
            self.writer.set_head(name, before, Some(value))
        };
        set(HeadName::Identity, address.0.to_vec())?;
        if place == DevicePlace::Here {
            set(HeadName::UnlockBox, delivery)?;
        }
        self.factor_box = Some(factor_box);
        let open = self.look(self.session.home().section)?;
        self.session.address = address;
        self.session.identity = identity;
        let roots = self.contents(open.line.head()?)?.roots();
        self.new_list(&open.into(), &roots, NextList::default(), &[])
    }

    /// The same copies for the devices that stay, with a new unlock box. It gives the delivery
    /// that replaces `mine`, the one in this file.
    pub(super) fn deliver(
        &self,
        unlock_box: &[u8],
        mine: &[u8],
        without: Option<&OpeningPublic>,
    ) -> Result<(Vec<Device>, Option<Vec<u8>>)> {
        let old = &self.session.identity.body;
        let (mut devices, mut here) = (Vec::new(), None);
        for device in &old.devices {
            let is_here = device.delivery == sha256(&[mine]);
            if Some(&device.public) == without {
                ensure(!is_here, Error::NotAllowed, "the device in use")?;
                continue;
            }
            let delivery = seal_delivery(&device.public, &old.id, unlock_box)?;
            devices.push(Device {
                public: device.public,
                delivery: self.writer.add_block(&delivery)?,
            });
            if is_here {
                here = Some(delivery);
            }
        }
        Ok((devices, here))
    }
}
