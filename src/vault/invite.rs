//! The exchange that adds a device, a member or an owner. It proves who holds the keys.
use super::change::Change;
use crate::contract::{Error, Hash, HeadName, Place, Result, Source, ensure};
use crate::crypto::{self, Key, sha256, signing_public};
use crate::record::{
    Answer, Confirmation, KeyPair, Offer, OpeningPublic, Purpose, Target, Terms,
    open_answer_challenge, open_double, open_offer_challenge, seal, seal_answer_challenge,
    seal_double, seal_offer_challenge, seal_receipt,
};
use crate::verify::Reader;

/// Gives a block of the service. `Missing` says that the service does not have it.
pub type Fetch<'a> = &'a dyn Fn(Hash) -> Result<Vec<u8>>;

/// An offer for one device or person. Give the secret and the package in two separate ways.
pub struct Invitation {
    pub secret: Key,
    pub package: Vec<u8>,
}

impl Invitation {
    /// What a package offers and which identity record invites. Show it before the answer.
    pub fn read(package: &[u8]) -> Result<Terms> {
        Ok(open_double::<Offer>(package)?.part.terms)
    }

    /// Signs these terms for the target with this opening key.
    pub(super) fn make(
        signer: &Key,
        opening: &OpeningPublic,
        terms: Terms,
        time: u64,
    ) -> Result<Self> {
        in_time(time, &terms)?;
        let (secret, challenge) = (Key::random(), crypto::random());
        let wrapped = seal_offer_challenge(opening, &terms, &challenge)?;
        let offer = Offer {
            terms,
            check: sha256(&[&challenge]),
            wrapped,
        };
        let package = seal_double(signer, &secret, &offer)?;
        Ok(Self { secret, package })
    }

    /// Checks the answer and signs the receipt. It gives also the accepted terms.
    pub(super) fn confirm(
        &self,
        issuer: &KeyPair,
        purpose: Purpose,
        proof: &[u8],
        time: u64,
    ) -> Result<(Terms, Vec<u8>)> {
        let package = &self.package;
        let offer = open_double::<Offer>(package)?;
        let answer = open_double::<Answer>(proof)?;
        let terms = offer.part.terms;
        let is_mine = terms.purpose == purpose && offer.signer == signing_public(&issuer.signing);
        proven(is_mine, "inviter")?;
        proven(
            answer.proof_key == signing_public(&self.secret),
            "proof secret",
        )?;
        in_time(time, &terms)?;
        let confirmation = Confirmation {
            offer: sha256(&[package]),
            answer: sha256(&[proof]),
            challenge: open_answer_challenge(&issuer.opening, &answer.part)?,
            time,
        };
        let confirmation = seal(&issuer.signing, &confirmation)?;
        Ok((terms, seal_receipt(package, proof, &confirmation)?))
    }
}

/// Answers a package that names this target. It gives the proof and the terms.
pub(super) fn answer(
    keys: &KeyPair,
    target: &Target,
    package: &[u8],
    secret: &Key,
    time: u64,
    records: &dyn Source,
) -> Result<(Terms, Vec<u8>)> {
    let offer = open_double::<Offer>(package)?;
    proven(offer.proof_key == signing_public(secret), "proof secret")?;
    let terms = offer.part.terms.clone();
    let is_device = matches!(target, Target::Device { .. });
    let is_for_me = (terms.purpose == Purpose::Device) == is_device && terms.target == *target;
    proven(is_for_me, "invitation of another target")?;
    in_time(time, &terms)?;
    let issuer = Reader::new(records).identity(terms.issuer)?;
    proven(issuer.body.signing == offer.signer, "offer signer")?;
    let home = (issuer.body.home.vault, issuer.body.home.section);
    let is_home = (terms.vault, terms.section) == home;
    proven(!is_device || is_home, "device invitation scope")?;
    let challenge = open_offer_challenge(&keys.opening, &offer.part)?;
    proven(sha256(&[&challenge]) == offer.part.check, "offer answer")?;
    let (named, mine) = (sha256(&[package]), crypto::random());
    let answer = Answer {
        offer: named,
        challenge,
        check: sha256(&[&mine]),
        wrapped: seal_answer_challenge(&issuer.body.opening, &named, &mine)?,
    };
    let proof = seal_double(&keys.signing, secret, &answer)?;
    Ok((terms, proof))
}

/// Signed records from elsewhere. Each one is checked against its address.
pub(super) struct Records<'a>(pub Fetch<'a>);

impl Source for Records<'_> {
    fn block(&self, address: Hash) -> Result<Vec<u8>> {
        let block = (self.0)(address)?;
        let is_it = sha256(&[&block]) == address;
        let damaged = Error::Damaged(Place::Block(address));
        ensure(is_it, damaged, "another block")?;
        Ok(block)
    }

    fn head(&self, _: HeadName) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

impl Records<'_> {
    /// The whole chain of an identity record, after its check.
    pub fn of_identity(&self, record: Hash) -> Result<Vec<Vec<u8>>> {
        let reader = Reader::new(self);
        reader.identity(record)?;
        let blocks = reader.identity_blocks(record)?;
        blocks.into_iter().map(|block| self.block(block)).collect()
    }
}

impl Change<'_> {
    /// Puts the chain of another person's identity record into the file.
    pub fn bring(&self, record: Hash, block: Fetch<'_>) -> Result<()> {
        for block in Records(block).of_identity(record)? {
            self.writer.add_block(&block)?;
        }
        Ok(())
    }
}

pub(super) fn proven(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::InvitationNotProven, reason)
}

fn in_time(time: u64, terms: &Terms) -> Result<()> {
    let is_open = time < terms.expiry;
    ensure(is_open, Error::InvitationExpiredOrUsed, "after expiry")
}
