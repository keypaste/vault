//! The chain of an identity. It proves that the ID belongs to the keys.
use super::{Past, Reader, proven, unused};
use crate::contract::{Error, Hash, MAX_IDENTITY_RECORDS, Place, Result, ensure, need};
use crate::record::{
    self, Device, IdentityRecord, KitProof, Party, Purpose, Receipt, Signed, Target, identity_id,
};
use std::rc::Rc;

impl Reader<'_> {
    /// Checks the whole chain of an identity record and returns the record.
    pub fn identity(&self, address: Hash) -> Result<Rc<Signed<IdentityRecord>>> {
        if self.proven.borrow().contains(&address) {
            return self.identity_record(address);
        }
        let chain = self.identity_chain(address)?;
        let (mut past, mut before) = (Past::default(), None);
        for address in chain.iter().rev() {
            let next = self.identity_record(*address)?;
            self.follows(before.as_deref(), &next, &mut past)
                .map_err(|error| error.at(Place::Block(*address)))?;
            self.proven.borrow_mut().insert(*address);
            before = Some(next);
        }
        before.ok_or(Error::Missing)
    }

    /// The addresses from a record back to the first one, without the rules between them.
    pub(super) fn identity_chain(&self, newest: Hash) -> Result<Vec<Hash>> {
        let mut chain = vec![newest];
        let mut next = self.identity_record(newest)?.body.previous;
        while let Some(address) = next {
            need(
                chain.len() < MAX_IDENTITY_RECORDS,
                "too many identity records",
            )?;
            chain.push(address);
            next = self.identity_record(address)?.body.previous;
        }
        Ok(chain)
    }

    /// True if the first record is the second one or comes after it in the same chain.
    pub(super) fn identity_continues(&self, later: Hash, earlier: Hash) -> Result<bool> {
        Ok(later == earlier || self.identity_chain(later)?.contains(&earlier))
    }

    fn follows(
        &self,
        before: Option<&Signed<IdentityRecord>>,
        next: &Signed<IdentityRecord>,
        past: &mut Past,
    ) -> Result<()> {
        let (signer, next) = (&next.signer, &next.body);
        let Some(before) = before.map(|before| &before.body) else {
            let is_bare = next.devices.is_empty() && next.device_receipt.is_none();
            need(is_bare, "first devices")?;
            need(next.signing == *signer, "first identity signer")?;
            need(
                next.id == identity_id(signer),
                "identity ID without its key",
            )?;
            past.add_keys(&next.party());
            return Ok(());
        };
        need(next.id == before.id, "identity ID changed")?;
        need(before.signing == *signer, "identity succession")?;
        need(next.home == before.home, "home changed")?;
        let keeps_keys = next.has_keys_of(before);
        self.check_devices(before, next, keeps_keys, past)?;
        let same_opening = next.code.opening == before.code.opening;
        let same_proving = next.code.proving == before.code.proving;
        need(same_opening == same_proving, "half a new code")?;
        let stays = |device: &Device| next.devices.iter().any(|new| new.public == device.public);
        let is_complete = before.devices.iter().all(stays);
        need(
            !keeps_keys || (is_complete && same_opening),
            "removed device keeps the keys",
        )?;
        let is_new = past.add_keys(&next.party());
        need(keeps_keys || is_new, "identity keys used before")
    }

    fn check_devices(
        &self,
        before: &IdentityRecord,
        next: &IdentityRecord,
        keeps_keys: bool,
        past: &mut Past,
    ) -> Result<()> {
        let old = |device: &Device| {
            before
                .devices
                .iter()
                .find(|old| old.public == device.public)
        };
        let same_delivery = |device: &Device| old(device).is_none_or(|old| old == device);
        need(
            !keeps_keys || next.devices.iter().all(same_delivery),
            "device delivery changed",
        )?;
        let mut added = next.devices.iter().filter(|device| old(device).is_none());
        let Some(device) = added.next() else {
            return need(next.device_receipt.is_none(), "extra device receipt");
        };
        need(keeps_keys, "device added with a key change")?;
        let receipt = self.receipt(next.device_receipt.ok_or(Error::InvitationNotProven)?)?;
        let terms = &receipt.terms;
        let scope = (terms.purpose, terms.vault, terms.section);
        let home = (Purpose::Device, next.home.vault, next.home.section);
        proven(scope == home, "device invitation scope")?;
        proven(
            terms.role == 0 && !terms.history,
            "device invitation rights",
        )?;
        let (issuer, target) = self.parties(&receipt)?;
        proven(issuer == before.party(), "device inviter")?;
        proven(
            target.opening == device.public && added.next().is_none(),
            "device grant",
        )?;
        unused(
            past.proofs.insert(receipt.proof_key),
            "device invitation used",
        )
    }

    /// The issuer and the target that the terms name. Both must have signed.
    pub(super) fn parties(&self, receipt: &Receipt) -> Result<(Party, Party)> {
        let issuer = self.identity_record(receipt.terms.issuer)?.body.party();
        let target = match &receipt.terms.target {
            Target::IdentityRecord(address) => self.identity_record(*address)?.body.party(),
            Target::Device { signing, opening } => Party {
                id: issuer.id,
                signing: *signing,
                opening: **opening,
            },
        };
        proven(issuer.signing == receipt.issuer, "offer signer")?;
        proven(target.signing == receipt.target, "answer signer")?;
        Ok((issuer, target))
    }
}

/// Checks that a person has the code. The service and the challenge come from the verifier.
pub fn accepts_kit_proof(
    record: &IdentityRecord,
    proof: &[u8],
    service: &str,
    purpose: &str,
    challenge: &[u8; 32],
) -> Result<()> {
    let proof = record::open::<KitProof>(proof)?;
    let allowed = |holds, reason| ensure(holds, Error::DidNotOpen, reason);
    allowed(proof.signer == record.code.proving, "proof by another code")?;
    let proof = proof.body;
    allowed(proof.id == record.id, "proof for another person")?;
    allowed(proof.challenge == *challenge, "proof for another challenge")?;
    allowed(
        proof.service == service && proof.purpose == purpose,
        "proof for another service",
    )
}
