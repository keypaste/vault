//! A device receives one group generation. Its signing identity is independent.
use super::{
    Checkpoint, GroupKey, Scope, SigningKey,
    envelope::{OVERHEAD, Secret},
    sign,
};
use crate::{INVALID, Result, UNSUPPORTED, crypto};
use std::ffi::c_int;

const FAILURE: &str = "authentication_or_crypto_failed";
const PUBLIC: usize = 1216;
const CIPHERTEXT: usize = 1120;
const SEALED: usize = 32 + OVERHEAD;
const SIGNATURE: usize = 64;

// Version 1, method 1 uses X-Wing, XChaCha20-Poly1305 and Ed25519.
const PROFILE: &[u8; 8] = b"VLTXFR\x01\x01";

unsafe extern "C" {
    fn crypto_kem_xwing_publickeybytes() -> usize;
    fn crypto_kem_xwing_secretkeybytes() -> usize;
    fn crypto_kem_xwing_seedbytes() -> usize;
    fn crypto_kem_xwing_ciphertextbytes() -> usize;
    fn crypto_kem_xwing_sharedsecretbytes() -> usize;
    fn crypto_kem_xwing_seed_keypair(public: *mut u8, secret: *mut u8, seed: *const u8) -> c_int;
    fn crypto_kem_xwing_enc(ciphertext: *mut u8, shared: *mut u8, public: *const u8) -> c_int;
    fn crypto_kem_xwing_dec(shared: *mut u8, ciphertext: *const u8, secret: *const u8) -> c_int;
}

fn check_sizes() -> Result<()> {
    crypto::init()?;
    // SAFETY: these queries take no pointers and report the linked library's buffer sizes.
    let sizes = unsafe {
        (
            crypto_kem_xwing_publickeybytes(),
            crypto_kem_xwing_secretkeybytes(),
            crypto_kem_xwing_seedbytes(),
            crypto_kem_xwing_ciphertextbytes(),
            crypto_kem_xwing_sharedsecretbytes(),
        )
    };
    if sizes != (PUBLIC, 32, 32, CIPHERTEXT, 32) {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

fn header() -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[..8].copy_from_slice(PROFILE);
    bytes[8..12].copy_from_slice(&(CIPHERTEXT as u32).to_be_bytes());
    bytes[12..16].copy_from_slice(&(SEALED as u32).to_be_bytes());
    bytes[16..].copy_from_slice(&(SIGNATURE as u32).to_be_bytes());
    bytes
}

// The host supplies the fixed-width trust inputs independently of the packet.
fn context(
    scope: Scope,
    pin: Checkpoint,
    recipient: &[u8; PUBLIC],
    approver: &[u8; 32],
) -> Vec<u8> {
    let mut bytes = scope.context(6);
    bytes.reserve(PUBLIC + 64 + 32 + 32 + header().len() + CIPHERTEXT + SEALED + SIGNATURE);
    bytes.extend_from_slice(recipient);
    bytes.extend_from_slice(pin.address().as_bytes());
    bytes.extend_from_slice(&pin.writer());
    bytes.extend_from_slice(approver);
    bytes
}

/// A device's private X-Wing key for receiving approved group generations.
pub struct DeviceKey {
    public: [u8; PUBLIC],
    secret: Secret,
}

impl DeviceKey {
    /// Generate a fresh receiving identity, separate from the device's signing key.
    pub fn generate() -> Result<Self> {
        Self::from_seed(&Secret::random()?.0)
    }

    pub(super) fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        check_sizes()?;
        let mut public = [0; PUBLIC];
        let mut secret = Secret::empty();
        // SAFETY: the immutable seed and both distinct outputs have the checked X-Wing sizes.
        let status = unsafe {
            crypto_kem_xwing_seed_keypair(public.as_mut_ptr(), secret.0.as_mut_ptr(), seed.as_ptr())
        };
        // Keep one secret allocation only if it also holds the exact seed needed for restoration.
        if status != 0 || secret.0.as_slice() != seed {
            return Err(FAILURE);
        }
        Ok(Self { public, secret })
    }

    pub(super) fn seed(&self) -> &[u8; 32] {
        &self.secret.0
    }

    /// The sender must authenticate this complete public key before approving a transfer.
    pub fn public_key(&self) -> [u8; PUBLIC] {
        self.public
    }

    /// Supply the trusted scope, checkpoint and approver independently of the packet.
    /// Open the group at that checkpoint to check the store and its writer enrollment.
    pub fn receive(
        &self,
        packet: &[u8],
        expected: Scope,
        pin: Checkpoint,
        approver: [u8; 32],
    ) -> Result<GroupKey> {
        expected.check()?;
        if !packet.starts_with(PROFILE) {
            return Err(UNSUPPORTED);
        }
        let (signed, signature) = packet.split_last_chunk::<SIGNATURE>().ok_or(INVALID)?;
        let (prefix, sealed) = signed.split_last_chunk::<SEALED>().ok_or(INVALID)?;
        let (framing, ciphertext) = prefix.split_last_chunk::<CIPHERTEXT>().ok_or(INVALID)?;
        if framing != header() {
            return Err(INVALID);
        }
        let mut message = context(expected, pin, &self.public, &approver);
        message.extend_from_slice(signed);
        sign::verify(&approver, &message, signature)?;

        let mut shared = Secret::empty();
        // SAFETY: construction checked the key sizes and the authenticated ciphertext has exact length.
        let status = unsafe {
            crypto_kem_xwing_dec(
                shared.0.as_mut_ptr(),
                ciphertext.as_ptr(),
                self.secret.0.as_ptr(),
            )
        };
        if status != 0 {
            return Err(FAILURE);
        }
        let mut key = Secret::empty();
        let aad = &message[..message.len() - SEALED];
        shared.open(aad, sealed, key.0.as_mut_slice())?;
        if **key.0 == [0; 32] {
            return Err(INVALID);
        }
        Ok(GroupKey {
            scope: expected,
            key: key.into(),
        })
    }
}

pub(super) fn deliver(
    key: &GroupKey,
    pin: Checkpoint,
    recipient: &[u8; PUBLIC],
    approver: &SigningKey,
) -> Result<Vec<u8>> {
    key.scope.check()?;
    check_sizes()?;
    let mut ciphertext = [0; CIPHERTEXT];
    let mut shared = Secret::empty();
    // SAFETY: both outputs and the separate public key have the checked X-Wing sizes.
    let status = unsafe {
        crypto_kem_xwing_enc(
            ciphertext.as_mut_ptr(),
            shared.0.as_mut_ptr(),
            recipient.as_ptr(),
        )
    };
    if status != 0 {
        return Err(FAILURE);
    }
    let mut message = context(key.scope, pin, recipient, &approver.writer());
    let start = message.len();
    message.extend_from_slice(&header());
    message.extend_from_slice(&ciphertext);
    let sealed = shared.seal(&message, key.key.0.as_slice())?;
    message.extend_from_slice(&sealed);
    message.extend_from_slice(&approver.sign(&message)?);
    Ok(message.split_off(start))
}

#[cfg(test)]
mod tests;
