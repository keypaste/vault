//! Sign only independently reviewed device changes. The host owns sign-in and key custody.
mod intent;
mod kit;

use ed25519_dalek::{Signer, SigningKey};
use vault::{INVALID, Result};
use vault_base::crypto;
use zeroize::Zeroizing;

pub use intent::{Intent, Operation, Role};
pub use kit::OwnerKit;

fn sign(key: &SigningKey, message: &[u8]) -> Result<[u8; 64]> {
    let signature = key.try_sign(message).map_err(|_| INVALID)?;
    Ok(signature.to_bytes())
}

/// A request and membership proof key, separate from the device's content signing key.
pub struct DeviceProof(SigningKey);

impl DeviceProof {
    /// Create an ephemeral proof. For persistent devices, protect a fresh seed outside Vault.
    pub fn generate() -> Result<Self> {
        crypto::init()?;
        let mut seed = Zeroizing::new([0; 32]);
        crypto::random(seed.as_mut_slice());
        Self::from_seed(&seed)
    }

    /// Restore only from a dedicated, independently generated seed. The host clears its copy.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        if seed == &[0; 32] {
            return Err(INVALID);
        }
        Ok(Self(SigningKey::from_bytes(seed)))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) fn sign_request(&self, message: &[u8]) -> Result<[u8; 64]> {
        if !message.starts_with(b"vault-request-v1\nPOST\n") {
            return Err(INVALID);
        }
        sign(&self.0, message)
    }

    /// Confirm this device's binding or cancel its pending recovery.
    pub fn sign_proof(&self, intent: &Intent, challenge: &[u8], now: u64) -> Result<String> {
        let required = match intent.op {
            Operation::Create
            | Operation::Enroll
            | Operation::Refresh
            | Operation::Recover
            | Operation::Approve
            | Operation::Cancel => true,
            Operation::Revoke => false,
        };
        if !required || self.public_key() != intent.proof {
            return Err(INVALID);
        }
        let message = intent.message(challenge, now)?;
        Ok(crypto::hex(&sign(&self.0, &message)?))
    }

    /// The current owner's proof key authorizes enrollment and revocation only.
    pub fn sign_owner(&self, intent: &Intent, challenge: &[u8], now: u64) -> Result<String> {
        if !matches!(intent.op, Operation::Enroll | Operation::Revoke)
            || Some(self.public_key()) != intent.owner
        {
            return Err(INVALID);
        }
        let message = intent.message(challenge, now)?;
        Ok(crypto::hex(&sign(&self.0, &message)?))
    }
}

#[cfg(test)]
mod tests;
