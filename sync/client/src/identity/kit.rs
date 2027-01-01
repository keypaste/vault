//! The offline kit stays with the owner. Each generation has its own encrypted grant.
use super::{Intent, Operation, sign};
use crate::journal::validate;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use vault::scoped::{Factors, GroupKey, Id, PersonalKey, Scope};
use vault::{INVALID, Result};
use vault_base::crypto;
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"vault-kit-v1.";
const CODE_BYTES: usize = 32 + 32 + 32;
const CODE_TEXT: usize = CODE_BYTES / 3 * 4;
const GRANT_BYTES: usize = 24 + 32 + crypto::TAG;

fn group_ids(scope: Scope) -> Result<[Id; 3]> {
    validate(scope)?;
    Ok([scope.owner, scope.vault, scope.group])
}

/// One offline recovery authority for an owner, vault and group across rotations.
/// Its signing seed and secret key-file bytes are independent. Never send this kit to a service.
pub struct OwnerKit {
    group: [Id; 3],
    code: Box<Zeroizing<[u8; CODE_BYTES]>>,
}

impl OwnerKit {
    fn empty(scope: Scope) -> Result<Self> {
        crypto::init()?;
        Ok(Self {
            group: group_ids(scope)?,
            code: Box::new(Zeroizing::new([0; CODE_BYTES])),
        })
    }

    // This checksum detects transcription mistakes. The host independently pins the public key.
    fn checksum(&self) -> Result<[u8; 32]> {
        let seed = &self.code[..32];
        let file = &self.code[32..64];
        if seed == [0; 32] || file == [0; 32] || seed == file {
            return Err(INVALID);
        }
        let mut input = Zeroizing::new([0; 48 + 64]);
        for (slot, id) in input.as_chunks_mut::<16>().0.iter_mut().zip(self.group) {
            slot.copy_from_slice(id.bytes());
        }
        input[48..].copy_from_slice(&self.code[..64]);
        crypto::sha256(input.as_slice())
    }

    /// Issue once when creating the group. Read back the protected export before publishing.
    pub fn generate(scope: Scope) -> Result<Self> {
        let mut kit = Self::empty(scope)?;
        crypto::random(&mut kit.code[..32]);
        crypto::random(&mut kit.code[32..64]);
        let check = kit.checksum()?;
        kit.code[64..].copy_from_slice(&check);
        Ok(kit)
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(self.code.first_chunk().expect("fixed signing seed"))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// The returned ASCII bytes are the complete offline secret. The host protects every copy.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut text = Zeroizing::new(vec![0; PREFIX.len() + CODE_TEXT]);
        text[..PREFIX.len()].copy_from_slice(PREFIX);
        URL_SAFE_NO_PAD
            .encode_slice(self.code.as_slice(), &mut text[PREFIX.len()..])
            .expect("fixed encoded kit length");
        text
    }

    /// Supply the group and kit public key independently. The host clears the input bytes.
    pub fn import(bytes: &[u8], scope: Scope, expected_kit: [u8; 32]) -> Result<Self> {
        let text = bytes.strip_prefix(PREFIX).ok_or(INVALID)?;
        if text.len() != CODE_TEXT {
            return Err(INVALID);
        }
        let mut kit = Self::empty(scope)?;
        let size = URL_SAFE_NO_PAD
            .decode_slice(text, kit.code.as_mut_slice())
            .map_err(|_| INVALID)?;
        if size != CODE_BYTES
            || kit.checksum()? != kit.code[64..]
            || kit.public_key() != expected_kit
        {
            return Err(INVALID);
        }
        Ok(kit)
    }

    /// Authorize group creation, temporary recovery access or its exact rotating successor.
    pub fn sign_kit(&self, intent: &Intent, challenge: &[u8], now: u64) -> Result<String> {
        if !matches!(
            intent.op,
            Operation::Create | Operation::Recover | Operation::Approve
        ) || group_ids(intent.scope)? != self.group
            || self.public_key() != intent.recovery_key
        {
            return Err(INVALID);
        }
        let message = intent.message(challenge, now)?;
        Ok(crypto::hex(&sign(&self.signing_key(), &message)?))
    }

    // Bind the personal envelope to this kit's public signing identity as well as its secret factor.
    fn key_file(&self, scope: Scope) -> Result<Zeroizing<[u8; 64]>> {
        if group_ids(scope)? != self.group {
            return Err(INVALID);
        }
        let mut file = Zeroizing::new([0; 64]);
        file[..32].copy_from_slice(&self.code[32..64]);
        file[32..].copy_from_slice(&self.public_key());
        Ok(file)
    }

    /// Retain this encrypted envelope and grant with the host's corresponding trusted checkpoint.
    pub fn wrap_group(&self, key: &GroupKey) -> Result<Vec<u8>> {
        let scope = key.scope();
        let file = self.key_file(scope)?;
        let (personal, mut envelope) =
            PersonalKey::create(scope.owner, scope.vault, &factors(&file))?;
        envelope.extend_from_slice(&personal.wrap_group(key)?);
        Ok(envelope)
    }

    /// Open only the independently trusted group generation. Authenticate its checkpoint on open.
    pub fn open_group(&self, bytes: &[u8], scope: Scope) -> Result<GroupKey> {
        let file = self.key_file(scope)?;
        let (envelope, grant) = bytes.split_last_chunk::<GRANT_BYTES>().ok_or(INVALID)?;
        let personal = PersonalKey::unlock(envelope, scope.owner, scope.vault, &factors(&file))?;
        personal.open_group(grant, scope)
    }
}

fn factors(file: &[u8; 64]) -> Factors<'_> {
    Factors {
        password: None,
        key_file: Some(file),
        hardware: None,
    }
}
