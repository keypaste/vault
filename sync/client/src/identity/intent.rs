//! Only the challenge ID and bounded expiry originate at the identity service.
use crate::journal::{MAX_SEQ, validate};
use serde::Deserialize;
use serde_json::{Value, json};
use vault::scoped::Scope;
use vault::{INVALID, Result};
use vault_base::{crypto, data::object_members};

const MAX_TIME: u64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Create,
    Enroll,
    Revoke,
    Refresh,
    Recover,
    Approve,
    Cancel,
}

impl Operation {
    fn wire(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Enroll => "enroll",
            Self::Revoke => "revoke",
            Self::Refresh => "refresh",
            Self::Recover => "recover",
            Self::Approve => "approve",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Owner,
    Reader,
    Writer,
    Recovery,
}

impl Role {
    fn wire(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Reader => "reader",
            Self::Writer => "writer",
            Self::Recovery => "recovery",
        }
    }
}

/// Freeze these fields from trusted local state before beginning a management operation.
/// `owner` is the current owner's proof key. `proof` and `writer` identify the target.
#[derive(Clone, Copy)]
pub struct Intent {
    pub op: Operation,
    pub scope: Scope,
    pub sequence: u64,
    pub head: Option<[u8; 32]>,
    pub owner: Option<[u8; 32]>,
    pub recovery_key: [u8; 32],
    pub proof: [u8; 32],
    pub writer: [u8; 32],
    pub role: Role,
    pub token_hash: [u8; 32],
    pub next: Option<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Challenge {
    id: String,
    op: String,
    scope: String,
    generation: String,
    sequence: u64,
    // Every nullable field must be present, including when its value is null.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    head: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    owner: Option<String>,
    recovery_key: String,
    proof: String,
    writer: String,
    role: String,
    token_hash: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next: Option<String>,
    expires_at: u64,
}

impl Intent {
    fn check(&self) -> Result<()> {
        validate(self.scope)?;
        if self.sequence > MAX_SEQ
            || (self.sequence == 0) != self.head.is_none()
            || (self.op == Operation::Approve) != self.next.is_some()
            || self.next.is_some() && self.next == self.head
            || [self.proof, self.writer, self.recovery_key].contains(&[0; 32])
            || self.proof == self.writer
            || [self.proof, self.writer].contains(&self.recovery_key)
            || self
                .owner
                .is_some_and(|key| [self.writer, self.recovery_key, [0; 32]].contains(&key))
            || (self.role == Role::Owner) != (self.owner == Some(self.proof))
        {
            return Err(INVALID);
        }
        let allowed = match self.op {
            Operation::Create => {
                self.scope.generation == 1 && self.sequence == 0 && self.role == Role::Owner
            }
            Operation::Enroll => {
                self.owner.is_some() && matches!(self.role, Role::Reader | Role::Writer)
            }
            Operation::Revoke => self.owner.is_some() && self.role != Role::Owner,
            Operation::Refresh => self.role != Role::Recovery,
            Operation::Recover | Operation::Approve | Operation::Cancel => {
                self.head.is_some() && self.role == Role::Recovery
            }
        };
        allowed.then_some(()).ok_or(INVALID)
    }

    fn area(&self) -> String {
        let scope = self.scope;
        format!(
            "{}/{}/{}",
            scope.owner.hex(),
            scope.vault.hex(),
            scope.group.hex()
        )
    }

    /// Send only the public request fields accepted by the host's identity adapter.
    pub fn begin(&self) -> Result<Value> {
        self.check()?;
        let mut request = json!({
            "op": self.op.wire(), "scope": self.area(),
            "proof": crypto::hex(&self.proof), "writer": crypto::hex(&self.writer),
        });
        match self.op {
            Operation::Create => request["recoveryKey"] = json!(crypto::hex(&self.recovery_key)),
            Operation::Enroll => request["role"] = json!(self.role.wire()),
            Operation::Approve => request["next"] = json!(crypto::hex(&self.next.ok_or(INVALID)?)),
            _ => {}
        }
        Ok(request)
    }

    pub(super) fn message(&self, raw: &[u8], now: u64) -> Result<Vec<u8>> {
        self.check()?;
        if raw.len() > 4096 {
            return Err(INVALID);
        }
        let mut de = serde_json::Deserializer::from_slice(raw);
        let c: Challenge = object_members(&mut de).map_err(|_| INVALID)?;
        de.end().map_err(|_| INVALID)?;
        crypto::unhex::<32>(&c.id)?;
        if now == 0
            || c.expires_at > MAX_TIME
            || c.expires_at <= now
            || c.expires_at - now > 120
            || c.op != self.op.wire()
            || c.scope != self.area()
            || c.generation != self.scope.generation.to_string()
            || c.sequence != self.sequence
            || c.head != self.head.map(|key| crypto::hex(&key))
            || c.owner != self.owner.map(|key| crypto::hex(&key))
            || c.recovery_key != crypto::hex(&self.recovery_key)
            || c.proof != crypto::hex(&self.proof)
            || c.writer != crypto::hex(&self.writer)
            || c.role != self.role.wire()
            || c.token_hash != crypto::hex(&self.token_hash)
            || c.next != self.next.map(|key| crypto::hex(&key))
        {
            return Err(INVALID);
        }
        // Keep the exact fixed array order in identityBytes, independent of object member order.
        serde_json::to_vec(&(
            "vault-identity-v1",
            c.id,
            c.op,
            c.scope,
            c.generation,
            c.sequence,
            c.head,
            c.owner,
            c.recovery_key,
            c.proof,
            c.writer,
            c.role,
            c.token_hash,
            c.next,
            c.expires_at,
        ))
        .map_err(|_| INVALID)
    }
}
