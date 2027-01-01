//! The host must keep its trusted receipts separate from the vault and from the service.
use std::path::Path;
use vault::{
    INVALID, Result,
    scoped::{Checkpoint, Scope},
};
use vault_base::{COMMIT_UNCERTAIN, STALE, object};

mod storage;
use storage::Storage;
pub(crate) const MAX_SEQ: u64 = 9_007_199_254_740_991;

object! {
    /// Bind a separately trusted vault checkpoint to its exact server generation and sequence.
    #[derive(Copy,Debug)]
    pub struct Receipt {
        scope:Scope,
        pin:Checkpoint,
        sequence:u64,
    }
}
object! {
    #[derive(Copy)]
    pub(crate) struct Attempt {
        next:Receipt,
        // Empty only when installing an already verified download.
        #[serde(deserialize_with="serde::Deserialize::deserialize")]
        batch:Option<vault::scoped::Id>,
        #[serde(deserialize_with="serde::Deserialize::deserialize")]
        proof:Option<[u8;32]>,
    }
}
object! {
    #[derive(Copy)]
    struct State {
        version:u8,
        scope:Scope,
        #[serde(deserialize_with="serde::Deserialize::deserialize")]
        accepted:Option<Receipt>,
        #[serde(deserialize_with="serde::Deserialize::deserialize")]
        pending:Option<Attempt>,
    }
}

pub(crate) fn validate(scope: Scope) -> Result<()> {
    if !(1..=i64::MAX as u64).contains(&scope.generation)
        || scope.owner == scope.vault
        || scope.owner == scope.group
        || scope.vault == scope.group
    {
        return Err(INVALID);
    }
    Ok(())
}

impl Receipt {
    pub(crate) fn valid(self) -> Result<()> {
        validate(self.scope)?;
        if self.pin.writer() == [0; 32] || !(1..=MAX_SEQ).contains(&self.sequence) {
            return Err(INVALID);
        }
        Ok(())
    }
}

impl State {
    fn validate(&self) -> Result<()> {
        validate(self.scope)?;
        if self.version != 1 {
            return Err(INVALID);
        }
        if let Some(old) = self.accepted {
            old.valid()?;
            if old.scope != self.scope {
                return Err(INVALID);
            }
        } else if self.scope.generation != 1 {
            return Err(INVALID);
        }
        if let Some(attempt) = self.pending {
            let proposed = attempt.next;
            proposed.valid()?;
            let mut expected = self.scope;
            let rotate = proposed.scope.generation != expected.generation;
            if rotate {
                if self.accepted.is_none() || attempt.batch.is_none() {
                    return Err(INVALID);
                }
                expected.generation += 1;
            }
            if expected != proposed.scope
                || attempt.batch.is_some() != attempt.proof.is_some()
                || attempt
                    .proof
                    .is_some_and(|proof| proof == [0; 32] || proof == proposed.pin.writer())
                || proposed.sequence != self.accepted.map_or(1, |old| old.sequence + 1)
                || self
                    .accepted
                    .is_some_and(|old| old.pin.digest() == proposed.pin.digest())
            {
                return Err(INVALID);
            }
        }
        Ok(())
    }
}

/// An exclusive directory for a single independently trusted receipt and any in-flight change.
/// Keep it separate from the encrypted storage directory. The host must prevent rollback of both.
pub struct Journal {
    storage: Storage,
    state: State,
    uncertain: bool,
}
impl Journal {
    /// Create once, using a fresh empty group or a receipt trusted through a separate channel.
    pub fn create(dir: &Path, scope: Scope, initial: Option<Receipt>) -> Result<Self> {
        let state = State {
            version: 1,
            scope,
            accepted: initial,
            pending: None,
        };
        state.validate()?;
        let storage = Storage::lock(dir)?;
        storage.create(&state)?;
        Ok(Self {
            storage,
            state,
            uncertain: false,
        })
    }
    pub fn open(dir: &Path, expected: Scope) -> Result<Self> {
        let storage = Storage::lock(dir)?;
        let state = storage.open()?;
        if state.scope != expected && state.pending.is_none_or(|p| p.next.scope != expected) {
            return Err(STALE);
        }
        Ok(Self {
            storage,
            state,
            uncertain: false,
        })
    }
    pub fn scope(&self) -> Scope {
        self.state.scope
    }
    pub fn accepted(&self) -> Option<Receipt> {
        self.state.accepted
    }
    pub fn pending(&self) -> Option<Receipt> {
        self.state.pending.map(|p| p.next)
    }
    pub(crate) fn attempt(&self) -> Result<Attempt> {
        if self.uncertain {
            return Err(COMMIT_UNCERTAIN);
        }
        self.state.pending.ok_or(INVALID)
    }
    pub(crate) fn settled(&self) -> Result<Option<Receipt>> {
        if self.uncertain || self.state.pending.is_some() {
            return Err(COMMIT_UNCERTAIN);
        }
        Ok(self.accepted())
    }
    pub(crate) fn prepare(&mut self, attempt: Attempt) -> Result<()> {
        self.settled()?;
        self.replace(State {
            pending: Some(attempt),
            ..self.state
        })
    }
    pub(crate) fn finish(&mut self, observed: Option<Receipt>) -> Result<()> {
        let attempt = self.attempt()?;
        if observed != self.accepted() && observed != Some(attempt.next) {
            return Err(STALE);
        }
        self.replace(State {
            accepted: observed,
            pending: None,
            scope: observed.map_or(self.scope(), |r| r.scope),
            version: 1,
        })
    }
    fn replace(&mut self, next: State) -> Result<()> {
        next.validate()?;
        let result = self.storage.replace(&self.state, &next);
        if result == Err(COMMIT_UNCERTAIN) {
            self.uncertain = true
        }
        result?;
        self.state = next;
        Ok(())
    }
}
#[cfg(test)]
mod tests;
