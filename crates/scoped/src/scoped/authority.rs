//! Trust comes from the host's enrolled writers and independently retained checkpoint.
use super::envelope::Bytes;
use vault_base::object;
use vault_base::{INVALID, Result, crypto};

pub(super) const MAX_WRITERS: usize = 4096;
const WRONG_WRITER: &str = "writer_not_trusted";

/// Trusted inputs from the host. A group secret confers no signing authority.
#[derive(Clone)]
pub struct Writers {
    keys: Vec<[u8; 32]>,
    stamp: Bytes<32>,
}

impl Writers {
    /// Change the authority revision whenever the trusted enrollment changes.
    pub fn new(revision: u64, mut keys: Vec<[u8; 32]>) -> Result<Self> {
        if revision == 0 || keys.is_empty() || keys.len() > MAX_WRITERS {
            return Err(INVALID);
        }
        keys.sort_unstable();
        if keys[0] == [0; 32] || keys.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(INVALID);
        }
        let mut input = Vec::with_capacity(8 + 32 * keys.len());
        input.extend_from_slice(&revision.to_be_bytes());
        for key in &keys {
            input.extend_from_slice(key);
        }
        crypto::init()?;
        Ok(Self {
            keys,
            stamp: Bytes(crypto::sha256(&input)?),
        })
    }

    pub(super) fn stamp(&self) -> Bytes<32> {
        self.stamp
    }

    pub(super) fn check_stamp(&self, stamp: Bytes<32>) -> Result<()> {
        (stamp == self.stamp).then_some(()).ok_or(WRONG_WRITER)
    }

    pub(super) fn check(&self, key: &[u8; 32]) -> Result<()> {
        self.keys
            .binary_search(key)
            .map(|_| ())
            .map_err(|_| WRONG_WRITER)
    }
}

object! {
    #[fields(pub(self))]
    /// Retain the accepted version and signer independently of the object store.
    #[derive(Copy, Debug)]
    pub struct Checkpoint {
        head: Bytes<32>,
        writer: Bytes<32>,
    }
}

impl Checkpoint {
    /// Construct a checkpoint from independently supplied bytes. Authenticate it on open.
    pub fn from_parts(head: [u8; 32], writer: [u8; 32]) -> Self {
        Self {
            head: Bytes(head),
            writer: Bytes(writer),
        }
    }

    pub fn digest(self) -> [u8; 32] {
        self.head.0
    }

    pub fn address(self) -> String {
        self.head.hex()
    }
    pub fn writer(self) -> [u8; 32] {
        self.writer.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_json_requires_named_members() {
        let array = serde_json::to_vec(&(Bytes([1; 32]), Bytes([2; 32]))).unwrap();
        assert!(serde_json::from_slice::<Checkpoint>(&array).is_err());
    }
}
