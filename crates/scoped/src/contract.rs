//! The persistence contract used by the engine and implemented by storage providers.

use vault_base::Result;

/// Group IDs are random values encoded as 32 lowercase hex digits. Object IDs
/// are lowercase SHA-256 hex digests of the exact ciphertext. Each object must
/// contain at least one byte and at most 8 MiB plus 128 bytes.
pub trait Store {
    /// Read and check the size and digest of an immutable object. Return [IO](vault_base::IO) if absent.
    fn get(&self, object: &str) -> Result<Vec<u8>>;

    /// Read an object without relying on uncommitted staging. Transactional
    /// stores and their adapters must override this for saved-copy merges.
    fn get_published(&self, object: &str) -> Result<Vec<u8>> {
        self.get(object)
    }

    /// Stage an immutable object. Repeating an identical upload succeeds.
    /// A transactional provider may keep unpublished objects private to this
    /// handle until compare_exchange makes the objects and head durable together.
    fn put(&self, object: &str, bytes: &[u8]) -> Result<()>;

    /// Return the published object ID. Only an absent head yields `None`.
    fn head(&self, group: &str) -> Result<Option<String>>;

    /// True for historical snapshots. A current-value operation must not rely
    /// on the head of a backup. Adapters around a store should forward this.
    fn historical(&self) -> bool {
        false
    }

    /// Confirm durable visibility after an interrupted save. Providers that can
    /// return a volatile head must override this and finish their flush first.
    fn confirmed_head(&self, group: &str) -> Result<Option<String>> {
        self.head(group)
    }

    /// Publish an existing object atomically if the head still matches.
    /// All uploads for the change must be durable before reporting success.
    /// A mismatch returns [STALE](vault_base::STALE). After [COMMIT_UNCERTAIN](vault_base::COMMIT_UNCERTAIN), use [Self::confirmed_head].
    fn compare_exchange(&self, group: &str, expected: Option<&str>, next: &str) -> Result<()>;
}
