//! Results, limits and identifiers that every module shares.
use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    DidNotOpen,
    LastKnownSaveNeeded,
    Locked,
    NotAllowed,
    OutOfDate,
    Clash,
    Missing,
    Damaged(Place),
    TooLarge,
    NeedsNewerApp,
    MaybeSaved,
    OlderThanLastSeen,
    DoesNotMatchLastSeen,
    InvitationNotProven,
    InvitationExpiredOrUsed,
    MoreOwnersMustSign,
    InvalidInput,
    /// Another process uses the file for longer than the engine waits. Try again later.
    Busy,
    Storage,
}

/// Where the damage is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place {
    /// The bytes that the caller gave. The caller knows where they came from.
    Input,
    File,
    /// A head that the format does not have.
    HeadName,
    Head(HeadName),
    Block(Hash),
}

impl Error {
    /// Names the place of damage that was found in given bytes.
    pub fn at(self, place: Place) -> Self {
        match self {
            Self::Damaged(Place::Input) => Self::Damaged(place),
            other => other,
        }
    }

    /// The same fault in stored data. Out of date or a missing vote is then damage, because no
    /// command of this person caused it.
    pub(crate) fn stored_at(self, place: Place) -> Self {
        match self {
            Self::OutOfDate
            | Self::MoreOwnersMustSign
            | Self::InvitationNotProven
            | Self::InvitationExpiredOrUsed => Self::Damaged(place),
            other => other.at(place),
        }
    }
}

/// Refuses what breaks a rule. Each rule has its own reason, which the tests compare.
pub(crate) fn need(holds: bool, reason: &'static str) -> Result<()> {
    ensure(holds, Error::Damaged(Place::Input), reason)
}

/// As `need`, for a rule with another result than damage.
pub(crate) fn ensure(holds: bool, error: Error, reason: &'static str) -> Result<()> {
    if holds {
        return Ok(());
    }
    refusal(reason);
    Err(error)
}

pub(crate) fn refusal(reason: &'static str) -> Error {
    #[cfg(test)]
    crate::testing::note(reason);
    let _ = reason;
    Error::Damaged(Place::Input)
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DidNotOpen => "did not open",
            Self::LastKnownSaveNeeded => "last known save needed",
            Self::Locked => "locked",
            Self::NotAllowed => "not allowed",
            Self::OutOfDate => "out of date",
            Self::Clash => "clash",
            Self::Missing => "missing",
            Self::Damaged(_) => "damaged",
            Self::TooLarge => "too large",
            Self::NeedsNewerApp => "needs newer app",
            Self::MaybeSaved => "maybe saved",
            Self::OlderThanLastSeen => "older than last seen",
            Self::DoesNotMatchLastSeen => "does not match last seen",
            Self::InvitationNotProven => "invitation not proven",
            Self::InvitationExpiredOrUsed => "invitation expired or used",
            Self::MoreOwnersMustSign => "more owners must sign",
            Self::InvalidInput => "invalid input",
            Self::Busy => "busy",
            Self::Storage => "storage failure",
        })
    }
}

impl std::error::Error for Error {}

pub const MAX_BLOCK: usize = 2 << 20;
pub const MAX_UNLOCK_BOX: usize = 65_536;
pub const MAX_UNLOCK_HEADER: usize = 1_024;
/// In the chain of an identity or owner.
pub const MAX_RECORDS: usize = 4_096;
pub const MAX_DEVICES: usize = 32;
pub const MAX_MEMBERS: usize = 256;
pub const MAX_HISTORY_LIMIT: u64 = 1_000;
pub const MAX_LISTED_BLOCKS: usize = 60_000;
pub const MAX_NODE: usize = 11_264;
pub const MAX_ROWS: usize = 64;
pub const MAX_CURRENT_VERSIONS: usize = 16;
pub const MAX_EARLIER: usize = 1_016;
pub const MAX_ERASED: usize = 1_024;
pub const MAX_LIST: usize = 256;
pub const MAX_TEXT: usize = 4_096;
pub const MAX_SUMMARY: usize = 262_144;
pub const MAX_FILE: u64 = 1 << 30;
pub const PIECE: usize = 262_144;

/// A SHA-256 value. It is the address of a block.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The hash of the first owner record.
pub type VaultId = Hash;
/// The hash of the first access list.
pub type SectionId = Hash;
/// A hash of the first signing key of an identity or organization.
pub type IdentityId = Hash;

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The ID of an item, field or file. It is never all zero.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Id([u8; 16]);

impl Id {
    pub fn new(bytes: [u8; 16]) -> Result<Self> {
        if bytes == [0; 16] {
            return Err(Error::InvalidInput);
        }
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// A step of 8 bytes and 16 random bytes. A later version of an item has a greater ID.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VersionId([u8; 24]);

impl VersionId {
    pub fn new(bytes: [u8; 24]) -> Result<Self> {
        let id = Self(bytes);
        if id.step() == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(id)
    }

    pub fn bytes(&self) -> &[u8; 24] {
        &self.0
    }

    pub fn step(&self) -> u64 {
        let [a, b, c, d, e, f, g, h, ..] = self.0;
        u64::from_be_bytes([a, b, c, d, e, f, g, h])
    }
}

/// Where stored blocks and heads come from. A block matches its address.
pub trait Source {
    fn block(&self, address: Hash) -> Result<Vec<u8>>;
    fn head(&self, name: HeadName) -> Result<Option<Vec<u8>>>;

    /// Says if the votes for an owner record are enough. `enough` gives those that count.
    fn has_votes(&self, record: Hash, enough: &CountVotes<'_>) -> Result<bool> {
        let votes = self.head(HeadName::Votes(record))?.unwrap_or_default();
        Ok(enough(&[&votes])?.is_some())
    }
}

/// Counts the votes of several lists together. If they are enough, it gives them as one list.
pub type CountVotes<'a> = dyn Fn(&[&[u8]]) -> Result<Option<Vec<u8>>> + 'a;

/// A named value in a vault file.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HeadName {
    Identity,
    UnlockBox,
    Owner(VaultId),
    Section(SectionId),
    Draft(SectionId),
    Votes(Hash),
}
