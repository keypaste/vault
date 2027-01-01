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
            Self::Storage => "storage failure",
        })
    }
}

impl std::error::Error for Error {}

pub const MAX_BLOCK: usize = 2 << 20;
pub const MAX_UNLOCK_BOX: usize = 65_536;
pub const MAX_UNLOCK_HEADER: usize = 1_024;

/// A SHA-256 value. It is the address of a block.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash(pub [u8; 32]);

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
