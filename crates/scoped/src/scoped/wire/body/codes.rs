//! Stable wire values shared by the reader and writer.
use crate::scoped::metadata::{FieldType, ItemKind};
use vault_base::{Result, UNSUPPORTED};

// Wire numbers are explicit so declaration order cannot change the stored meaning.
macro_rules! codes {
    ($type:ident, $encode:ident, $decode:ident, $($variant:ident = $code:literal),+ $(,)?) => {
        pub(super) fn $encode(kind: $type) -> u64 {
            match kind { $($type::$variant => $code),+ }
        }
        pub(super) fn $decode(code: u64) -> Result<$type> {
            match code { $($code => Ok($type::$variant),)+ _ => Err(UNSUPPORTED) }
        }
    }
}

codes!(
    ItemKind,
    item_code,
    item_kind,
    Unclassified = 0,
    Login = 1,
    ApiKey = 2,
    Database = 3,
    Server = 4,
    SecureNote = 5,
    Card = 6,
    Identity = 7,
    SshKey = 8,
    Wifi = 9,
    Project = 10,
    Folder = 11,
    TrashFolder = 12,
    ProjectDefinition = 13,
    Environment = 14,
);

codes!(
    FieldType,
    field_code,
    field_type,
    Text = 0,
    Secret = 1,
    Url = 2,
    Email = 3,
    Date = 4,
    Note = 5,
    Otp = 6,
    Checkbox = 7,
    File = 8,
    Passkey = 9,
    PrivateKey = 10,
    Certificate = 11,
    Reference = 12,
);
