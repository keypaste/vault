//! Only the optional study binary recognizes the framed index.
use vault_base::{Result, UNSUPPORTED};
use zeroize::Zeroizing;

const RAW: &[u8; 8] = b"VLTSET\x01\x01";
#[cfg(vault_lab_zstd)]
const FRAMED: &[u8; 8] = b"VLTSET\x01\x02";

#[derive(Clone, Copy)]
pub(super) enum Profile {
    Raw,
    #[cfg(vault_lab_zstd)]
    Framed,
}

type Bytes = Zeroizing<Vec<u8>>;

impl Profile {
    pub fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Raw => RAW,
            #[cfg(vault_lab_zstd)]
            Self::Framed => FRAMED,
        }
    }

    pub fn read(envelope: &[u8]) -> Result<Self> {
        if envelope.starts_with(RAW) {
            return Ok(Self::Raw);
        }
        #[cfg(vault_lab_zstd)]
        if envelope.starts_with(FRAMED) {
            return Ok(Self::Framed);
        }
        Err(UNSUPPORTED)
    }

    pub fn frame(self, clear: Bytes) -> Result<Bytes> {
        match self {
            Self::Raw => Ok(clear),
            #[cfg(vault_lab_zstd)]
            Self::Framed => vault_base::zstd::encode(&clear),
        }
    }

    pub fn expand(self, frame: Bytes) -> Result<Bytes> {
        match self {
            Self::Raw => Ok(frame),
            #[cfg(vault_lab_zstd)]
            Self::Framed => vault_base::zstd::Decoder::default().decode(&frame, vault_base::LIMIT),
        }
    }
}
