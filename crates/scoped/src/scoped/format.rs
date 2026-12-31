//! Signed headers choose the catalog, pages and record encoding together.
use vault_base::{Result, UNSUPPORTED};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Bodies {
    #[default]
    Json,
    Cbor(CborBody),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CborBody {
    Full,
    CompactLogin,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Pages {
    #[default]
    Scoped4,
    Records,
    Scoped5,
    CompactLogin,
    #[cfg(vault_lab_zstd)]
    CompactZstd,
}

impl Pages {
    pub(super) fn format(self) -> Format {
        match self {
            Self::Scoped4 => Format::Scoped4,
            Self::Records => Format::CborRecords,
            Self::Scoped5 => Format::Scoped5,
            Self::CompactLogin => Format::CompactLogin,
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => Format::CompactZstd,
        }
    }

    pub(super) fn uses_writer_table(self) -> bool {
        !matches!(self, Self::Scoped4 | Self::Records)
    }

    pub(super) fn frame_overhead(self) -> usize {
        #[cfg(vault_lab_zstd)]
        if self == Self::CompactZstd {
            return vault_base::zstd::HEADER;
        }
        0
    }

    pub(super) fn current_tag(self) -> u8 {
        match self {
            Self::Scoped4 | Self::Records => 7,
            Self::Scoped5 => 9,
            Self::CompactLogin => 11,
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => 13,
        }
    }

    pub(super) fn history_tag(self) -> u8 {
        match self {
            Self::Scoped4 | Self::Records => 8,
            Self::Scoped5 => 10,
            Self::CompactLogin => 12,
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => 14,
        }
    }
}

/// An authenticated storage profile. Choose one when creating a vault.
/// Ordinary edits, copies and password changes keep the original profile.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// One JSON index with JSON records and a JSON catalog.
    #[default]
    Scoped3,
    /// Draft paged CBOR index with JSON records and a JSON catalog.
    Scoped4,
    /// Experimental paged index with CBOR records and a JSON catalog.
    CborRecords,
    /// Draft CBOR catalog, records and pages with page-local writer references.
    Scoped5,
    /// Opt-in CBOR candidate with lossless short forms for eligible logins.
    CompactLogin,
    /// Local study only. Compact logins with independently framed index pages.
    #[cfg(vault_lab_zstd)]
    CompactZstd,
}

impl Format {
    const ALL: &'static [Self] = &[
        Self::Scoped3,
        Self::Scoped4,
        Self::CborRecords,
        Self::Scoped5,
        Self::CompactLogin,
        #[cfg(vault_lab_zstd)]
        Self::CompactZstd,
    ];

    pub(super) fn pages(self) -> Option<Pages> {
        match self {
            Self::Scoped3 => None,
            Self::Scoped4 => Some(Pages::Scoped4),
            Self::CborRecords => Some(Pages::Records),
            Self::Scoped5 => Some(Pages::Scoped5),
            Self::CompactLogin => Some(Pages::CompactLogin),
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => Some(Pages::CompactZstd),
        }
    }

    pub(super) fn bodies(self) -> Bodies {
        match self {
            Self::Scoped3 | Self::Scoped4 => Bodies::Json,
            Self::CborRecords | Self::Scoped5 => Bodies::Cbor(CborBody::Full),
            Self::CompactLogin => Bodies::Cbor(CborBody::CompactLogin),
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => Bodies::Cbor(CborBody::CompactLogin),
        }
    }

    pub(super) fn has_cbor_catalog(self) -> bool {
        !matches!(self, Self::Scoped3 | Self::Scoped4 | Self::CborRecords)
    }

    pub(super) const fn update(self) -> &'static [u8; 8] {
        match self {
            Self::Scoped3 => b"VLTUPD\x03\x01",
            Self::Scoped4 => b"VLTUPD\x04\x01",
            Self::CborRecords => b"VLTUPD\x84\x01",
            Self::Scoped5 => b"VLTUPD\x05\x01",
            Self::CompactLogin => b"VLTUPD\x85\x01",
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => b"VLTUPD\x86\x01",
        }
    }

    pub(super) const fn catalog(self) -> &'static [u8; 8] {
        match self {
            Self::Scoped3 => b"VLTOWN\x01\x01",
            Self::Scoped4 => b"VLTOWN\x02\x01",
            Self::CborRecords => b"VLTOWN\x82\x01",
            Self::Scoped5 => b"VLTOWN\x05\x01",
            Self::CompactLogin => b"VLTOWN\x85\x01",
            #[cfg(vault_lab_zstd)]
            Self::CompactZstd => b"VLTOWN\x86\x01",
        }
    }

    pub(super) fn from_update(packet: &[u8]) -> Result<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|f| packet.starts_with(f.update()))
            .ok_or(UNSUPPORTED)
    }

    pub(super) fn from_catalog(packet: &[u8]) -> Result<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|f| packet.starts_with(f.catalog()))
            .ok_or(UNSUPPORTED)
    }
}

#[test]
fn compact_login_has_distinct_signed_headers_and_page_contexts() -> Result<()> {
    let profile = Format::CompactLogin;
    assert_eq!(Format::from_update(b"VLTUPD\x85\x01")?, profile);
    assert_eq!(Format::from_catalog(b"VLTOWN\x85\x01")?, profile);
    let pages = profile.pages().unwrap();
    assert_eq!(pages.current_tag(), 11);
    assert_eq!(pages.history_tag(), 12);
    assert!(profile.bodies() == Bodies::Cbor(CborBody::CompactLogin));
    Ok(())
}
