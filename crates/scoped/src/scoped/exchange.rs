//! Optional, synthetic-only interchange through KeePassXC XML.
//!
//! A trusted local adapter opens and creates the encrypted KDBX files. The XML boundary
//! contains plaintext. Use a protected scratch space and discard it on every exit.
//! The host screens app-private fields and reviews differences before calling stage or write.
mod desktop;
mod export;
mod import;
mod report;

pub use desktop::{Input, KeePassXC};
pub use export::Export;
pub use import::Import;
pub use report::Report;

#[cfg(test)]
mod tests;
