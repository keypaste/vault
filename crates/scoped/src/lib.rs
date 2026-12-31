//! Scoped vault format and its storage providers.

mod contract;
#[cfg(test)]
mod interruption;
pub mod scoped;
mod store;

#[cfg(test)]
#[path = "../../../tests/support/test_dir.rs"]
mod test_dir;
