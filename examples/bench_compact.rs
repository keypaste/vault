//! Synthetic compact subprocess for tools/compare.py.
mod benchmark;
use std::error::Error;
use std::path::Path;
use vault::compact::CompactVault as Vault;

fn convert(source: &Path, destination: &Path, key: &[u8]) -> Result<(), Box<dyn Error>> {
    let original = vault::Vault::open(source, key)?;
    let metadata = serde_json::to_vec(&original.inspect())?;
    Vault::convert(original).save_as(destination, key)?;
    let converted = Vault::open(destination, key)?;
    if serde_json::to_vec(&converted.inspect())? != metadata {
        return Err("conversion changed record metadata or identities".into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    benchmark::run(Some(convert))
}
