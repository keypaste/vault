//! A fresh, private folder per example. On Windows use a restricted temporary directory.
use std::{env, fs, path::Path};
use vault::{IO, Result, grouped::Keyring};

pub fn run(demonstrate: fn(&Path, Keyring) -> Result<()>) -> Result<()> {
    let keys = Keyring::new()?;
    let dir = env::temp_dir().join(format!("vault-demo-{}", keys.vault_id()));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).map_err(|_| IO)?;
    let result = demonstrate(&dir, keys);
    fs::remove_dir_all(&dir).map_err(|_| IO)?;
    result
}
