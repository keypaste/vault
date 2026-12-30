//! A fresh synthetic fixture for native ABI tests. No imported data or real credentials.
use std::{env, fs, path::PathBuf};
use vault::{
    INVALID, IO, Result,
    scoped::{DirectoryStore, Factors, Id, OwnedVault, Record, Search},
};

fn main() -> Result<()> {
    let directory = PathBuf::from(env::args_os().nth(1).ok_or(INVALID)?);
    let path = directory.join("store");
    let create = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create.create(&directory).map_err(|_| IO)?;
    create.create(&path).map_err(|_| IO)?;
    let store = DirectoryStore::open(&path)?;
    let owner = Id::random()?;
    let vault = Id::random()?;
    let factors = Factors::password(b"synthetic password");
    let (mut root, first) = OwnedVault::create(&store, owner, vault, &factors)?;
    root.publish()?;
    let other = root.add_group(&factors)?;
    let (signer, mut groups) = root.unlock(&factors, &[first, other])?;
    for (group, title) in groups.iter_mut().zip(["Demo login", "Separate login"]) {
        for name in [title, "Duplicate", "Duplicate"] {
            let mut row = Record::new(Search::new(name))?;
            row.add_field("Password", &[65, 0, 66, 255])?;
            row.add_field("Other", b"other field")?;
            group.put(&root, &signer, &row)?;
        }
        root.save(group, &signer)?;
    }
    let pin = root.checkpoint().ok_or(INVALID)?;
    for (group, file) in [(first, "scope.bin"), (other, "other.bin")] {
        let mut descriptor = vec![];
        for id in [owner, vault, group] {
            descriptor.extend_from_slice(id.bytes());
        }
        descriptor.extend_from_slice(&pin.digest());
        descriptor.extend_from_slice(&pin.writer());
        fs::write(directory.join(file), descriptor).map_err(|_| IO)?;
    }
    Ok(())
}
