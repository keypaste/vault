#![cfg(feature = "scoped")]

#[path = "support/test_dir.rs"]
mod test_dir;

use std::{fs, path::PathBuf};
use vault::{Result, recovery::STALE, scoped::*};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn sequence_restores_both_pinned_generations_and_the_original_editable_profile() -> Result<()> {
    for profile in [
        Format::Scoped3,
        Format::Scoped4,
        Format::CborRecords,
        Format::Scoped5,
        Format::CompactLogin,
        #[cfg(vault_lab_zstd)]
        Format::CompactZstd,
    ] {
        let path = std::env::temp_dir().join(format!("vault-sequence-{}", Id::random()?.hex()));
        test_dir::create_test_dir(&path);
        let dir = Scratch(path);
        let original = dir.0.join("original");
        let backup = dir.0.join("backup");
        let restored = dir.0.join("restored");
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let signer = SigningKey::generate()?;
        let writers = Writers::new(1, vec![signer.writer()])?;
        let mut search = Search::new("synthetic");
        search.usernames.push("sample".into());
        let mut row = Record::new(search)?;
        let id = row.id();
        row.add_field("UserName", b"sample")?;
        let field = row.add_field("Password", b"first")?;
        let (first, previous, current) = {
            let store = FileStore::open(&original)?;
            let mut group = Group::with_format(key.clone(), writers.clone(), profile);
            let first = group.put(&store, &signer, &row)?;
            let previous = group.save(&store, &signer)?;
            let mut edited = group.read(&store, id)?;
            edited.set_value(field, b"second")?;
            group.put(&store, &signer, &edited)?;
            let current = group.save(&store, &signer)?;
            store.export_sequence(&backup)?;
            (first, previous, current)
        };
        let bytes = fs::read(&original).unwrap();
        fs::remove_file(&original).unwrap();
        FileStore::restore_sequence(&backup, &restored)?;
        assert_eq!(fs::read(&restored).unwrap(), bytes);

        let store = FileStore::open(&restored)?;
        let open = |source: &dyn Store, pin| Group::open(source, key.clone(), writers.clone(), pin);
        assert_eq!(open(&store, previous).err(), Some(STALE));
        let prior = store.backup(&key.scope().group.hex())?.unwrap();
        let historical = open(&prior, previous)?;
        assert_eq!(
            historical.read_version(&prior, id, first)?.value(field)?,
            b"first"
        );
        let mut group = open(&store, current)?;
        assert_eq!(group.format(), profile);
        let mut latest = group.read(&store, id)?;
        assert_eq!(latest.value(field)?, b"second");
        latest.set_value(field, b"third")?;
        group.put(&store, &signer, &latest)?;
        let next = group.save(&store, &signer)?;
        let reopened = FileStore::open(&restored)?;
        let saved = open(&reopened, next)?;
        assert_eq!(saved.format(), profile);
        assert_eq!(saved.read(&reopened, id)?.value(field)?, b"third");
    }
    Ok(())
}
