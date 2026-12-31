//! Run with `cargo run --release --features scoped --example paged_cost`.
//! Replay each synthetic save into both stores. File lengths measure application
//! writes and exclude filesystem metadata, physical disk traffic and timing.
#[path = "support/memory.rs"]
mod memory;

use memory::Memory;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use vault::{IO, Result, scoped::*};

const RECORDS: usize = 128;
const PRIOR: u8 = 80;

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("vault-cost-{}", Id::random()?.hex()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|_| IO)?;
        Ok(Self(path))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove synthetic files");
    }
}

fn length(path: &Path) -> Result<u64> {
    Ok(fs::metadata(path).map_err(|_| IO)?.len())
}

struct Replay {
    directory: PrivateDir,
    package: PrivateDir,
    sent: HashSet<String>,
    head: Option<String>,
}

impl Replay {
    fn file(&self) -> PathBuf {
        self.package.0.join("sample.vault")
    }

    fn save(
        &mut self,
        phase: &str,
        source: &Memory,
        namespace: &str,
        pin: Checkpoint,
    ) -> Result<()> {
        let directory = DirectoryStore::open(&self.directory.0)?;
        let package = FileStore::open(&self.file())?;
        let objects = source.objects.borrow();
        let before = self.sent.len();
        let mut payload = 0;
        let mut written = 0;
        for (id, bytes) in objects.iter() {
            if self.sent.insert(id.clone()) {
                directory.put(id, bytes)?;
                package.put(id, bytes)?;
                payload += bytes.len() as u64;
                written += length(&self.directory.0.join(format!("{id}.object")))?;
            }
        }
        assert_eq!(written, payload);

        // Publication removes the pending file, so measure it through an open handle now.
        let mut pending = 0;
        for entry in fs::read_dir(&self.package.0).map_err(|_| IO)? {
            let path = entry.map_err(|_| IO)?.path();
            if path.extension().is_some_and(|ext| ext == "pending") {
                pending += fs::File::open(path)
                    .and_then(|file| file.metadata())
                    .map_err(|_| IO)?
                    .len();
            }
        }
        assert_eq!(pending, payload);
        let next = pin.address();
        directory.compare_exchange(namespace, self.head.as_deref(), &next)?;
        package.compare_exchange(namespace, self.head.as_deref(), &next)?;
        written += length(&self.directory.0.join(format!("{namespace}.head")))?;
        if self.head.is_some() {
            written += length(&self.directory.0.join(format!("{namespace}.backup")))?;
        }
        let replacement = length(&self.file())?;
        let added = self.sent.len() - before;
        let head = objects[&next].len();
        println!(
            "{phase:<9} {added:>7} {payload:>10} {head:>10} {written:>11} {pending:>10} {replacement:>12}"
        );
        self.head = Some(next);
        Ok(())
    }
}

fn main() -> Result<()> {
    let signer = SigningKey::generate()?;
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let mut records = (0..RECORDS)
        .map(|i| Record::new(Search::new(format!("sample {i:03}"))))
        .collect::<Result<Vec<_>>>()?;
    let id = records[0].id();
    let field = records[0].add_field("counter", &[0])?;

    println!("{RECORDS} records, {PRIOR} prior versions of one record, one-byte edit");
    println!("Application bytes per save, excluding physical I/O and timing.");
    println!("Payload includes the signed head. Directory adds the head and backup pointers.");
    println!("Package writes combine pending bytes and the full replacement.");
    println!("save      objects    payload       head   directory    pending  replacement");
    for mut group in [
        Group::new(key.clone(), writers.clone()),
        Group::new_paged(key.clone(), writers.clone()),
    ] {
        let format = if group.is_paged() { "v4" } else { "v3" };
        let namespace = group.scope().group.hex();
        let mut replay = Replay {
            directory: PrivateDir::new()?,
            package: PrivateDir::new()?,
            sent: HashSet::new(),
            head: None,
        };
        let store = Memory::default();
        for record in &records {
            group.put(&store, &signer, record)?;
        }
        let edit = |group: &mut Group, value| -> Result<()> {
            let mut row = group.read(&store, id)?;
            row.set_value(field, &[value])?;
            group.put(&store, &signer, &row)?;
            Ok(())
        };
        for value in 1..=PRIOR {
            edit(&mut group, value)?;
        }
        let base = group.save(&store, &signer)?;
        replay.save(&format!("{format} base"), &store, &namespace, base)?;
        let mut reopened = Group::open(&store, key.clone(), writers.clone(), base)?;
        edit(&mut reopened, PRIOR + 1)?;
        let saved = reopened.save(&store, &signer)?;
        replay.save(&format!("{format} edit"), &store, &namespace, saved)?;

        let check = |backend: &dyn Store| -> Result<()> {
            let copy = Group::open(backend, key.clone(), writers.clone(), saved)?;
            assert_eq!(copy.read(backend, id)?.value(field)?, &[PRIOR + 1]);
            assert_eq!(copy.history(backend, id)?, reopened.history(&store, id)?);
            Ok(())
        };
        check(&DirectoryStore::open(&replay.directory.0)?)?;
        check(&FileStore::open(&replay.file())?)?;
    }
    Ok(())
}
