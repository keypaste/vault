#![cfg(feature = "scoped")]

use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use vault::{Result, scoped::*};

#[derive(Serialize, Deserialize)]
struct Branch {
    pin: Checkpoint,
    tip: Id,
    added: Id,
    field: Id,
    first: Id,
}

#[derive(Serialize, Deserialize)]
struct Pins {
    owner: Id,
    vault: Id,
    group: Id,
    base: Checkpoint,
    record: Id,
    field: Id,
    versions: Vec<Id>,
    local: Branch,
    peer: Branch,
}

#[derive(Serialize, Deserialize)]
struct Restored {
    pin: Checkpoint,
    resolution: Id,
    edited: Id,
    restored: Id,
}

fn edit(
    root: &OwnedVault<'_>,
    draft: &mut Group,
    writer: &SigningKey,
    record: Id,
    field: Id,
    value: &[u8],
) -> Result<Id> {
    let mut row = draft.read(root, record)?;
    row.set_value(field, value)?;
    draft.put(root, writer, &row)
}

const PROFILES: &[(&str, Format)] = &[
    ("scoped4", Format::Scoped4),
    ("records", Format::CborRecords),
    ("scoped5", Format::Scoped5),
    ("compact-login", Format::CompactLogin),
    #[cfg(vault_lab_zstd)]
    ("compact-zstd", Format::CompactZstd),
];

fn edit_copies(
    local: &dyn Store,
    peer: &dyn Store,
    factors: &Factors<'_>,
    profile: Format,
) -> Result<Pins> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut root, group) = OwnedVault::create_with_format(local, owner, vault, factors, profile)?;
    root.publish()?;
    let (writer, mut groups) = root.unlock(factors, &[group])?;
    let draft = &mut groups[0];
    let mut search = Search::new("shared");
    search.usernames.push("user@example.test".into());
    let mut row = Record::new(search)?;
    let record = row.id();
    row.add_field("UserName", b"user@example.test")?;
    let field = row.add_field("Password", b"first")?;
    let mut versions = vec![draft.put(&root, &writer, &row)?];
    for i in 1..=257u16 {
        versions.push(edit(
            &root,
            draft,
            &writer,
            record,
            field,
            &i.to_le_bytes(),
        )?);
    }
    let base = root.save(draft, &writer)?;
    root.copy_replica_to(peer, factors, base)?;
    let mut copy = OwnedVault::open(peer, owner, vault, base)?;

    let branch = |root: &mut OwnedVault<'_>, name: &str| -> Result<Branch> {
        let (writer, mut groups) = root.unlock(factors, &[group])?;
        let draft = &mut groups[0];
        let tip = edit(root, draft, &writer, record, field, name.as_bytes())?;
        // A nonconflicting addition must also carry its own history across the merge.
        let mut row = Record::new(Search::new(name))?;
        let added = row.id();
        let field = row.add_field("value", b"before")?;
        let first = draft.put(root, &writer, &row)?;
        edit(root, draft, &writer, added, field, name.as_bytes())?;
        Ok(Branch {
            pin: root.save(draft, &writer)?,
            tip,
            added,
            field,
            first,
        })
    };
    Ok(Pins {
        owner,
        vault,
        group,
        base,
        record,
        field,
        versions,
        local: branch(&mut root, "local")?,
        peer: branch(&mut copy, "peer")?,
    })
}

fn run<S: Store>(
    dir: &Path,
    open: fn(&Path) -> Result<S>,
    phase: &str,
    profile: Format,
) -> Result<()> {
    let factors = Factors::password(b"synthetic restart test");
    let local = open(&dir.join("local"))?;
    let peer = || open(&dir.join("peer"));
    let pins = dir.join("pins.json");
    let merged = dir.join("merged.json");
    if phase == "edit" {
        let saved = edit_copies(&local, &peer()?, &factors, profile)?;
        fs::write(pins, serde_json::to_vec(&saved).unwrap()).unwrap();
        return Ok(());
    }

    let saved: Pins = serde_json::from_slice(&fs::read(pins).unwrap()).unwrap();
    if phase == "merge" {
        let peer = peer()?;
        let mut root = OwnedVault::open(&local, saved.owner, saved.vault, saved.local.pin)?;
        let copy = OwnedVault::open(&peer, saved.owner, saved.vault, saved.peer.pin)?;
        let result = root.merge_saved(&factors, saved.base, &copy)?;
        fs::write(merged, serde_json::to_vec(&result.checkpoint).unwrap()).unwrap();
        return Ok(());
    }

    let restored = dir.join("restored.json");
    let mut revisions = vec![saved.local.tip, saved.peer.tip];
    revisions.sort_unstable();
    let record = saved.record;
    let conflict = Conflict { record, revisions };
    if phase == "resolve" {
        let pin = serde_json::from_slice(&fs::read(merged).unwrap()).unwrap();
        let mut root = OwnedVault::open(&local, saved.owner, saved.vault, pin)?;
        let (writer, mut groups) = root.unlock(&factors, &[saved.group])?;
        let draft = &mut groups[0];
        assert_eq!(draft.conflicts(&root)?, std::slice::from_ref(&conflict));
        assert_eq!(draft.history(&root, record)?, saved.versions);
        let resolution = draft.resolve_conflict(&root, &writer, &conflict, saved.peer.tip)?;
        root.save(draft, &writer)?;
        let edited = edit(&root, draft, &writer, record, saved.field, b"later")?;
        root.save(draft, &writer)?;
        let revision = draft.restore(&root, &writer, record, edited, saved.versions[0])?;
        let result = Restored {
            pin: root.save(draft, &writer)?,
            resolution,
            edited,
            restored: revision,
        };
        fs::write(restored, serde_json::to_vec(&result).unwrap()).unwrap();
        return Ok(());
    }

    assert_eq!(phase, "verify");
    let result: Restored = serde_json::from_slice(&fs::read(restored).unwrap()).unwrap();
    let root = OwnedVault::open(&local, saved.owner, saved.vault, result.pin)?;
    let (_, groups) = root.unlock(&factors, &[saved.group])?;
    let view = &groups[0];
    assert!(view.is_paged());
    assert_eq!(view.format(), profile);
    assert_eq!(root.format(), profile);
    let cbor = profile != Format::Scoped4;
    assert_eq!(view.has_cbor_records(), cbor);
    assert_eq!(root.has_cbor_records(), cbor);
    assert!(view.conflicts(&root)?.is_empty());
    assert_eq!(view.current(&root, record)?, result.restored);
    assert_eq!(view.read(&root, record)?.value(saved.field)?, b"first");
    let mut expected = saved.versions;
    expected.extend(conflict.revisions);
    expected.extend([result.resolution, result.edited]);
    assert_eq!(view.history(&root, record)?, expected);
    for (revision, value) in [
        (expected[0], "first"),
        (saved.local.tip, "local"),
        (saved.peer.tip, "peer"),
        (result.resolution, "peer"),
        (result.edited, "later"),
    ] {
        let row = view.read_version(&root, record, revision)?;
        assert_eq!(row.value(saved.field)?, value.as_bytes());
    }
    for (branch, value) in [(saved.local, "local"), (saved.peer, "peer")] {
        let current = view.read(&root, branch.added)?;
        assert_eq!(current.value(branch.field)?, value.as_bytes());
        assert_eq!(view.history(&root, branch.added)?, [branch.first]);
        let old = view.read_version(&root, branch.added, branch.first)?;
        assert_eq!(old.value(branch.field)?, b"before");
    }
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn paged_replicas_merge_across_restarts() -> Result<()> {
    let both = |dir: &Path, phase: &str| -> Result<()> {
        for &(name, profile) in PROFILES {
            let base = dir.join(name);
            run(
                &base.join("directory"),
                DirectoryStore::open,
                phase,
                profile,
            )?;
            run(&base.join("file"), FileStore::open, phase, profile)?;
        }
        Ok(())
    };
    if let Some(dir) = env::var_os("VAULT_TEST_PAGED_RESTART") {
        return both(
            Path::new(&dir),
            &env::var("VAULT_TEST_PAGED_PHASE").unwrap(),
        );
    }

    let path = env::temp_dir().join(format!("vault-restart-{}", Id::random()?.hex()));
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path).unwrap();
    let dir = Scratch(path);
    for &(name, _) in PROFILES {
        let base = dir.0.join(name);
        builder.create(&base).unwrap();
        for subdir in ["directory", "directory/local", "directory/peer", "file"] {
            builder.create(base.join(subdir)).unwrap();
        }
    }
    for phase in ["edit", "merge", "resolve"] {
        let child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "paged_replicas_merge_across_restarts"])
            .env("VAULT_TEST_PAGED_RESTART", &dir.0)
            .env("VAULT_TEST_PAGED_PHASE", phase)
            .output()
            .unwrap();
        assert!(child.status.success(), "{phase} failed {child:?}");
    }
    both(&dir.0, "verify")
}
