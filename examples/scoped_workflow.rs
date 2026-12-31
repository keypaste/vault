//! Two invented writers, one staging job and no external service. See docs/scoped-workflow.md.
#[path = "scoped_workflow/host.rs"]
mod host;
#[path = "support/memory.rs"]
mod memory;

use host::{Approval, Caller::*, DENIED, Host};
use memory::Memory;
use serde::{Deserialize, Serialize};
use std::{
    env,
    error::Error,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use vault::{INVALID, Result, recovery::STALE, scoped::*};

type Run = std::result::Result<(), Box<dyn Error>>;
const INITIAL: &[u8] = b"synthetic-original";
const LOCAL: &[u8] = b"synthetic-file-edit";
const PEER: &[u8] = b"synthetic-directory-edit";
const REPLACEMENT: &[u8] = b"synthetic-replacement";
const PASSWORD: &[u8] = b"public-synthetic-unlock";

#[derive(Serialize, Deserialize)]
struct Branch {
    writer: [u8; 32],
    pin: Checkpoint,
    revision: Id,
}

#[derive(Serialize, Deserialize)]
struct Handoff {
    approved: Approval,
    base: Checkpoint,
    local: Branch,
    peer: Branch,
    envelope: Vec<u8>,
    wrapped_signer: Vec<u8>,
    wrapped_group: Vec<u8>,
}

fn prepare(root: &Path) -> Run {
    private_directory(root)?;
    private_directory(&root.join("peer"))?;
    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let scope = key.scope();
    let owner = SigningKey::generate()?;
    let collaborator = SigningKey::generate()?;
    let writers = Writers::new(1, vec![owner.writer(), collaborator.writer()])?;
    let (personal, envelope) =
        PersonalKey::create(scope.owner, scope.vault, &Factors::password(PASSWORD))?;

    // Encrypt once so the two offline copies start at the exact same signed checkpoint.
    let seed = Memory::default();
    let mut group = Group::with_format(key.clone(), writers.clone(), Format::CompactLogin);
    let approved = host::seed(&mut group, &seed, &owner, INITIAL)?;
    let base = group.save(&seed, &owner)?;
    drop(group);

    let edit = |store: &dyn Store, signer: &SigningKey, value: &[u8]| -> Result<Branch> {
        for (id, packet) in seed.objects.borrow().iter() {
            store.put(id, packet)?;
        }
        store.compare_exchange(&scope.group.hex(), None, &base.address())?;
        let mut session = Session::new(scope.owner, scope.vault)?;
        let handle = session.unlock(store, &key, writers.clone(), base)?;
        let group = session.access(handle)?;
        let host = Host {
            group,
            store,
            approved,
            expected: INITIAL,
        };
        assert_eq!(host.run(Visitor), Err(DENIED));
        assert_eq!(host.run(Operator), Err(DENIED));
        assert_eq!(host.reveal(BuildAgent).err(), Some(DENIED));
        assert!(host.reveal(Operator)?.as_slice() == INITIAL);
        host.run(BuildAgent)?;

        let mut row = group.read(store, approved.login.record)?;
        row.set_value(approved.login.field.ok_or(INVALID)?, value)?;
        let revision = session.put(handle, store, signer, &row)?;
        let pin = session.save(handle, store, signer)?;
        let closed = session.lock(handle)?;
        assert_eq!(closed.accepted, Some(pin));
        assert!(!closed.had_unsaved_changes && closed.pending.is_none());
        assert_eq!(session.access(handle).err(), Some(LOCKED));
        Ok(Branch {
            writer: signer.writer(),
            pin,
            revision,
        })
    };
    let state = Handoff {
        approved,
        base,
        local: edit(&FileStore::open(&root.join("local.vault"))?, &owner, LOCAL)?,
        peer: edit(
            &DirectoryStore::open(&root.join("peer"))?,
            &collaborator,
            PEER,
        )?,
        envelope,
        wrapped_signer: personal.wrap_signer(&owner)?,
        wrapped_group: personal.wrap_group(&key)?,
    };
    write_new(&root.join("host.json"), &serde_json::to_vec(&state)?)?;
    println!("The agent ran the staging job. Only the operator could reveal its credential.");
    println!("Two writers saved competing offline edits and locked their sessions.");
    Ok(())
}

fn resume(root: &Path) -> Run {
    let state: Handoff = serde_json::from_reader(File::open(root.join("host.json"))?)?;
    let Handoff {
        approved,
        base,
        local,
        peer,
        ..
    } = state;
    let scope = approved.scope;
    let personal = PersonalKey::unlock(
        &state.envelope,
        scope.owner,
        scope.vault,
        &Factors::password(PASSWORD),
    )?;
    let owner = personal.open_signer(&state.wrapped_signer, local.writer)?;
    let key = personal.open_group(&state.wrapped_group, scope)?;
    let writers = Writers::new(1, vec![local.writer, peer.writer])?;
    let store = FileStore::open(&root.join("local.vault"))?;
    let incoming = DirectoryStore::open(&root.join("peer"))?;
    let open = |pin| Group::open(&store, key.clone(), writers.clone(), pin);
    let mut group = open(local.pin)?;
    assert_eq!(group.format(), Format::CompactLogin);
    assert_eq!(local.pin.writer(), local.writer);
    assert_eq!(peer.pin.writer(), peer.writer);
    let run = |group: &Group, revision, expected: &[u8]| {
        Host {
            group,
            store: &store,
            approved: Approval {
                revision,
                ..approved
            },
            expected,
        }
        .run(BuildAgent)
    };
    let id = approved.login.record;
    let field = approved.login.field.ok_or(INVALID)?;
    let report = group.merge_saved(&store, base, &incoming, peer.pin)?;
    let mut revisions = vec![local.revision, peer.revision];
    revisions.sort_unstable();
    let conflict = Conflict {
        record: id,
        revisions,
    };
    assert_eq!(report.conflicts, std::slice::from_ref(&conflict));
    assert_eq!(
        report.references,
        [ReferenceIssue {
            record: approved.variable.record,
            link: Link::Field(approved.variable.field.ok_or(INVALID)?),
            target: approved.login,
            reason: CONFLICT,
        }]
    );
    group = open(group.save(&store, &owner)?)?;
    assert_eq!(group.review(&store)?, report);
    assert_eq!(run(&group, local.revision, LOCAL), Err(CONFLICT));
    for (branch, value) in [(&local, LOCAL), (&peer, PEER)] {
        assert_eq!(group.author(&store, id, branch.revision)?, branch.writer);
        let row = group.read_version(&store, id, branch.revision)?;
        assert!(row.value(field)? == value);
    }
    println!(
        "After restart, the merged login blocked use. Both signed edits were available for review."
    );

    // The scripted reviewer picks the directory writer's exact revision.
    let chosen = group.resolve_conflict(&store, &owner, &conflict, peer.revision)?;
    group.save(&store, &owner)?;
    assert_eq!(run(&group, peer.revision, PEER), Err(STALE));
    run(&group, chosen, PEER)?;

    // Both new targets exist. Neither change inherits the approval for the original route.
    let username = group.read(&store, id)?.fields().next().ok_or(INVALID)?.0;
    let alternate = Reference {
        field: Some(username),
        ..approved.login
    };
    for (link, redirect) in [
        (approved.variable, alternate),
        (approved.environment, approved.login),
    ] {
        let mut source = group.read(&store, link.record)?;
        let before = source.revision().ok_or(INVALID)?;
        let link_field = link.field.ok_or(INVALID)?;
        let mut info = source.field_info(link_field)?.clone();
        info.reference = Some(redirect);
        source.set_field_info(link_field, info)?;
        let changed = group.put(&store, &owner, &source)?;
        group.save(&store, &owner)?;
        assert_eq!(run(&group, chosen, PEER), Err(DENIED));
        group.restore(&store, &owner, link.record, changed, before)?;
        group.save(&store, &owner)?;
        run(&group, chosen, PEER)?;
    }
    println!("Redirecting either project link to another live field blocked the job.");

    let mut row = group.read(&store, id)?;
    row.rename_field(field, "Registry key")?;
    let renamed = group.put(&store, &owner, &row)?;
    group.save(&store, &owner)?;
    assert_eq!(run(&group, chosen, PEER), Err(STALE));
    run(&group, renamed, PEER)?;

    let mut row = group.read(&store, id)?;
    row.remove_field(field)?;
    let other = row.add_field("Registry key", REPLACEMENT)?;
    row.set_field_info(other, FieldInfo::new(FieldType::Secret))?;
    assert_ne!(other, field);
    let replaced = group.put(&store, &owner, &row)?;
    group.save(&store, &owner)?;
    assert_eq!(run(&group, replaced, REPLACEMENT), Err("broken_field"));
    println!("The link survived a rename. A replacement with the same label broke it.");

    assert_eq!(
        group.restore(&store, &owner, id, renamed, approved.revision),
        Err(STALE)
    );
    let restored = group.restore(&store, &owner, id, replaced, approved.revision)?;
    let previous = group.save(&store, &owner)?;
    group = open(previous)?;
    assert_ne!(restored, approved.revision);
    assert!(
        group
            .read(&store, id)?
            .fields()
            .any(|pair| pair == (field, "Password"))
    );
    assert_eq!(group.review(&store)?, MergeReport::default());
    assert_eq!(run(&group, approved.revision, INITIAL), Err(STALE));
    run(&group, restored, INITIAL)?;
    println!("Restoring the original revision recovered the field and required a new approval.");

    let remaining = Writers::new(2, vec![owner.writer()])?;
    let mut rotation = group.rotate(&store, &owner, remaining.clone(), Disclosure::Current)?;
    let path = root.join("next-grant");
    write_new(&path, &rotation.wrap_local(&personal)?)?;
    let wrapped = fs::read(path)?;
    let latest = rotation.publish(&store, &owner, &personal, &wrapped)?;
    let renewed = personal.open_group(&wrapped, rotation.scope())?;
    assert_eq!(
        Group::open(&store, key.clone(), remaining.clone(), latest).err(),
        Some("authentication_or_crypto_failed")
    );
    assert_eq!(
        Group::open(&store, renewed.clone(), writers.clone(), latest).err(),
        Some("writer_not_trusted")
    );
    let current = Group::open(&store, renewed, remaining, latest)?;
    let revision = current.current(&store, id)?;
    assert!(current.history(&store, id)?.is_empty());
    assert_eq!(run(&current, revision, INITIAL), Err(DENIED));
    Host {
        group: &current,
        store: &store,
        approved: Approval {
            scope: current.scope(),
            revision,
            ..approved
        },
        expected: INITIAL,
    }
    .run(BuildAgent)?;
    let archive = Archive::open(&store, key, writers, previous)?;
    assert_eq!(archive.author(id, peer.revision)?, peer.writer);
    assert!(archive.read(id, peer.revision)?.value(field)? == PEER);
    assert!(archive.read(id, local.revision)?.value(field)? == LOCAL);
    println!(
        "Rotation limited the new generation to the owner. The old grant still opened its archive."
    );
    Ok(())
}

fn private_directory(path: &Path) -> std::io::Result<()> {
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove synthetic workflow files");
    }
}

fn main() -> Run {
    let root = Path::new("workflow");
    if env::args_os().nth(1).is_some_and(|arg| arg == "--prepare") {
        return prepare(root);
    }
    let path = env::temp_dir().join(format!("vault-workflow-{}", Id::random()?.hex()));
    private_directory(&path)?;
    let scratch = Scratch(path);
    let status = Command::new(env::current_exe()?)
        .current_dir(&scratch.0)
        .arg("--prepare")
        .status()?;
    if !status.success() {
        return Err("workflow preparation failed".into());
    }
    resume(&scratch.0.join(root))
}
