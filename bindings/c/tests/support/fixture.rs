//! A fresh synthetic fixture for native ABI tests. No imported data or real credentials.
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use vault_base::{INVALID, IO, Result};
use vault_scoped::scoped::{
    DirectoryStore, Factors, FieldInfo, FieldType, FileStore, Format, Group, Id, OwnedVault,
    Record, Reference, Search, SigningKey, Trash,
};

fn login(title: &str) -> Result<(Record, Id)> {
    let mut search = Search::new(title);
    search.usernames.push("invented".into());
    let mut row = Record::new(search)?;
    row.add_field("UserName", b"invented")?;
    let field = row.add_field("Password", &[65, 0, 66, 255])?;
    Ok((row, field))
}

fn changed_fields(
    directory: &Path,
    root: &mut OwnedVault<'_>,
    group: &mut Group,
    signer: &SigningKey,
    factors: &Factors<'_>,
) -> Result<()> {
    let id = group.scope().group;
    let mut original = |name: &str| -> Result<(Id, Id)> {
        let (row, field) = login(name)?;
        let revision = group.put(root, signer, &row)?;
        let ids = [root.owner(), root.vault(), id, row.id(), revision, field];
        let selection: Vec<u8> = ids.iter().flat_map(|id| *id.bytes()).collect();
        fs::write(directory.join(format!("{name}.bin")), selection).map_err(|_| IO)?;
        Ok((row.id(), field))
    };
    let (renamed, password) = original("rename")?;
    let (removed, former) = original("replace")?;
    let (trashed, _) = original("trash")?;
    let (linked, link) = original("link")?;
    let (conflict, disputed) = original("conflict")?;
    let base = root.save(group, signer)?;

    let branch = FileStore::open(&directory.join("peer.vlt"))?;
    root.copy_to(&branch, factors)?;
    let mut peer = OwnedVault::open(&branch, root.owner(), root.vault(), base)?;
    let (writer, mut groups) = peer.unlock(factors, &[id])?;
    let mut other = groups[0].read(&peer, conflict)?;
    other.set_value(disputed, b"peer")?;
    groups[0].put(&peer, &writer, &other)?;
    peer.save(&mut groups[0], &writer)?;

    let mut row = group.read(root, renamed)?;
    row.set_search(Search::new("New title"))?;
    row.rename_field(password, "New label")?;
    row.set_value(password, b"same ID")?;
    row.add_field("Password", b"reused label")?;
    group.put(root, signer, &row)?;

    let mut row = group.read(root, removed)?;
    row.remove_field(former)?;
    row.add_field("Password", b"replacement")?;
    group.put(root, signer, &row)?;

    let mut row = group.read(root, trashed)?;
    let mut metadata = row.metadata().clone();
    metadata.trash = Some(Trash {
        deleted_at: None,
        original_folder: None,
    });
    row.set_metadata(metadata)?;
    group.put(root, signer, &row)?;

    let mut row = group.read(root, linked)?;
    let mut info = FieldInfo::new(FieldType::Reference);
    info.reference = Some(Reference {
        group: id,
        record: renamed,
        field: Some(password),
    });
    row.set_field_info(link, info)?;
    group.put(root, signer, &row)?;

    let mut row = group.read(root, conflict)?;
    row.set_value(disputed, b"local")?;
    group.put(root, signer, &row)?;
    root.save(group, signer)?;
    root.merge_saved(factors, base, &peer)?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let directory = PathBuf::from(args.next().ok_or(INVALID)?);
    let format = match args.next() {
        None => Format::Scoped3,
        Some(name) if name == "scoped5" => Format::Scoped5,
        Some(name) if name == "compact" => Format::CompactLogin,
        _ => return Err(INVALID),
    };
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
    let (mut root, first) = OwnedVault::create_with_format(&store, owner, vault, &factors, format)?;
    root.publish()?;
    let other = root.add_group(&factors)?;
    let (signer, mut groups) = root.unlock(&factors, &[first, other])?;
    for (group, title) in groups.iter_mut().zip(["Demo login", "Separate login"]) {
        for name in [title, "Duplicate", "Duplicate"] {
            let row = if format == Format::CompactLogin {
                login(name)?.0
            } else {
                let mut row = Record::new(Search::new(name))?;
                row.add_field("Password", &[65, 0, 66, 255])?;
                row.add_field("Other", b"other field")?;
                row
            };
            group.put(&root, &signer, &row)?;
        }
        root.save(group, &signer)?;
    }
    if format == Format::CompactLogin {
        changed_fields(&directory, &mut root, &mut groups[0], &signer, &factors)?;
        let package = FileStore::open(&directory.join("store.vlt"))?;
        root.copy_to(&package, &factors)?;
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
