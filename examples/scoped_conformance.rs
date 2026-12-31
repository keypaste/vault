//! Public synthetic fixtures for scoped format interoperability checks.
//! Only the test harness keeps the trusted identity alongside the private store.
use serde::{Deserialize, Serialize};
use std::{env, ffi::OsStr, fs, io::Read, path::Path, process::ExitCode};
use vault::{
    Edit, IO, Result, Vault,
    scoped::{
        Checkpoint, DirectoryStore, Disclosure, Factors, FieldInfo, FieldType, FileStore, Format,
        Group, GroupKey, Hardware, Id, ItemKind, Metadata, OwnedVault, PersonalKey, Record, Search,
        SigningKey, Store, Writers,
    },
};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"scoped conformance only";
const KEY_FILE: &[u8] = b"\0\xffKEY\r\n";
const OLD_TOKEN: &[u8] = &[0, 1, 2, 0xff];
const NEW_TOKEN: &[u8] = b"\0A\xff\nB";
const NOTE: &[u8] = "line 1\n雪".as_bytes();
const EMPTY_NAME: &str = "empty.bin";
const SAMPLE_NAME: &str = "sample.bin";
const SAMPLE: &[u8] = &[0, 0x7f, 0x80, 0xff, 0x0a];
const LOGIN_USER: &str = "user@example.test";
const LOGIN_PASSWORD: &[u8] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 0xff,
];
const EDITED_PASSWORD: &[u8] = b"\0edited by Rust\xff";

/// Public test double only. Reversing the challenge provides no secrecy.
struct PublicHardware;

impl Hardware for PublicHardware {
    fn respond(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(challenge.iter().rev().copied().collect()))
    }
}

fn fixture_factors(mask: &OsStr) -> Result<Factors<'static>> {
    let mask = mask
        .to_str()
        .and_then(|s| s.parse::<u8>().ok())
        .filter(|m| (1..=7).contains(m))
        .ok_or("invalid_factor_mask")?;
    Ok(Factors {
        password: (mask & 1 != 0).then_some(PASSWORD),
        key_file: (mask & 2 != 0).then_some(KEY_FILE),
        hardware: (mask & 4 != 0).then_some(&PublicHardware),
    })
}

fn multipart_sample() -> Vec<u8> {
    const MIB: usize = 1 << 20;
    let mut sample = Vec::with_capacity(2 * MIB + SAMPLE.len());
    sample.resize(MIB, 0x55);
    sample.resize(2 * MIB, 0xaa);
    sample.extend_from_slice(SAMPLE);
    sample
}

#[derive(Serialize, Deserialize)]
struct Identity {
    owner: Id,
    vault: Id,
    group: Id,
    #[serde(flatten)]
    checkpoint: Checkpoint,
}

fn search() -> Search {
    let mut terms = Search::new("Café ☕");
    terms.tags.push("demo".into());
    terms
}

fn metadata() -> Metadata {
    let mut metadata = Metadata::new(ItemKind::Login);
    metadata.created_at = Some(-1);
    metadata
}

fn token_info() -> FieldInfo {
    let mut info = FieldInfo::new(FieldType::Secret);
    info.protected = true;
    info
}

fn private_directory(dir: &Path) -> Result<()> {
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|_| IO)
}

fn fresh_store(dir: &Path) -> Result<DirectoryStore> {
    private_directory(dir)?;
    let store_dir = dir.join("store");
    private_directory(&store_dir)?;
    DirectoryStore::open(&store_dir)
}

fn read_identity(dir: &Path) -> Result<Identity> {
    let bytes = fs::read(dir.join("identity.json")).map_err(|_| IO)?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid_identity")
}

fn write_identity(dir: &Path, identity: &Identity) -> Result<()> {
    let bytes = serde_json::to_vec(identity).map_err(|_| "invalid_identity")?;
    fs::write(dir.join("identity.json"), bytes).map_err(|_| IO)
}

fn write(dir: &Path, sample: &[u8], factors: &Factors<'_>) -> Result<()> {
    let store = fresh_store(dir)?;
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut owned, group) = OwnedVault::create(&store, owner, vault, factors)?;
    owned.publish()?;
    let (signer, mut groups) = owned.unlock(factors, &[group])?;
    let mut opened = groups.pop().ok_or("missing_group")?;

    stage_sample(&owned, &mut opened, &signer, sample)?;
    let identity = Identity {
        owner,
        vault,
        group,
        checkpoint: owned.save(&mut opened, &signer)?,
    };
    write_identity(dir, &identity)
}

fn stage_sample(
    store: &dyn Store,
    opened: &mut Group,
    signer: &SigningKey,
    sample: &[u8],
) -> Result<()> {
    let mut record = Record::new(search())?;
    record.set_metadata(metadata())?;
    let token = record.add_field("Token", OLD_TOKEN)?;
    record.set_field_info(token, token_info())?;
    record.add_field("Note", NOTE)?;
    opened.attach(store, signer, &mut record, EMPTY_NAME, b"")?;
    opened.put(store, signer, &record)?;

    let mut current = opened.read(store, record.id())?;
    current.set_value(token, NEW_TOKEN)?;
    opened.attach(store, signer, &mut current, SAMPLE_NAME, sample)?;
    opened.put(store, signer, &current)?;
    Ok(())
}

// This test group exists only to check a fresh transfer to the Python reader.
fn transfer(dir: &Path) -> Result<()> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(1217)
        .read_to_end(&mut input)
        .map_err(|_| IO)?;
    let recipient = input.try_into().map_err(|_| "invalid_test_recipient")?;
    let store = fresh_store(dir)?;
    let owner = Id::random()?;
    let vault = Id::random()?;
    let signer = SigningKey::generate()?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let mut group = Group::new(GroupKey::generate(owner, vault)?, writers.clone());
    stage_sample(&store, &mut group, &signer, SAMPLE)?;
    group.save(&store, &signer)?;

    let mut next = group.rotate(&store, &signer, writers, Disclosure::All)?;
    let (personal, _) = PersonalKey::create(owner, vault, &Factors::password(PASSWORD))?;
    let grant = next.wrap_local(&personal)?;
    let checkpoint = next.publish(&store, &signer, &personal, &grant)?;
    let approver = SigningKey::generate()?;
    let packet = next.for_device(&store, &recipient, &approver)?;
    fs::write(dir.join("transfer.bin"), packet).map_err(|_| IO)?;
    fs::write(dir.join("approver.bin"), approver.writer()).map_err(|_| IO)?;
    let identity = Identity {
        owner,
        vault,
        group: next.scope().group,
        checkpoint,
    };
    write_identity(dir, &identity)
}

fn check_files(
    store: &dyn Store,
    group: &Group,
    writer: [u8; 32],
    record: &Record,
    files: &[(&str, &[u8])],
) -> Result<()> {
    if record.attachments().count() != files.len() {
        return Err("unexpected_file_count");
    }
    for ((file, _, name, len), &(label, bytes)) in record.attachments().zip(files) {
        if name != label
            || len != bytes.len()
            || group.file_author(store, record, file)? != writer
            || group.read_file(store, record, file)?.as_slice() != bytes
        {
            return Err("unexpected_file");
        }
    }
    Ok(())
}

fn check_contents(
    store: &dyn Store,
    group: &Group,
    writer: [u8; 32],
    sample: &[u8],
) -> Result<(Record, Id)> {
    let records = group.records(store, false)?;
    let &[id] = records.as_slice() else {
        return Err("expected_one_live_record");
    };
    if group.len() != 1 || group.scope().generation != 1 {
        return Err("unexpected_group");
    }
    let history = group.history(store, id)?;
    let &[prior] = history.as_slice() else {
        return Err("expected_one_prior_revision");
    };
    let current = group.current(store, id)?;
    let old = group.read_version(store, id, prior)?;
    let new = group.read_version(store, id, current)?;
    let fields = old.fields().collect::<Vec<_>>();
    let &[(token, "Token"), (note, "Note")] = fields.as_slice() else {
        return Err("unexpected_fields");
    };
    if !old.fields().eq(new.fields()) || old.attachments().next() != new.attachments().next() {
        return Err("changed_field_or_file_identity");
    }

    let expected: [(&str, &[u8]); 2] = [(EMPTY_NAME, b""), (SAMPLE_NAME, sample)];
    for (record, revision, value, files) in [
        (&old, prior, OLD_TOKEN, &expected[..1]),
        (&new, current, NEW_TOKEN, &expected[..]),
    ] {
        if group.author(store, id, revision)? != writer
            || record.search() != &search()
            || record.metadata() != &metadata()
            || record.names_withheld()
        {
            return Err("unexpected_record");
        }
        if record.field_info(token)? != &token_info()
            || record.field_info(note)? != &FieldInfo::default()
            || !record.former_field_names(token)?.is_empty()
            || !record.former_field_names(note)?.is_empty()
            || record.value(token)? != value
            || record.value(note)? != NOTE
        {
            return Err("unexpected_field");
        }
        check_files(store, group, writer, record, files)?;
    }
    Ok((new, note))
}

fn login_search(detailed: bool) -> Search {
    let mut search = Search::new("Café ☕");
    search.usernames.push(LOGIN_USER.into());
    if detailed {
        search.sites.push("example.test".into());
        search.tags.push("test".into());
    }
    search
}

fn write_compact(dir: &Path, store: &dyn Store, factors: &Factors<'_>) -> Result<()> {
    let owner = Id::random()?;
    let vault = Id::random()?;
    let (mut owned, group) =
        OwnedVault::create_with_format(store, owner, vault, factors, Format::CompactLogin)?;
    owned.publish()?;
    let (signer, mut groups) = owned.unlock(factors, &[group])?;
    let mut opened = groups.pop().ok_or("missing_group")?;
    let mut login = Record::new(login_search(true))?;
    login.set_metadata(Metadata::new(ItemKind::Login))?;
    login.add_field("UserName", LOGIN_USER.as_bytes())?;
    let password = login.add_field("Password", LOGIN_PASSWORD)?;
    login.set_field_info(password, token_info())?;
    opened.put(&owned, &signer, &login)?;

    // The attachments require a full body while the earlier login stays short.
    let mut current = opened.read(&owned, login.id())?;
    opened.attach(&owned, &signer, &mut current, EMPTY_NAME, b"")?;
    opened.attach(&owned, &signer, &mut current, SAMPLE_NAME, SAMPLE)?;
    opened.put(&owned, &signer, &current)?;
    let identity = Identity {
        owner,
        vault,
        group,
        checkpoint: owned.save(&mut opened, &signer)?,
    };
    write_identity(dir, &identity)
}

fn check_login_body(
    record: &Record,
    user: Id,
    password: Id,
    detailed: bool,
    value: &[u8],
) -> Result<()> {
    let (metadata, info) = if detailed {
        (Metadata::new(ItemKind::Login), token_info())
    } else {
        (Metadata::default(), FieldInfo::default())
    };
    if record.search() != &login_search(detailed)
        || record.metadata() != &metadata
        || record.names_withheld()
        || !record
            .fields()
            .eq([(user, "UserName"), (password, "Password")])
        || !record.former_field_names(user)?.is_empty()
        || !record.former_field_names(password)?.is_empty()
        || record.field_info(user)? != &FieldInfo::default()
        || record.field_info(password)? != &info
        || record.value(user)? != LOGIN_USER.as_bytes()
        || record.value(password)? != value
    {
        return Err("unexpected_login");
    }
    Ok(())
}

fn check_login(
    store: &dyn Store,
    group: &Group,
    writer: [u8; 32],
    detailed: bool,
    edited: bool,
) -> Result<(Record, Id)> {
    let records = group.records(store, false)?;
    let &[id] = records.as_slice() else {
        return Err("expected_one_login");
    };
    if group.format() != Format::CompactLogin || group.len() != 1 || group.scope().generation != 1 {
        return Err("unexpected_login_group");
    }
    let current = group.read(store, id)?;
    let fields = current.fields().collect::<Vec<_>>();
    let &[(user, "UserName"), (password, "Password")] = fields.as_slice() else {
        return Err("unexpected_login_fields");
    };
    let mut versions = group.history(store, id)?;
    versions.push(group.current(store, id)?);
    if versions.len() != 2 + usize::from(edited) {
        return Err("unexpected_login_history");
    }
    let attached = current.attachments().next().is_some();
    let first = if attached { LOGIN_PASSWORD } else { b"" };
    let values = [first, LOGIN_PASSWORD, EDITED_PASSWORD];
    let files: [(&str, &[u8]); 2] = [(EMPTY_NAME, b""), (SAMPLE_NAME, SAMPLE)];
    for (i, (version, value)) in versions.into_iter().zip(values).enumerate() {
        let record = group.read_version(store, id, version)?;
        if group.author(store, id, version)? != writer || record.id() != id {
            return Err("unexpected_login_identity");
        }
        check_login_body(&record, user, password, detailed, value)?;
        if i > 0 && !record.attachments().eq(current.attachments()) {
            return Err("changed_login_files");
        }
        let expected = if i > 0 && attached { &files[..] } else { &[] };
        check_files(store, group, writer, &record, expected)?;
    }
    Ok((current, password))
}

enum Action<'a> {
    Validate,
    Check(&'a [u8]),
    Edit(&'a Path),
    EditCompact,
    CheckCompact,
    CheckCompactBackup,
    Login {
        detailed: bool,
        out: Option<&'a Path>,
    },
}

fn read(dir: &Path, action: Action<'_>, factors: &Factors<'_>) -> Result<()> {
    let store = DirectoryStore::open(&dir.join("store"))?;
    read_store(dir, &store, action, factors)
}

fn read_store(
    dir: &Path,
    store: &dyn Store,
    action: Action<'_>,
    factors: &Factors<'_>,
) -> Result<()> {
    inspect(dir, read_identity(dir)?, store, action, factors)
}

fn inspect(
    dir: &Path,
    mut identity: Identity,
    store: &dyn Store,
    action: Action<'_>,
    factors: &Factors<'_>,
) -> Result<()> {
    let mut vault = OwnedVault::open(store, identity.owner, identity.vault, identity.checkpoint)?;
    let mut selected = vec![identity.group];
    selected.extend(
        vault
            .groups()
            .map(|s| s.group)
            .filter(|&id| id != identity.group),
    );
    let (signer, mut groups) = vault.unlock(factors, &selected)?;
    for group in &groups {
        let mut failure = None;
        let report = group.check_all(&vault, |issue| failure = Some(issue.reason))?;
        if report.issues != 0 {
            return Err(failure.unwrap_or("inspection_failed"));
        }
    }
    if matches!(action, Action::Validate) {
        return Ok(());
    }
    let [group] = groups.as_mut_slice() else {
        return Err("expected_one_group");
    };
    let writer = identity.checkpoint.writer();
    if matches!(
        action,
        Action::EditCompact | Action::CheckCompact | Action::CheckCompactBackup
    ) {
        let edited = matches!(action, Action::CheckCompact);
        let (mut current, password) = check_login(&vault, group, writer, true, edited)?;
        if vault.format() != Format::CompactLogin || current.attachments().count() != 2 {
            return Err("unexpected_compact_fixture");
        }
        if matches!(action, Action::EditCompact) {
            current.set_value(password, EDITED_PASSWORD)?;
            group.put(&vault, &signer, &current)?;
            identity.checkpoint = vault.save(group, &signer)?;
            write_identity(dir, &identity)?;
        }
        return Ok(());
    }
    let (mut current, field) = match action {
        Action::Login { detailed, out } => {
            check_login(&vault, group, writer, detailed, out.is_none())?
        }
        Action::Check(sample) => check_contents(&vault, group, writer, sample)?,
        _ => check_contents(&vault, group, writer, SAMPLE)?,
    };
    let (out, value, reopen) = match action {
        Action::Edit(out) => (out, b"edited by Rust".as_slice(), Action::Validate),
        Action::Login {
            detailed,
            out: Some(out),
        } => (
            out,
            EDITED_PASSWORD,
            Action::Login {
                detailed,
                out: None,
            },
        ),
        _ => return Ok(()),
    };
    let parent = std::path::absolute(out)
        .map_err(|_| IO)?
        .parent()
        .ok_or(IO)?
        .canonicalize()
        .map_err(|_| IO)?;
    if parent.starts_with(dir.canonicalize().map_err(|_| IO)?) {
        return Err("output_inside_source");
    }
    let destination = fresh_store(out)?;
    let checkpoint = vault.copy_to(&destination, factors)?;
    let mut copy = OwnedVault::open(&destination, identity.owner, identity.vault, checkpoint)?;
    current.set_value(field, value)?;
    group.put(&copy, &signer, &current)?;
    identity.checkpoint = copy.save(group, &signer)?;
    write_identity(out, &identity)?;
    read(out, reopen, factors)
}

// Exchange a fresh v1 edit and restore the revision from the public vector.
fn v1(path: &Path, output: Option<&Path>) -> Result<()> {
    const ITEM: &str = "11111111111111111111111111111111";
    const OLD: &str = "22222222222222222222222222222222";
    const FILE: &str = "33333333333333333333333333333333";
    if let Some(out) = output {
        let mut vault = Vault::open(path, b"public-test-only-vault-01")?;
        let target = vault.target(ITEM)?;
        vault.edit(&target, FILE, Edit::File(SAMPLE))?;
        vault.save_as(out, PASSWORD)
    } else {
        let mut vault = Vault::open(path, PASSWORD)?;
        let target = vault.target(ITEM)?;
        if vault.attachment_bytes(&target, FILE)?.expose() != SAMPLE {
            return Err("wrong_v1_edit");
        }
        let selected = vault.review(&target, OLD)?;
        vault.restore(&selected)?;
        if vault.attachment_bytes(&vault.target(ITEM)?, FILE)?.expose() != [0, 255] {
            return Err("wrong_v1_history");
        }
        Ok(())
    }
}

fn run() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let (args, factors) = match args.as_slice() {
        [action, _, mask] if action == "write" || action == "check" => {
            (&args[..2], fixture_factors(mask)?)
        }
        args => (args, Factors::password(PASSWORD)),
    };
    match args {
        [action] if action == "platform" => {
            let endian = if cfg!(target_endian = "big") {
                "big"
            } else {
                "little"
            };
            println!(
                "{}-{}-{}-{endian}",
                env::consts::OS,
                env::consts::ARCH,
                usize::BITS
            );
            Ok(())
        }
        [action, src, out] if action == "edit-v1" => v1(Path::new(src), Some(Path::new(out))),
        [action, path] if action == "check-v1" => v1(Path::new(path), None),
        [action, dir] if action == "write" => write(Path::new(dir), SAMPLE, &factors),
        [action, dir] if action == "check" => read(Path::new(dir), Action::Check(SAMPLE), &factors),
        [action, dir] if action == "write-multipart" => {
            write(Path::new(dir), &multipart_sample(), &factors)
        }
        [action, dir] if action == "check-multipart" => {
            read(Path::new(dir), Action::Check(&multipart_sample()), &factors)
        }
        [action, dir] if action == "transfer" => transfer(Path::new(dir)),
        [action, dir] if action == "validate" => read(Path::new(dir), Action::Validate, &factors),
        [action, dir, out] if action == "edit" => {
            read(Path::new(dir), Action::Edit(Path::new(out)), &factors)
        }
        [action, kind, dir]
            if matches!(
                action.to_str(),
                Some("write-compact" | "edit-compact" | "check-compact")
            ) =>
        {
            let dir = Path::new(dir);
            let create = action == "write-compact";
            let store: Box<dyn Store> = match kind.to_str() {
                Some("directory") if create => Box::new(fresh_store(dir)?),
                Some("directory") => Box::new(DirectoryStore::open(&dir.join("store"))?),
                Some("file") => {
                    if create {
                        private_directory(dir)?;
                    }
                    Box::new(FileStore::open(&dir.join("store.vlt"))?)
                }
                _ => return Err("invalid_store_kind"),
            };
            if create {
                write_compact(dir, store.as_ref(), &factors)
            } else {
                let action = if action == "edit-compact" {
                    Action::EditCompact
                } else {
                    Action::CheckCompact
                };
                read_store(dir, store.as_ref(), action, &factors)
            }
        }
        [action, source, dir]
            if action == "check-directory-backup" || action == "check-file-backup" =>
        {
            let source = Path::new(source);
            let dir = Path::new(dir);
            let sender = read_identity(source)?;
            let namespace = sender.vault.hex();
            let directory;
            let backup = if action == "check-directory-backup" {
                directory = DirectoryStore::open(&dir.join("store"))?;
                directory.backup(&namespace)?
            } else {
                FileStore::open_backup(&dir.join("store.vlt"), &namespace)?
            }
            .ok_or("missing_backup")?;
            inspect(
                source,
                sender,
                &backup,
                Action::CheckCompactBackup,
                &factors,
            )
        }
        [action, dir, out]
            if matches!(
                action.to_str(),
                Some(
                    "edit-simple-login"
                        | "edit-detailed-login"
                        | "edit-simple-package"
                        | "edit-detailed-package"
                )
            ) =>
        {
            let login = Action::Login {
                detailed: action == "edit-detailed-login" || action == "edit-detailed-package",
                out: Some(Path::new(out)),
            };
            let dir = Path::new(dir);
            if action == "edit-simple-package" || action == "edit-detailed-package" {
                read_store(
                    dir,
                    &FileStore::open(&dir.join("store.vlt"))?,
                    login,
                    &factors,
                )
            } else {
                read(dir, login, &factors)
            }
        }
        _ => Err(
            "usage: scoped_conformance platform | edit-v1 IN OUT | check-v1 FILE | write|check DIR [MASK] | write-multipart|check-multipart|transfer|validate DIR | write-compact|edit-compact|check-compact directory|file DIR | check-directory-backup|check-file-backup SENDER EDITED | edit|edit-simple-login|edit-detailed-login|edit-simple-package|edit-detailed-package IN OUT",
        ),
    }
}

fn main() -> ExitCode {
    if let Err(code) = run() {
        eprintln!("{code}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
