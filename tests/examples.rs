//! Opens every example vault and compares everything that a reader can show.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
use keypaste_cbor::Decoder;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use vault::contract::{Error, Hash, HeadName, Id, Place, Result};
use vault::crypto::{Cost, random, sha256, verify};
use vault::item::{Item, ItemKind};
use vault::record::{RecoveryCode, Role};
use vault::store::Store;
use vault::tree::Version;
use vault::vault::{
    AcceptedBy, Changes, DevicePlace, DraftFate, Edit, NewDevice, NewLock, NewVault, OwnerChange,
    Rights, ServiceHeads, Vault,
};
use vault::verify::{
    Contents, LastSeen, OpenFile, OpenSection, Reader, Remembered, Unlock, Warning,
};
use vault::wire::{Factors, encode};

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("model/examples")
}

fn read(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(folder().join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    let pair = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(pair).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes_of(value: &Value) -> Vec<u8> {
    unhex(value.as_str().unwrap().strip_prefix("hex:").unwrap())
}

/// The form of the expected results. A long value is given by its length and hash.
fn shown(bytes: &[u8], short: impl FnOnce() -> String) -> Value {
    if bytes.len() > 1024 {
        return json!({"length": bytes.len(), "sha256": hex(&sha256(&[bytes]).0)});
    }
    Value::String(short())
}

fn shown_bytes(bytes: &[u8]) -> Value {
    shown(bytes, || format!("hex:{}", hex(bytes)))
}

fn any_value(decoder: &mut Decoder<'_>) -> Value {
    if let Ok(number) = decoder.uint() {
        return number.into();
    }
    if let Ok(bytes) = decoder.bytes() {
        return shown_bytes(bytes);
    }
    if let Ok(text) = decoder.text() {
        return shown(text.as_bytes(), || text.to_owned());
    }
    if let Ok(flag) = decoder.boolean() {
        return flag.into();
    }
    if decoder.null().is_ok() {
        return Value::Null;
    }
    if let Ok(count) = decoder.array() {
        return (0..count).map(|_| any_value(decoder)).collect();
    }
    let count = decoder.map().unwrap();
    let entry = |_| (decoder.uint().unwrap().to_string(), any_value(decoder));
    Value::Object((0..count).map(entry).collect())
}

fn word(error: Error) -> &'static str {
    match error {
        Error::NeedsNewerApp => "needs newer app",
        Error::OlderThanLastSeen => "older than last seen",
        Error::DoesNotMatchLastSeen => "does not match last seen",
        Error::Missing => "missing",
        Error::NotAllowed => "not allowed",
        Error::Damaged(Place::Input) => panic!("damage without its place"),
        Error::Damaged(_) => "damaged",
        other => panic!("{other}"),
    }
}

fn warning(warning: &Warning) -> &'static str {
    match warning {
        Warning::NeedsNewerApp => "needs newer app",
        Warning::NotRenewed => "not renewed",
        Warning::NotConfirmedByHome => "not confirmed by home",
        Warning::BookmarkDoesNotMatch => "bookmark does not match",
        Warning::EarlierKeysListed => "earlier keys listed",
        Warning::DoesNotFollowTheSaveBefore => "does not follow the save before",
        Warning::CannotBeCompared => "cannot be compared with the save before",
        Warning::SectionsCanBeMissing => "list of sections can be incomplete",
    }
}

fn live(contents: &Contents<'_>, item: &Id, version: &Version) -> Result<Value> {
    let found = contents.item(item, version)?;
    let mut files = Map::new();
    for file in &found.details.files {
        let mut bytes = Vec::new();
        contents.read_file(file, |piece| {
            bytes.extend_from_slice(piece);
            Ok(())
        })?;
        files.insert(format!("hex:{}", hex(file.id.bytes())), shown_bytes(&bytes));
    }
    let (summary, details) = found.encode()?;
    let mut details = any_value(&mut Decoder::new(details.bytes()));
    if !files.is_empty() {
        details["4"] = files.into();
    }
    let summary = any_value(&mut Decoder::new(summary.bytes()));
    Ok(json!(["live", summary, details]))
}

fn versions(contents: &Contents<'_>, item: &Id, versions: &[Version]) -> Value {
    let one = |version: &Version| {
        if version.content.is_none() {
            return json!(["deleted", null, null]);
        }
        live(contents, item, version).unwrap_or_else(|error| match error {
            Error::NeedsNewerApp => json!(["newer", word(error), null]),
            _ => json!(["damaged", word(error), null]),
        })
    };
    versions.iter().map(one).collect()
}

/// Everything in one section.
fn section(contents: &Contents<'_>) -> Value {
    let rows = contents.rows();
    let mut items = Map::new();
    for row in &rows.rows {
        let mut shown = Map::new();
        let current = versions(contents, &row.item, &row.versions);
        shown.insert("current".into(), current);
        match contents.history(&row.item) {
            Ok(history) => {
                let earlier = history
                    .earlier
                    .iter()
                    .map(|version| shown_bytes(version.id.bytes()));
                shown.insert("earlier".into(), earlier.collect());
                let erased = history.erased.iter().map(|id| shown_bytes(id.bytes()));
                shown.insert("erased".into(), erased.collect());
            }
            Err(error) => {
                shown.insert("history".into(), word(error).into());
            }
        }
        items.insert(hex(row.item.bytes()), shown.into());
    }
    let faults = rows.faults.iter();
    let faults = faults.map(|(path, error)| json!([hex(path.prefix()), word(*error)]));
    json!({
        "revision": contents.head.save.revision,
        "last_check": contents.head.last_check,
        "list_faults": faults.collect::<Value>(),
        "items": items,
    })
}

struct Report(BTreeMap<&'static str, Map<String, Value>>);

impl Report {
    fn add(&mut self, id: Hash, open: &OpenSection<'_>) {
        let name = hex(&id.0);
        match &open.contents {
            Ok(contents) => {
                let shown = section(contents);
                self.0
                    .get_mut("sections")
                    .unwrap()
                    .insert(name.clone(), shown);
            }
            Err(error) => {
                self.0
                    .get_mut("faults")
                    .unwrap()
                    .insert(name.clone(), word(*error).into());
            }
        }
        let warnings = &open.warnings;
        if !warnings.is_empty() {
            let warnings = warnings.iter().map(warning).collect();
            self.0.get_mut("warnings").unwrap().insert(name, warnings);
        }
    }
}

fn remembered(value: &Value) -> Option<Remembered> {
    if value.is_null() {
        return None;
    }
    let bytes = encode(|encoder| write(encoder, value)).unwrap();
    let found = Remembered::decode(&bytes).unwrap();
    assert_eq!(found.encode().unwrap(), bytes);
    Some(found)
}

fn write(encoder: &mut keypaste_cbor::Encoder<'_>, value: &Value) -> keypaste_cbor::Result<()> {
    match value {
        Value::Array(values) => {
            encoder.array(values.len())?;
            values.iter().try_for_each(|value| write(encoder, value))
        }
        Value::Number(number) => encoder.uint(number.as_u64().unwrap()),
        other => encoder.bytes(&bytes_of(other)),
    }
}

fn open(folder: &Path, test: &Value) -> Result<Value> {
    let path = folder.join(test["file"].as_str().unwrap());
    let store = Store::open_import(&path)?;
    store.read(|view| {
        let reader = Reader::new(view);
        let given = &test["open"];
        let file = given.get("file").map(bytes_of);
        let answer = given
            .get("answer")
            .map(|answer| bytes_of(answer).try_into().unwrap());
        let factors = Factors {
            password: given["password"].as_str(),
            file: file.as_deref(),
            hardware: answer.as_ref(),
        };
        let known = remembered(&test["remembered"]);
        let last_seen = || known.as_ref().map_or(LastSeen::FirstUse, LastSeen::Known);
        let opened = OpenFile::open(&reader, last_seen(), Unlock::Factors(factors))?;
        if let Some(code) = test["code"].as_str() {
            let code = RecoveryCode::parse(code)?;
            let other = OpenFile::open(&reader, last_seen(), Unlock::Code(code))?;
            let ring = |file: &OpenFile<'_>| file.keyring.encode().unwrap().bytes().to_vec();
            assert_eq!(ring(&other), ring(&opened));
        }
        let names = view.head_names()?;
        // The value of the given up section is older than its file.
        let is_newest = known.is_some()
            && !["given-up.vault", "damaged-older-save.vault"]
                .contains(&test["file"].as_str().unwrap());
        if is_newest {
            assert_eq!(Some(opened.remember(names.iter().copied())?), known);
        }
        let mut report = Report(
            ["sections", "faults", "warnings"]
                .map(|k| (k, Map::new()))
                .into(),
        );
        let home = opened.identity.body.home.section;
        report.add(home, &opened.home);
        let stored = names.iter().filter_map(|name| match name {
            HeadName::Section(section) => Some(*section),
            _ => None,
        });
        for id in opened.sections(stored) {
            report.add(id, &opened.section(id));
        }
        for (name, state) in [
            ("unlock box", opened.unlock_box),
            ("recovery box", opened.recovery_box),
        ] {
            if let Err(error) = state {
                let warnings = report.0.get_mut("warnings").unwrap();
                warnings.insert(name.into(), json!([word(error)]));
            }
        }
        Ok(json!({
            "identity": shown_bytes(&opened.identity.body.id.0),
            "sections": report.0["sections"],
            "faults": report.0["faults"],
            "warnings": report.0["warnings"],
        }))
    })
}

#[test]
fn every_example_opens_with_the_expected_result() {
    let tests = read("expected.json");
    assert_eq!(tests.len(), 19);
    for test in tests {
        let found = open(&folder(), &test).unwrap_or_else(|error| json!({"error": word(error)}));
        let expected = &test["expected"];
        for part in ["error", "identity", "faults", "warnings"] {
            assert_eq!(
                found.get(part),
                expected.get(part),
                "{} {part}",
                test["file"]
            );
        }
        assert!(found == *expected, "{}: another content", test["file"]);
    }
}

#[test]
fn every_signature_case_has_the_expected_result() {
    let tests = read("signatures.json");
    assert_eq!(tests.len(), 8);
    for test in tests {
        let part = |name: &str| unhex(test[name].as_str().unwrap());
        let public = part("public").try_into().unwrap();
        let signature = part("signature").try_into().unwrap();
        let valid = verify(&public, &part("message"), &signature);
        assert_eq!(Value::Bool(valid), test["valid"], "{}", test["case"]);
    }
}

fn note(text: &str) -> Item {
    let mut note = Item::new(ItemKind::Note).unwrap();
    note.summary.title = Some(text.to_owned());
    note
}

/// Uses the commands in a new folder and describes each file for the model.
fn make_vaults(folder: &Path) -> Vec<Value> {
    let lock = |file| NewLock {
        factors: Factors {
            password: Some("example password e\u{301}"),
            file,
            hardware: None,
        },
        cost: Cost::new(3, 65_536).unwrap(),
        challenge: None,
    };
    let path = folder.join("engine.vault");
    let new = NewVault::prepare();
    let code = new.code().print().text().to_owned();
    let mut vault = new.create(&path, &code, &lock(None)).unwrap().value;
    let home = vault.home();
    let home = vault.open_section(home).unwrap().value.0;
    let side = vault.create_section().unwrap().value;
    let side = vault.open_section(side).unwrap().value.0;
    // More than one leaf, a long history and a file of two pieces.
    let edits = (0..100).map(|number| Edit::add(note(&number.to_string())));
    let saved = vault.save(&side, edits.collect()).unwrap().value;
    let (item, mut version) = saved[0];
    for number in 0..13 {
        let edit = Edit::replace(item, vec![version], note(&format!("edit {number}")));
        version = vault.save(&side, vec![edit]).unwrap().value[0].1;
    }
    let data = vec![5; 300_000];
    let mut source = data.as_slice();
    let edit = Edit::add(note("file")).with_file("a.bin", &mut source);
    let with_file = vault.save(&side, vec![edit]).unwrap().value[0];
    let moved = vault.move_item(&side, with_file.0, with_file.1, &home);
    let moved = moved.unwrap().value;
    let _ = vault.change_history_limit(&side, 3).unwrap();
    let kept = vault.kept_saves(side.id()).unwrap();
    let _ = vault.go_back(&kept[3], &[]).unwrap();
    let review = vault.review(side.id()).unwrap();
    let _ = vault.sign_check(review).unwrap();
    vault
        .back_up(&folder.join("backup.vault"), {
            vault::vault::Unlock::Factors(lock(None).factors)
        })
        .unwrap();
    let before = vault.remembered();
    let new_code = vault.new_code();
    let printed = new_code.print();
    let typed = Some((&new_code, printed.text()));
    let key_file = b"example key file";
    let _ = vault.change_keys(&lock(Some(key_file)), typed).unwrap();
    let seen = vault.history(&home, moved).unwrap().current[0].0;
    let _ = vault
        .save(&home, vec![Edit::delete(moved, vec![seen])])
        .unwrap();
    vault.clean_up().unwrap();
    let known = vault.remembered();
    std::fs::copy(&path, folder.join("devices.vault")).unwrap();
    vault.lock().unwrap();
    let synced = sync(&folder.join("devices.vault"), lock(Some(key_file)).factors);
    let [owner, member] = share(folder, &lock(None));

    let password = "example password \u{e9}";
    let value = |known: &Remembered| any_value(&mut Decoder::new(&known.encode().unwrap()));
    let open = json!({"password": password, "file": shown_bytes(key_file)});
    vec![
        json!({"file": "engine.vault", "open": open, "remembered": value(&known),
            "code": printed.text()}),
        json!({"file": "devices.vault", "open": open, "remembered": value(&synced),
            "code": printed.text()}),
        json!({"file": "owner.vault", "open": {"password": password},
            "remembered": value(&owner.0), "code": owner.1}),
        json!({"file": "other-owner.vault", "open": {"password": password},
            "remembered": value(&member.0), "code": member.1}),
        json!({"file": "backup.vault", "open": {"password": password},
            "remembered": value(&before), "code": code}),
    ]
}

/// An organization with two owners, one shared section and one change of the owners' keys. It
/// gives for each file what its person keeps outside, and the code.
fn share(folder: &Path, lock: &NewLock<'_>) -> [(Remembered, String); 2] {
    let create = |name: &str| {
        let new = NewVault::prepare();
        let code = new.code().print().text().to_owned();
        let vault = new.create(&folder.join(name), &code, lock).unwrap().value;
        (vault, code)
    };
    let (mut ana, ana_code) = create("owner.vault");
    let (mut ben, ben_code) = create("other-owner.vault");
    let first = ana.create_organization().unwrap().value;
    let directory = ana.open_section(first).unwrap().value.0;
    let section = ana.create_organization_section(&directory).unwrap().value;
    let open = ana.open_section(section).unwrap().value.0;
    let _ = ana.save(&open, vec![Edit::add(note("shared"))]).unwrap();

    let times = (1, 9);
    let ben_record = ben.remembered().identity_record;
    let invitation = {
        let block = |block| ben.block(block);
        ana.invite_owner(&directory, ben_record, times, &block)
            .unwrap()
    };
    let (package, secret) = (&invitation.package, &invitation.secret);
    let proof = ben.accept_invitation(package, secret, 2, &|block| ana.block(block));
    let proof = proof.unwrap();
    let add = OwnerChange {
        add: Some((&invitation, &proof, 3)),
        ..OwnerChange::default()
    };
    let change = |ana: &mut Vault, ben: &Vault, next: &OwnerChange<'_>| {
        let block = |block| ben.block(block);
        let mut proposal = ana.propose_owners(first, next, &block).unwrap();
        ana.vote(first, &mut proposal).unwrap();
        for section in ana.change_owners(first, &proposal).unwrap().value {
            let _ = ana.renew(section).unwrap();
        }
    };
    change(&mut ana, &ben, &add);
    let rights = Rights {
        role: Role::Editor,
        history: true,
    };
    let block = |block| ben.block(block);
    let open = ana.open_section(section).unwrap().value.0;
    let invited = ana.invite_member(&open, ben_record, rights, times, &block);
    let invitation = invited.unwrap();
    let (package, secret) = (&invitation.package, &invitation.secret);
    let proof = ben.accept_invitation(package, secret, 2, &|block| ana.block(block));
    let proof = proof.unwrap();
    let _ = ana.add_member(&invitation, &proof, 3, &block).unwrap();
    // New keys of one owner reach both sections through the next owner record.
    let _ = ana.change_keys(lock, None).unwrap();
    change(&mut ana, &ben, &OwnerChange::default());

    let heads = ServiceHeads::from([first, section].map(|section| {
        let all = ana.sections().unwrap().into_iter();
        let mut all = all.filter(|one| one.section == section);
        (section, all.next().unwrap().state.unwrap().point.save)
    }));
    let given = ana.give(&ServiceHeads::new()).unwrap().into_iter();
    let uploads = given.flat_map(|given| given.uploads.unwrap());
    let votes: BTreeMap<_, _> = uploads.flat_map(|upload| upload.votes).collect();
    let changes = Changes {
        heads: &heads,
        block: &|block| ana.block(block),
        votes: &|record| votes.get(&record).cloned().ok_or(Error::Missing),
    };
    for taken in ben.take(&changes, None).unwrap().value.sections {
        assert!(taken.change.unwrap().missing.is_empty());
        let open = ben.open_section(taken.section).unwrap().value.0;
        let _ = ben.confirm_section(&open).unwrap();
    }
    let given = ben.give(&ServiceHeads::from([])).unwrap();
    for upload in given.into_iter().filter_map(|given| given.uploads.ok()) {
        for upload in upload {
            let _ = ben.accepted(&upload).unwrap();
        }
    }
    [(ana, ana_code), (ben, ben_code)].map(|(vault, code)| {
        let known = vault.remembered();
        vault.lock().unwrap();
        (known, code)
    })
}

/// Adds a device, has one draft accepted and another one joined with a new list. One more draft
/// stays.
fn sync(path: &Path, factors: Factors<'_>) -> Remembered {
    let unlock = Unlock::Factors(factors);
    let done = Vault::unlock(path, LastSeen::FirstUse, unlock, AcceptedBy::ThisFile);
    let mut vault = done.unwrap().value;
    let mut device = NewDevice::prepare();
    let invitation = vault.invite_device(device.target(), 1, 9).unwrap();
    let block = |block| vault.block(block);
    let (package, secret) = (&invitation.package, &invitation.secret);
    let proof = device.accept(package, secret, 2, &block).unwrap();
    let place = DevicePlace::Elsewhere;
    let _ = vault.add_device(&invitation, &proof, 3, place).unwrap();
    let home = vault.home();
    let section = vault.open_section(home).unwrap().value.0;
    let heads = |vault: &Vault| -> ServiceHeads {
        let all = vault.sections().unwrap().into_iter();
        all.map(|one| (one.section, one.state.unwrap().point.save))
            .collect()
    };
    let draft = |vault: &mut Vault, text| {
        let _ = vault.save(&section, vec![Edit::add(note(text))]).unwrap();
    };
    draft(&mut vault, "accepted");
    let given = vault.give(&heads(&vault)).unwrap().remove(0);
    let _ = vault.accepted(&given.uploads.unwrap()[0]).unwrap();
    draft(&mut vault, "joined");
    let service = heads(&vault);
    let pending = vault.prepare(&service, |vault| vault.change_history_limit(&section, 4));
    let pending = pending.unwrap();
    let service = ServiceHeads::from([(home, pending.upload.save)]);
    let changes = Changes {
        heads: &service,
        block: &|_| Err(Error::Missing),
        votes: &|_| Err(Error::Missing),
    };
    let taken = vault.finish(&pending, &changes).unwrap().value;
    let change = taken.sections[0].change.as_ref().unwrap();
    assert_eq!(change.draft, DraftFate::Joined);
    let given = vault.give(&heads(&vault)).unwrap().remove(0);
    let _ = vault.accepted(&given.uploads.unwrap()[0]).unwrap();
    draft(&mut vault, "unsent");
    vault.clean_up().unwrap();
    let known = vault.remembered();
    vault.lock().unwrap();
    known
}

#[test]
fn the_reader_of_the_model_opens_the_vaults_of_the_engine() {
    let name = format!("vault-{:?}", Hash(random()));
    let target = std::env::temp_dir().join(name);
    std::fs::create_dir(&target).unwrap();
    let mut tests = make_vaults(&target);
    for test in &mut tests {
        let found = open(&target, test).unwrap();
        assert!(found["faults"] == json!({}) && found["warnings"] == json!({}));
        test["expected"] = found;
    }
    let bytes = serde_json::to_vec(&tests).unwrap();
    std::fs::write(target.join("expected.json"), bytes).unwrap();
    std::fs::copy(
        folder().join("signatures.json"),
        target.join("signatures.json"),
    )
    .unwrap();
    // Only one job of the checks has the libraries that the model needs.
    let result = std::env::var_os("VAULT_MODEL").map(|python| {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("model/open_examples.py");
        Command::new(python)
            .arg("-B")
            .arg(script)
            .arg(&target)
            .status()
    });
    std::fs::remove_dir_all(&target).unwrap();
    assert!(result.is_none_or(|result| result.unwrap().success()));
}
