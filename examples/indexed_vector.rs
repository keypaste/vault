//! Fresh, in-memory interoperability fixture for tools/indexed/check.py.
//! The public test password opens only this run's synthetic group.
#[cfg(feature = "scoped")]
#[path = "support/memory.rs"]
mod memory;

#[cfg(not(feature = "scoped"))]
fn main() -> Result<(), &'static str> {
    Err("Build indexed_vector with --features scoped")
}

#[cfg(feature = "scoped")]
fn main() -> vault::Result<()> {
    use memory::Memory;
    use vault::scoped::{
        Factors, Format, Group, GroupKey, Id, IndexedGroup, PersonalKey, Record, Search,
        SigningKey, Writers,
    };

    fn login(title: &str, short_slot: bool) -> vault::Result<(Record, Id)> {
        // Exercise both CBOR widths of a first digit and keep the two paths disjoint.
        let mut record = loop {
            let mut search = Search::new(title);
            search.usernames.push("user@example.test".into());
            let row = Record::new(search)?;
            let digit = vault_base::crypto::sha256(row.id().bytes())?[0] >> 2;
            if (digit < 24) == short_slot {
                break row;
            }
        };
        record.add_field("UserName", b"user@example.test")?;
        let password = record.add_field("Password", b"first")?;
        Ok((record, password))
    }

    let key = GroupKey::generate(Id::random()?, Id::random()?)?;
    let scope = key.scope();
    let factors = Factors::password(b"scoped conformance only");
    let (personal, envelope) = PersonalKey::create(scope.owner, scope.vault, &factors)?;
    let grant = personal.wrap_group(&key)?;
    let signer = SigningKey::generate()?;
    let writers = Writers::new(1, vec![signer.writer()])?;
    let source = Memory::default();
    let mut original = Group::with_format(key, writers, Format::CompactLogin);
    let (record, field) = login("Café ☕", true)?;
    let (other, _) = login("Separate", false)?;
    let first = original.put(&source, &signer, &record)?;
    let stable = original.put(&source, &signer, &other)?;
    let mut edit = original.read(&source, record.id())?;
    edit.set_value(field, b"second")?;
    let second = original.put(&source, &signer, &edit)?;
    original.save(&source, &signer)?;

    let store = Memory::default();
    let mut group = IndexedGroup::import_compact(&original, &source, &store, &signer, |_| Ok(()))?;
    let base = group.checkpoint().ok_or(vault::INVALID)?;
    let snapshot = Memory::default();
    group.copy_verified(&store, &snapshot)?;

    let mut edit = group.read(&store, record.id())?;
    edit.set_value(field, b"\0third\xff")?;
    let third = group.put(&store, &signer, &edit)?;
    let next = group.save(&store, &signer)?;
    let change = Memory::default();
    group.stage_to(&store, &change, Some((&snapshot, base)))?;

    let fixture = serde_json::json!({
        "scope": scope, "writer": signer.writer(), "envelope": envelope, "grant": grant,
        "records": [record.id(), other.id()], "revisions": [first, second, third, stable],
        "base": base, "next": next,
        "snapshot": snapshot.objects.into_inner(), "change": change.objects.into_inner()
    });
    println!("{fixture}");
    Ok(())
}
