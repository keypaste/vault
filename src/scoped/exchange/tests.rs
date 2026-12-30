use super::{Export, Import};
use crate::{
    Result, UNSUPPORTED,
    scoped::{
        testing::{Memory, keys},
        *,
    },
};

const START: &str = r#"<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Test</Name><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>"#;
const END: &str = "</Entry></Group></Root></KeePassFile>";

#[test]
fn preview_refuses_ambiguous_content_and_unexportable_tags() -> Result<()> {
    let original = format!("{START}<Tags>one,two</Tags>{END}");
    drop(Import::preview(&original)?);
    for invalid in [
        original.replace("one,two", "one; two"),
        original.replace("one,two", &"one,".repeat(257)),
        format!("<!DOCTYPE KeePassFile [<!ENTITY demo 'test'>]>{original}"),
        original.replace("AAAAAg==", "AAAAAQ=="),
        format!("{START}<Binary><Key>missing</Key><Value Ref=\"0\"/></Binary>{END}"),
        format!(
            "{START}<String><Key>x</Key><Value Protected=\"True\">encrypted</Value></String>{END}"
        ),
        format!("{START}<String><Key>x</Key><Value/><Value/></String>{END}"),
        format!("{START}<UnknownPayload>demo</UnknownPayload>{END}"),
    ] {
        assert!(Import::preview(&invalid).is_err());
    }
    let many = format!("{START}<Tags>{}</Tags>{END}", "one;".repeat(257));
    assert_eq!(Import::preview(&many).err(), Some(UNSUPPORTED));
    Ok(())
}

#[test]
fn absent_recycle_bin_is_distinct_from_an_invalid_entry_id() -> Result<()> {
    let xml = format!("{START}{END}").replace(
        "<Meta/>",
        "<Meta><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID></Meta>",
    );
    drop(Import::preview(&xml)?);
    assert!(Import::preview(&xml.replace("AAAAAg==", "AAAAAA==")).is_err());
    Ok(())
}

#[test]
fn protected_titles_and_values_never_reach_search_or_the_report() -> Result<()> {
    let xml = format!(
        r#"{START}<String><Key>Title</Key><Value ProtectInMemory="True">Hidden name</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">Hidden value</Value></String>
        <String><Key>URL</Key><Value>https://example.test/private</Value></String>{END}"#
    );
    let store = Memory::default();
    let (key, writers, signer) = keys()?;
    let plan = Import::preview(&xml)?;
    assert!(
        plan.report()
            .differences()
            .all(|(_, msg)| !msg.contains("Hidden"))
    );
    let mut group = plan.stage(&store, key, writers, &signer)?;
    assert!(store.heads.borrow().is_empty());
    group.save(&store, &signer)?;
    for term in [
        "Hidden name",
        "Hidden value",
        "https://example.test/private",
    ] {
        assert!(group.search(&store, term)?.is_empty());
    }
    let mut out = vec![];
    Export::preview(&group, &store)?.write(&mut out)?;
    let xml = std::str::from_utf8(&out).unwrap();
    assert!(xml.contains("<Key>Title</Key><Value ProtectInMemory=\"True\">Hidden name</Value>"));
    Ok(())
}

#[test]
fn trash_descendants_do_not_inherit_guessed_deletion_times_or_original_parents() -> Result<()> {
    let xml = r#"<KeePassFile><Meta><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAg==</RecycleBinUUID></Meta>
    <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Main</Name>
    <Group><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><Name>Bin</Name>
    <Group><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><Name>Discarded</Name>
    <Times><LocationChanged>2024-01-01T00:00:00Z</LocationChanged></Times>
    <Entry><UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID><PreviousParentGroup>AAAAAAAAAAAAAAAAAAAAAQ==</PreviousParentGroup>
    <Times><LocationChanged>2010-01-01T00:00:00Z</LocationChanged></Times></Entry>
    </Group></Group></Group></Root></KeePassFile>"#;
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let group = Import::preview(xml)?.stage(&store, key, writers, &signer)?;
    let items = group.records(&store, true)?;
    assert_eq!(items.len(), 2);
    assert_eq!(
        group
            .read(&store, items[0])?
            .metadata()
            .trash
            .unwrap()
            .deleted_at,
        Some(1704067200)
    );
    let nested = group.read(&store, items[1])?.metadata().trash.unwrap();
    assert_eq!((nested.deleted_at, nested.original_folder), (None, None));
    Ok(())
}

#[test]
fn export_rechecks_the_reviewed_head_before_writing_any_bytes() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let store = Memory::default();
    let mut live = Group::new(key.clone(), writers.clone());
    let initial = live.save(&store, &signer)?;
    let mut other = Group::open(&store, key, writers, initial)?;
    let preview = Export::preview(&live, &store)?;
    other.put(&store, &signer, &Record::new(Search::new("late"))?)?;
    other.save(&store, &signer)?;
    let mut out = vec![];
    assert_eq!(preview.write(&mut out), Err(crate::recovery::STALE));
    assert!(out.is_empty());
    Ok(())
}

#[test]
fn a_host_can_stop_private_application_data_in_history_before_import() {
    let xml = format!(
        "{START}<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><String><Key>Local only</Key><Value>test</Value></String></Entry></History>{END}"
    );
    let result = Import::screened(&xml, |record| {
        if record.fields().any(|(_, name)| name == "Local only") {
            return Err("host_excluded_record");
        }
        Ok(())
    });
    assert_eq!(result.err(), Some("host_excluded_record"));
}
