use super::*;
use crate::scoped::{
    Record, Search,
    testing::{Memory, keys},
};
use vault_base::UNSUPPORTED;
use vault_base::json::encode;

// A record ticket with a three-digit length, empty search, row framing and the per-row byte.
const TICKET_BYTES: usize = 608;
const EMPTY_ROW_COST: usize = TICKET_BYTES + 60 + 35 + 1;

#[test]
fn row_budget_counts_escaped_text_and_explicit_depths() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let store = Memory::default();
    let record = Record::new(Search::new("東🦀\"\\/\u{8}\t\n\u{c}\r\u{1}\u{1f}"))?;
    group.put(&store, &signer, &record)?;
    let encoded = encode(group.entry(record.id())?)?;
    let suffix = concat!(
        r#","search":{"title":"東🦀\"\\/\b\t\n\f\r\u0001\u001f","#,
        r#""sites":[],"usernames":[],"tags":[],"places":[]},"history":[]}"#
    );
    assert!(encoded.ends_with(suffix.as_bytes()));
    // UTF-8, quote/backslash/slash, five short escapes and two six-byte escapes.
    let cost = EMPTY_ROW_COST + 7 + 5 + 10 + 12;
    assert_eq!(check_rows(&group.rows, false)?, cost);

    let mut next = group.read(&store, record.id())?;
    next.set_search(Search::new("e\u{301}"))?;
    group.put(&store, &signer, &next)?;
    let edited_cost = EMPTY_ROW_COST + 3 + TICKET_BYTES;
    assert_eq!(group.bytes, edited_cost);
    group.rows[0].depths = vec![0, 1];
    let explicit = encode(&group.rows[0])?;
    assert!(explicit.ends_with(br#","depths":[0,1]}"#));
    assert_eq!(check_rows(&group.rows, false)?, edited_cost + 15);
    Ok(())
}

#[test]
fn an_index_over_budget_never_stages_the_new_record() -> Result<()> {
    let (key, writers, signer) = keys()?;
    let mut group = Group::new(key, writers);
    let store = Memory::default();
    // Leave an exact fit for the composed title. Its decomposed spelling needs one more byte.
    group.bytes = 8_387_584 - (EMPTY_ROW_COST + 2);
    let mut row = Record::new(Search::new("e\u{301}"))?;
    assert_eq!(group.put(&store, &signer, &row), Err(UNSUPPORTED));
    assert!(store.objects.borrow().is_empty());
    assert!(group.is_empty());
    row.set_search(Search::new("é"))?;
    group.put(&store, &signer, &row)?;
    assert_eq!(group.bytes, 8_387_584);
    Ok(())
}
