//! cargo test -p vault-scoped --release --lib metadata_cost -- --ignored --nocapture
use super::{BLOCK, codec, tests::ticket};
use crate::scoped::{Id, Search, budget::check_rows, envelope::Bytes, format::Pages, index::Entry};
use keypaste_cbor::Decoder;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{hint::black_box, time::Instant};
use vault_base::json;
use vault_base::{Result, crypto};

// Typed arrays keep hex conversion in both JSON measurements.
type ArrayTicket = (
    Id,
    Id,
    usize,
    Bytes<32>,
    Bytes<72>,
    u8,
    Bytes<32>,
    Bytes<64>,
);
type ArraySearch = (String, Vec<String>, Vec<String>, Vec<String>, Vec<String>);
type ArrayRow = (
    ArrayTicket,
    ArraySearch,
    bool,
    Vec<ArrayTicket>,
    Vec<u16>,
    u16,
    u16,
    Vec<Bytes<32>>,
);

// Derive the control from the actual page so even optional positions must agree.
fn json_twin<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> T {
    fn item(d: &mut Decoder<'_>) -> Value {
        if let Ok(n) = d.array() {
            Value::Array((0..n).map(|_| item(d)).collect())
        } else if let Ok(b) = d.bytes() {
            crypto::hex(b).into()
        } else if let Ok(s) = d.text() {
            s.into()
        } else if let Ok(i) = d.uint() {
            i.into()
        } else {
            d.boolean().unwrap().into()
        }
    }
    let mut d = Decoder::new(bytes);
    let shape = item(&mut d);
    d.finish().unwrap();
    let twin = serde_json::from_value(shape.clone()).unwrap();
    assert_eq!(serde_json::to_value(&twin).unwrap(), shape);
    twin
}

fn median_ns<T>(run: impl Fn() -> T) -> u128 {
    let mut samples = [0; 201].map(|_| {
        let start = Instant::now();
        let output = black_box(run());
        let ns = start.elapsed().as_nanos();
        drop(output);
        ns
    });
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn report<T: PartialEq, B>(
    name: &str,
    expected: &T,
    bytes: &[u8],
    encode: impl Fn() -> B,
    decode: impl Fn(&[u8]) -> T,
) {
    assert!(decode(bytes) == *expected);
    let write = median_ns(encode);
    let read = median_ns(|| decode(black_box(bytes)));
    println!("{name:<22} {:>8} {write:>11} {read:>11}", bytes.len());
}

fn json<T: Serialize + DeserializeOwned + PartialEq>(name: &str, input: &T) {
    report(
        name,
        input,
        &json::encode(input).unwrap(),
        || json::encode(black_box(input)).unwrap(),
        |bytes| serde_json::from_slice(bytes).unwrap(),
    );
}

// Use the same two-pass heap strategy as CBOR for the layout control.
fn array_json<T: Serialize + DeserializeOwned + PartialEq>(input: &T) {
    let encode = || {
        let value = black_box(input);
        let n = json::encoded_size(value).unwrap();
        let mut out = zeroize::Zeroizing::new(vec![0; n]);
        serde_json::to_writer(&mut out[..], value).unwrap();
        out
    };
    let encoded = encode();
    assert_eq!(&encoded[..], &json::encode(input).unwrap()[..]);
    report("Same layout JSON", input, &encoded, encode, |bytes| {
        serde_json::from_slice(bytes).unwrap()
    });
}

#[test]
#[ignore = "manual release measurement of in-memory metadata codecs"]
fn metadata_cost() -> Result<()> {
    println!("Median of 201 operations including output allocation, excluding output drop.");
    println!("Scoped 3 uses mapped buffers. Page layouts use heap buffers. No roots or envelopes.");
    println!("format                    bytes   encode ns   decode ns");
    let profiles = [
        ("Scoped 4 CBOR", Pages::Scoped4),
        ("Scoped 5 CBOR", Pages::Scoped5),
    ];
    for n in [1, BLOCK] {
        println!("Current rows = {n}");
        let rows: Vec<_> = (1..=n)
            .map(|i| Entry {
                current: ticket(i as u8, 128 + i as u8, 7),
                search: Search::new(format!("sample {i:03}")),
                trashed: false,
                prior: Default::default(),
                history: vec![],
                alternatives: vec![],
                depths: vec![],
            })
            .collect();
        check_rows(&rows, false)?;
        check_rows(&rows, true)?;
        let twin: Vec<ArrayRow> = json_twin(&codec::page(&rows)?);
        for (name, profile) in profiles {
            report(
                name,
                &rows,
                &codec::page_for(profile, &rows)?,
                || codec::page_for(profile, black_box(&rows)).unwrap(),
                |bytes| {
                    let mut out = vec![];
                    codec::read_page(profile, bytes, &mut out).unwrap();
                    out
                },
            );
        }
        json("Scoped 3 JSON", &rows);
        array_json(&twin);
    }

    println!("{BLOCK} past tickets for one record, linear depths implicit in Scoped 3");
    let tickets: Vec<_> = (0..BLOCK).map(|i| ticket(1, 128 + i as u8, 7)).collect();
    let items: Vec<_> = tickets.iter().zip(0u16..).collect();
    let twin: Vec<(ArrayTicket, u16)> = json_twin(&codec::history(Pages::Scoped4, &items)?);
    let expected: Vec<_> = tickets.iter().cloned().zip(0u16..).collect();
    let id = tickets[0].id();
    for (name, profile) in profiles {
        report(
            name,
            &expected,
            &codec::history(profile, &items)?,
            || codec::history(profile, black_box(&items)).unwrap(),
            |bytes| codec::read_history(profile, bytes, id, BLOCK).unwrap(),
        );
    }
    json("Scoped 3 JSON", &tickets);
    array_json(&twin);
    Ok(())
}
