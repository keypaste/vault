use super::{
    Result,
    fixture::{Fixture, GRANT},
    meter::Meter,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::json;
use std::{
    cell::RefCell,
    fs::{self, File},
    io::{BufWriter, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};
use vault::{INVALID, IO, scoped::Store};
use vault_base::crypto;
use vault_sync::{Client, Journal, Receipt, identity::DeviceProof};
use zeroize::Zeroizing;

struct Capture<'a> {
    log: &'a dyn Store,
    frames: RefCell<BufWriter<File>>,
}
impl Store for Capture<'_> {
    fn head(&self, id: &str) -> vault::Result<Option<String>> {
        self.log.head(id)
    }
    fn get(&self, id: &str) -> vault::Result<Vec<u8>> {
        let data = self.log.get_published(id)?;
        let mut frames = self.frames.borrow_mut();
        frames
            .write_all(&crypto::unhex::<32>(id)?)
            .map_err(|_| IO)?;
        frames
            .write_all(&(data.len() as u32).to_be_bytes())
            .map_err(|_| IO)?;
        frames.write_all(&data).map_err(|_| IO)?;
        Ok(data)
    }
    fn put(&self, _: &str, _: &[u8]) -> vault::Result<()> {
        Err(INVALID)
    }
    fn compare_exchange(&self, _: &str, _: Option<&str>, _: &str) -> vault::Result<()> {
        Err(INVALID)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    export: bool,
    check: Option<String>,
    proof: [u8; 32],
    token: String,
    endpoint: String,
    ca: String,
}
pub(super) fn main() -> Result<()> {
    if fs::metadata(".")?.permissions().mode() & 0o077 != 0 {
        return Err("expected a private directory".into());
    }
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin().take(16384).read_to_end(&mut input)?;
    let message: Control = serde_json::from_slice(&input)?;
    let seed = Zeroizing::new(message.proof);
    let proof = DeviceProof::from_seed(&seed)?;
    let fixture: Fixture = serde_json::from_slice(&fs::read(GRANT)?)?;
    let keys = fixture.unlock()?;
    let scope = fixture.scope;
    let meter = Meter::default();
    let (store, mut group) = keys.open(&meter, None)?;
    let base = group.checkpoint().ok_or("empty")?;
    if group.parent().is_some() || group.committed_records() != fixture.records as u64 {
        return Err("unexpected seed".into());
    }
    fixture.read(&group, &store, 0)?;
    if message.export {
        let capture = Capture {
            log: &store,
            frames: RefCell::new(BufWriter::new(File::create_new("packets.bin")?)),
        };
        let result = group.check_all(&capture, |_| {})?;
        if result.issues != 0
            || result.records != fixture.records
            || result.revisions != result.records
            || result.files != 0
        {
            return Err("unexpected seed contents".into());
        }
        capture.frames.borrow_mut().flush()?;
        println!(
            "{}",
            json!({"scope":format!("{}/{}/{}",scope.owner.hex(),scope.vault.hex(),scope.group.hex()),
            "writer":crypto::hex(&base.writer()),"pin":base.address(),"proof":crypto::hex(&proof.public_key()),
            "tokenHash":crypto::fingerprint(message.token.as_bytes())?,"records":result.records})
        );
        return Ok(());
    }
    if !message.endpoint.starts_with("https://127.0.0.1:") {
        return Err("expected loopback".into());
    }
    let ca = STANDARD.decode(message.ca)?;
    let client = Client::https(
        &message.endpoint,
        message.token,
        &proof,
        base.writer(),
        Some(&ca),
    )?;
    let receipt = Receipt {
        scope,
        pin: base,
        sequence: 1,
    };
    let dir = Path::new("receipts");
    let mut journal = Journal::create(dir, scope, Some(receipt))?;
    if let Some(expected) = message.check {
        drop(group);
        let (pulled, download) = meter.measure("pull", || {
            Ok(client.pull_next(&mut journal, keys.key.clone(), keys.writers.clone(), &store)?)
        })?;
        let actual = journal.accepted().ok_or("receipt missing after download")?;
        if actual.sequence != 2
            || actual.pin.address() != expected
            || pulled.checkpoint() != Some(actual.pin)
            || journal.pending().is_some()
            || pulled.history(&store, fixture.record)?.len() != 1
            || pulled.committed_records() != fixture.records as u64
        {
            return Err("unverified download".into());
        }
        fixture.read(&pulled, &store, 1)?;
        println!(
            "{}",
            json!({"pull":download,"traffic":client.take_traffic()})
        );
        return Ok(());
    }
    let ((pin, version), local) = meter.measure("local", || {
        fixture.change(&keys, &meter, &store, &mut group, 0)
    })?;
    let (next, upload) = meter.measure("sync", || {
        Ok(client.publish(&mut journal, &group, &store)?)
    })?;
    let traffic = client.take_traffic();
    if next.sequence != 2
        || next.pin != pin
        || journal.accepted() != Some(next)
        || journal.pending().is_some()
    {
        return Err("missing receipt".into());
    }
    drop((journal, group, store));
    let reopened = Journal::open(dir, scope)?;
    let (store, group) = keys.open(&meter, Some((base, pin)))?;
    let record = fixture.read(&group, &store, 1)?;
    if reopened.accepted() != Some(next)
        || record.revision() != Some(version)
        || group.history(&store, fixture.record)?.len() != 1
    {
        return Err("failed restart verification".into());
    }
    println!(
        "{}",
        json!({"local":local,"sync":upload,"traffic":traffic,"sequence":next.sequence,"expected":pin.address()})
    );
    Ok(())
}
