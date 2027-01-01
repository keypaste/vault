//! The process has no input paths. All writes stay inside the driver's private test directory.
use super::fixture::*;
use super::{Result, meter::Meter};
use serde_json::json;
use std::{
    env,
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::Path,
};
use vault::scoped::{
    Factors, GroupKey, Id, IndexedGroup, LogStore, PersonalKey, Record, Search, SigningKey,
};

// A record and its leaf each use one upload, with additional uploads for shared branches.
const BATCH: usize = 101_000;

fn create(fields: usize, density: usize, width: usize) -> Result<()> {
    if !(1..=10_000_000).contains(&fields)
        || !(1..=256).contains(&density)
        || !(1..=fields.min(256)).contains(&width)
        || fs::read_dir(".")?.next().is_some()
    {
        return Err("expected valid dimensions and a fresh empty directory".into());
    }
    let records = 1 + (fields - width).div_ceil(density);
    let meter = Meter::default();
    let ((keys, record, field), sample) = meter.measure("create", || {
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let keys = Keys::new(key, SigningKey::generate()?)?;
        let store = meter.store(LogStore::open(Path::new(LOG))?);
        let mut group = IndexedGroup::new(keys.key.clone(), keys.writers.clone());
        let mut remaining = fields;
        let mut target = None;
        for i in 0..records {
            let mut row = Record::new(Search::new(format!("Synthetic {i:08}")))?;
            let count = if i == 0 {
                width
            } else {
                remaining.min(density)
            };
            for j in 0..count {
                let id = row.add_field(&format!("field-{j:03}"), value(i, j, 0).as_bytes())?;
                if i == 0 && j == 0 {
                    target = Some((row.id(), id));
                }
            }
            remaining -= count;
            group.put(&store, &keys.signer, &row)?;
            if (i + 1) % BATCH == 0 || remaining == 0 {
                keys.publish(&meter, &mut group, &store)?;
            }
        }
        if remaining != 0 || group.committed_records() != records as u64 {
            return Err("incomplete fixture".into());
        }
        let (record, field) = target.ok_or("missing target")?;
        Ok((keys, record, field))
    })?;

    // The envelope transfers fresh synthetic keys between processes outside the timed operations.
    let scope = keys.key.scope();
    let (personal, envelope) =
        PersonalKey::create(scope.owner, scope.vault, &Factors::password(PASSWORD))?;
    let fixture = Fixture {
        scope,
        writer: keys.signer.writer(),
        envelope,
        wrapped_group: personal.wrap_group(&keys.key)?,
        wrapped_writer: personal.wrap_signer(&keys.signer)?,
        record,
        field,
        fields,
        density,
        width,
        records,
    };
    serde_json::to_writer(File::create_new(GRANT)?, &fixture)?;
    println!("{}", json!({"create": sample}));
    Ok(())
}

impl Fixture {
    // A full integrity check authenticates packets. This separate pass checks the actual fixture.
    fn verify_values(
        &self,
        group: &IndexedGroup,
        store: &dyn vault::scoped::Store,
        latest: usize,
    ) -> Result<usize> {
        let mut seen = vec![false; self.records];
        let mut total = 0;
        for id in group.records(store, false)? {
            let row = group.read(store, id)?;
            let i = row
                .search()
                .title
                .strip_prefix("Synthetic ")
                .ok_or("unexpected title")?
                .parse::<usize>()?;
            if i >= self.records || seen[i] || (i == 0) != (id == self.record) {
                return Err("wrong synthetic record".into());
            }
            seen[i] = true;
            let expected = if i == 0 {
                self.width
            } else {
                self.density
                    .min(self.fields - self.width - (i - 1) * self.density)
            };
            let mut columns = [false; 256];
            for (field, label) in row.fields() {
                let j = label
                    .strip_prefix("field-")
                    .ok_or("unexpected field")?
                    .parse::<usize>()?;
                let changed = i == 0 && j == 0;
                if j >= expected
                    || columns[j]
                    || changed != (field == self.field)
                    || row.value(field)? != value(i, j, if changed { latest } else { 0 }).as_bytes()
                {
                    return Err("duplicate, misplaced or wrong synthetic value".into());
                }
                columns[j] = true;
                total += 1;
            }
            if !columns[..expected].iter().all(|ok| *ok) {
                return Err("missing synthetic field".into());
            }
        }
        if total != self.fields || seen.contains(&false) {
            return Err("incomplete fixture".into());
        }
        Ok(total)
    }

    fn trial(&self, prior: usize, inspect: bool) -> Result<()> {
        let meter = Meter::default();
        let (unlocked, unlock) = meter.measure("unlock", || self.unlock())?;
        let keys = &unlocked;
        let ((store, mut group), reopen) = meter.measure("reopen", || keys.open(&meter, None))?;
        let (old, known_read) = meter.measure("known_read", || self.read(&group, &store, prior))?;
        let base = group.checkpoint().ok_or("missing starting checkpoint")?;
        let ((pin, revision), edit) = meter.measure("edit", || {
            let published = self.change(keys, &meter, &store, &mut group, prior)?;
            drop((group, store));
            Ok(published)
        })?;
        let ((store, group), verify) = meter.measure("verify", || {
            let (store, group) = keys.open(&meter, Some((base, pin)))?;
            let row = self.read(&group, &store, prior + 1)?;
            if row.revision() != Some(revision)
                || row.revision() == old.revision()
                || !row.fields().eq(old.fields())
                || group.committed_records() != self.records as u64
            {
                return Err("record, field or revision identity mismatch".into());
            }
            for (id, _) in row.fields() {
                if id != self.field && row.value(id)? != old.value(id)? {
                    return Err("unexpected second field change".into());
                }
            }
            Ok((store, group))
        })?;
        // Rehearse a missing acknowledgement from the durable prepared receipt on a fresh handle.
        let ((), recover) = meter.measure("recover", || {
            let bytes = fs::read(JOURNAL)?;
            meter.checkpoint_read(bytes.len());
            let intent: vault::scoped::Prepared = serde_json::from_slice(&bytes)?;
            let fresh = meter.store(LogStore::open(Path::new(LOG))?);
            let observed =
                IndexedGroup::resume(&fresh, keys.key.clone(), keys.writers.clone(), intent)?
                    .ok_or("recovery lost the saved change")?;
            if observed.checkpoint() != Some(pin)
                || self.read(&observed, &fresh, prior + 1)?.revision() != Some(revision)
            {
                return Err("wrong edit after recovery".into());
            }
            Ok(())
        })?;
        let mut output = json!({
            "recover": recover,
            "unlock": unlock,
            "reopen": reopen,
            "known_read": known_read,
            "edit": edit,
            "verify": verify
        });
        if inspect {
            let history = group.history(&store, self.record)?;
            if history.len() != prior + 1 || history.last().copied() != old.revision() {
                return Err("wrong retained history".into());
            }
            let ((), inspect_log) = meter.measure("inspect_log", || Ok(store.log.inspect()?))?;
            let (audit, check_all) =
                meter.measure("check_all", || Ok(group.check_all(&store, |_| {})?))?;
            if audit.records != self.records
                || audit.revisions != self.records + prior + 1
                || audit.issues != 0
                || audit.files != 0
            {
                return Err("integrity or count mismatch".into());
            }
            let (fields, verify_values) = meter.measure("verify_values", || {
                self.verify_values(&group, &store, prior + 1)
            })?;
            output["verify_values"] = json!(verify_values);
            output["inspect_log"] = json!(inspect_log);
            output["check_all"] = json!(check_all);
            output["checked"] = json!({
                "fields": fields,
                "records": audit.records,
                "revisions": audit.revisions,
                "issues": audit.issues
            });
        }
        println!("{output}");
        Ok(())
    }
}

pub fn run() -> Result<()> {
    if fs::metadata(".")?.permissions().mode() & 0o077 != 0 {
        return Err("run through run.py in a private temporary directory".into());
    }
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [action, fields, density, width] if action == "create" => {
            create(fields.parse()?, density.parse()?, width.parse()?)
        }
        [action, prior, n] if action == "trial" || action == "grow" => {
            let fixture: Fixture = serde_json::from_slice(&fs::read(GRANT)?)?;
            let prior: usize = prior.parse()?;
            if action == "trial" {
                return fixture.trial(prior, n == "check");
            }
            let keys = fixture.unlock()?;
            let meter = Meter::default();
            let (store, mut group) = keys.open(&meter, None)?;
            let end: usize = n.parse()?;
            let ((), growth) = meter.measure("grow", || {
                for i in prior..end {
                    fixture.change(&keys, &meter, &store, &mut group, i)?;
                }
                Ok(())
            })?;
            println!("{}", json!({"grow":growth}));
            Ok(())
        }
        _ => Err("use tools/metrics/indexed/run.py".into()),
    }
}
