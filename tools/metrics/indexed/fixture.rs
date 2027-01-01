//! Shared encrypted, synthetic measurement fixture and checkpoint protocol.
use super::{
    Result,
    meter::{Measured, Meter},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::Path,
};
use vault::scoped::{
    Checkpoint, Factors, GroupKey, Id, IndexedGroup, LogStore, PersonalKey, Prepared, Record,
    Scope, SigningKey, Writers,
};
use vault_base::staging;
pub(super) const LOG: &str = "synthetic.vault";
pub(super) const JOURNAL: &str = "checkpoints.json";
pub(super) const GRANT: &str = "synthetic.json";
pub(super) const PASSWORD: &[u8] = b"disposable indexed measurement only";
#[derive(Serialize, Deserialize)]
pub(super) struct Fixture {
    pub(super) scope: Scope,
    pub(super) writer: [u8; 32],
    pub(super) envelope: Vec<u8>,
    pub(super) wrapped_group: Vec<u8>,
    pub(super) wrapped_writer: Vec<u8>,
    pub(super) record: Id,
    pub(super) field: Id,
    pub(super) fields: usize,
    pub(super) density: usize,
    pub(super) width: usize,
    pub(super) records: usize,
}

pub(super) struct Keys {
    pub(super) key: GroupKey,
    pub(super) signer: SigningKey,
    pub(super) writers: Writers,
}

impl Keys {
    pub(super) fn new(key: GroupKey, signer: SigningKey) -> Result<Self> {
        let writers = Writers::new(1, vec![signer.writer()])?;
        Ok(Self {
            key,
            signer,
            writers,
        })
    }

    pub(super) fn open<'a>(
        &self,
        meter: &'a Meter,
        expected: Option<(Checkpoint, Checkpoint)>,
    ) -> Result<(Measured<'a>, IndexedGroup)> {
        let bytes = fs::read(JOURNAL)?;
        meter.checkpoint_read(bytes.len());
        let prepared: Prepared = serde_json::from_slice(&bytes)?;
        if prepared.namespace != self.key.scope().group
            || expected
                .is_some_and(|(old, new)| prepared.base != Some(old) || prepared.candidate != new)
        {
            return Err("unexpected checkpoint".into());
        }
        let store = meter.store(LogStore::open(Path::new(LOG))?);
        let group = IndexedGroup::open(
            &store,
            self.key.clone(),
            self.writers.clone(),
            prepared.candidate,
        )?;
        Ok((store, group))
    }

    pub(super) fn publish(
        &self,
        meter: &Meter,
        group: &mut IndexedGroup,
        store: &Measured<'_>,
    ) -> Result<Checkpoint> {
        let base = group.checkpoint();
        Ok(group.save_with(store, &self.signer, |prepared| {
            if prepared.namespace != self.key.scope().group || prepared.base != base {
                return Err(vault::INVALID);
            }
            let start = std::time::Instant::now();
            let bytes = serde_json::to_vec(&prepared).map_err(|_| vault::IO)?;
            let path = Path::new(JOURNAL);
            staging::stage(path, &bytes)?
                .replace(path)
                .map_err(|_| vault::IO)?;
            File::open(".")
                .and_then(|dir| dir.sync_all())
                .map_err(|_| vault::IO)?;
            meter.retained(bytes.len(), start);
            Ok(())
        })?)
    }
}

pub(super) fn value(record: usize, field: usize, revision: usize) -> String {
    format!("{record:08x}{field:08x}{revision:08x}")
}

impl Fixture {
    pub(super) fn unlock(&self) -> Result<Keys> {
        let personal = PersonalKey::unlock(
            &self.envelope,
            self.scope.owner,
            self.scope.vault,
            &Factors::password(PASSWORD),
        )?;
        Keys::new(
            personal.open_group(&self.wrapped_group, self.scope)?,
            personal.open_signer(&self.wrapped_writer, self.writer)?,
        )
    }

    pub(super) fn read(
        &self,
        group: &IndexedGroup,
        store: &Measured<'_>,
        prior: usize,
    ) -> Result<Record> {
        let record = group.read(store, self.record)?;
        if record.value(self.field)? != value(0, 0, prior).as_bytes()
            || record.fields().count() != self.width
        {
            return Err("wrong target value or width".into());
        }
        Ok(record)
    }

    pub(super) fn change(
        &self,
        keys: &Keys,
        meter: &Meter,
        store: &Measured<'_>,
        group: &mut IndexedGroup,
        prior: usize,
    ) -> Result<(Checkpoint, Id)> {
        let mut row = self.read(group, store, prior)?;
        row.set_value(self.field, value(0, 0, prior + 1).as_bytes())?;
        let revision = group.put(store, &keys.signer, &row)?;
        Ok((keys.publish(meter, group, store)?, revision))
    }
}
