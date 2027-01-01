//! Synthetic host. The controller provisions three sessions directly in a disposable database.
//! Its private working directory and input pipe stand in for independent device key storage.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};
use vault::{
    INVALID, IO, Result,
    scoped::{
        Checkpoint, Factors, GroupKey, Id, IndexedGroup, LogStore, PersonalKey, Scope, SigningKey,
        Writers,
    },
};
use vault_base::crypto::hex;
use vault_sync::{Client, Journal, Receipt, identity::DeviceProof};
use zeroize::Zeroize;

pub const OWNER: usize = 0;
pub const PEER: usize = 1;
pub const READER: usize = 2;
const JOURNALS: [&str; 3] = ["owner", "peer", "reader"];

pub fn retain(path: &str, object: &impl Serialize) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| IO)?;
    serde_json::to_writer(&file, object).map_err(|_| IO)?;
    file.sync_all().map_err(|_| IO)
}

pub fn load<T: DeserializeOwned>(path: &str) -> Result<T> {
    serde_json::from_reader(File::open(path).map_err(|_| IO)?).map_err(|_| INVALID)
}

#[derive(Deserialize)]
pub struct Host {
    endpoint: String,
    ca: Vec<u8>,
    tokens: [String; 3],
    seeds: [[u8; 32]; 3],
    factor: [u8; 32],
}

impl Drop for Host {
    fn drop(&mut self) {
        self.tokens.zeroize();
        self.seeds.zeroize();
        self.factor.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Keys {
    scope: Scope,
    personal: Vec<u8>,
    group: Vec<u8>,
    wrapped: [Vec<u8>; 2],
    writers: [[u8; 32]; 3],
}

impl Host {
    pub fn start() -> Result<Self> {
        let host: Self = serde_json::from_reader(io::stdin().lock()).map_err(|_| INVALID)?;
        let port = host
            .endpoint
            .strip_prefix("https://127.0.0.1:")
            .and_then(|s| s.strip_suffix("/v1/vault"))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(INVALID)?;
        if host.endpoint != format!("https://127.0.0.1:{port}/v1/vault") {
            return Err(INVALID);
        }
        Ok(host)
    }

    pub fn provision(&self) -> Result<()> {
        let key = GroupKey::generate(Id::random()?, Id::random()?)?;
        let scope = key.scope();
        let owner = SigningKey::generate()?;
        let peer = SigningKey::generate()?;
        let writers = [
            owner.writer(),
            peer.writer(),
            SigningKey::generate()?.writer(),
        ];
        let (personal, sealed) =
            PersonalKey::create(scope.owner, scope.vault, &Factors::password(&self.factor))?;
        retain(
            "keys.json",
            &Keys {
                scope,
                writers,
                personal: sealed,
                group: personal.wrap_group(&key)?,
                wrapped: [personal.wrap_signer(&owner)?, personal.wrap_signer(&peer)?],
            },
        )?;
        let proofs = self
            .seeds
            .iter()
            .map(|seed| Ok(hex(&DeviceProof::from_seed(seed)?.public_key())))
            .collect::<Result<Vec<_>>>()?;
        println!(
            "{}",
            json!({
                "scope": format!("{}/{}/{}", scope.owner.hex(), scope.vault.hex(), scope.group.hex()),
                "writers": writers.map(|id| hex(&id)), "proofs": proofs,
            })
        );
        Ok(())
    }

    pub fn unlock(self) -> Result<Fixture> {
        let keys: Keys = load("keys.json")?;
        let scope = keys.scope;
        let personal = PersonalKey::unlock(
            &keys.personal,
            scope.owner,
            scope.vault,
            &Factors::password(&self.factor),
        )?;
        let signer = |i: usize| personal.open_signer(&keys.wrapped[i], keys.writers[i]);
        let proof = |i: usize| DeviceProof::from_seed(&self.seeds[i]);
        Ok(Fixture {
            key: personal.open_group(&keys.group, scope)?,
            signers: [signer(OWNER)?, signer(PEER)?],
            ids: keys.writers,
            writers: Writers::new(1, keys.writers[..2].to_vec())?,
            proofs: [proof(OWNER)?, proof(PEER)?, proof(READER)?],
            personal,
            host: self,
        })
    }
}

pub struct Fixture {
    host: Host,
    personal: PersonalKey,
    pub key: GroupKey,
    pub writers: Writers,
    pub signers: [SigningKey; 2],
    ids: [[u8; 32]; 3],
    proofs: [DeviceProof; 3],
}

impl Fixture {
    pub fn retain_rotation(&self, path: &str, pin: Checkpoint, key: &GroupKey) -> Result<GroupKey> {
        retain(path, &(pin, self.personal.wrap_group(key)?))?;
        self.open_rotation(path, pin, key.scope())
    }

    pub fn open_rotation(&self, path: &str, pin: Checkpoint, scope: Scope) -> Result<GroupKey> {
        let (saved, wrapped): (Checkpoint, Vec<u8>) = load(path)?;
        if saved != pin {
            return Err(INVALID);
        }
        self.personal.open_group(&wrapped, scope)
    }

    pub fn connect(&self, i: usize) -> Result<Client<'_>> {
        Client::https(
            &self.host.endpoint,
            self.host.tokens[i].clone(),
            &self.proofs[i],
            self.ids[i],
            Some(&self.host.ca),
        )
    }

    pub fn create(&self, i: usize, initial: Option<Receipt>) -> Result<Journal> {
        Journal::create(Path::new(JOURNALS[i]), self.key.scope(), initial)
    }

    pub fn resume(&self, i: usize, path: &str) -> Result<Device<'_>> {
        Ok(Device {
            client: self.connect(i)?,
            journal: Journal::open(Path::new(JOURNALS[i]), self.key.scope())?,
            store: LogStore::open(Path::new(path))?,
            fixture: self,
        })
    }
}

pub struct Device<'a> {
    pub client: Client<'a>,
    pub journal: Journal,
    pub store: LogStore,
    pub fixture: &'a Fixture,
}

impl Device<'_> {
    pub fn accepted(&self) -> Result<Receipt> {
        self.journal.accepted().ok_or(INVALID)
    }

    pub fn open(&self, pin: Checkpoint) -> Result<IndexedGroup> {
        IndexedGroup::open(
            &self.store,
            self.fixture.key.clone(),
            self.fixture.writers.clone(),
            pin,
        )
    }

    pub fn pull(&mut self) -> Result<IndexedGroup> {
        self.client.pull_next(
            &mut self.journal,
            self.fixture.key.clone(),
            self.fixture.writers.clone(),
            &self.store,
        )
    }
}
