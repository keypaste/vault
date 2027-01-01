//! Synthetic host. The controller issues test sessions and sees only public identity traffic.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;
use vault::{
    INVALID, IO, Result,
    scoped::{GroupKey, Scope, SigningKey, Writers},
};
use vault_base::crypto;
use vault_sync::{
    Client, DENIED, Receipt,
    identity::{DeviceProof, Intent, Operation, OwnerKit, Role},
};
use zeroize::Zeroizing;

fn exchange(request: Value) -> Result<Zeroizing<String>> {
    let mut output = io::stdout().lock();
    writeln!(output, "{request}").map_err(|_| IO)?;
    output.flush().map_err(|_| IO)?;
    let mut line = Zeroizing::new(String::new());
    if io::stdin().read_line(&mut line).map_err(|_| IO)? == 0 {
        return Err(IO);
    }
    Ok(line)
}

pub fn step(name: &str) -> Result<()> {
    let line = exchange(json!({ "step": name }))?;
    serde_json::from_str::<()>(&line).map_err(|_| INVALID)
}

#[derive(Deserialize)]
pub struct Host {
    endpoint: String,
    ca: String,
}

impl Host {
    pub fn start() -> Result<Self> {
        let config = exchange(json!("start"))?;
        let host: Self = serde_json::from_str(&config).map_err(|_| INVALID)?;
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
}

pub struct Device {
    pub proof: DeviceProof,
    pub signer: SigningKey,
    token: Zeroizing<String>,
}

impl Device {
    pub fn sign_in() -> Result<Self> {
        let response = exchange(json!("signIn"))?;
        Ok(Self {
            proof: DeviceProof::generate()?,
            signer: SigningKey::generate()?,
            token: Zeroizing::new(serde_json::from_str(&response).map_err(|_| INVALID)?),
        })
    }

    pub fn connect(&self, host: &Host) -> Result<Client<'_>> {
        let ca = STANDARD.decode(&host.ca).map_err(|_| INVALID)?;
        Client::https(
            &host.endpoint,
            self.token.to_string(),
            &self.proof,
            self.signer.writer(),
            Some(&ca),
        )
    }

    pub fn renew_approval(
        &self,
        client: &Client<'_>,
        mut intent: Intent,
        kit: &OwnerKit,
    ) -> Result<()> {
        let response = exchange(json!("renew"))?;
        let token: String = serde_json::from_str(&response).map_err(|_| INVALID)?;
        intent.token_hash = crypto::sha256(token.as_bytes())?;
        self.authorize(intent, None, Some(kit))?;
        assert_eq!(client.observed(intent.scope), Err(DENIED));
        client.refresh_bearer(token)
    }

    pub fn creation(&self, scope: Scope, kit: &OwnerKit) -> Result<Intent> {
        Ok(Intent {
            op: Operation::Create,
            scope,
            sequence: 0,
            head: None,
            owner: Some(self.proof.public_key()),
            recovery_key: kit.public_key(),
            proof: self.proof.public_key(),
            writer: self.signer.writer(),
            role: Role::Owner,
            token_hash: crypto::sha256(self.token.as_bytes())?,
            next: None,
        })
    }

    pub fn intent(&self, record: &Record, op: Operation, role: Role) -> Result<Intent> {
        Ok(Intent {
            op,
            scope: record.receipt.scope,
            sequence: record.receipt.sequence,
            head: Some(record.receipt.pin.digest()),
            owner: Some(record.owner),
            recovery_key: record.kit,
            proof: self.proof.public_key(),
            writer: self.signer.writer(),
            role,
            token_hash: crypto::sha256(self.token.as_bytes())?,
            next: None,
        })
    }

    pub fn authorize(
        &self,
        intent: Intent,
        owner: Option<&Device>,
        kit: Option<&OwnerKit>,
    ) -> Result<()> {
        let challenge = exchange(json!({ "begin": intent.begin()? }))?;
        let bytes = challenge.as_bytes();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IO)?
            .as_secs();
        let mut signatures = json!({});
        if intent.op != Operation::Revoke {
            signatures["proof"] = json!(self.proof.sign_proof(&intent, bytes, now)?);
        }
        if let Some(owner) = owner {
            signatures["owner"] = json!(owner.proof.sign_owner(&intent, bytes, now)?);
        }
        if let Some(kit) = kit {
            signatures["kit"] = json!(kit.sign_kit(&intent, bytes, now)?);
        }
        let reply = exchange(json!({ "finish": signatures }))?;
        match reply.trim() {
            "{}" => Ok(()),
            r#"{"error":"denied"}"# => Err(DENIED),
            _ => Err(IO),
        }
    }
}

// All files live below the controller's fresh private directory. Never pass kit or grant bytes over IPC.
fn save(path: &str, bytes: &[u8]) -> Result<()> {
    let dir = Path::new(path).parent().ok_or(IO)?;
    let mut file = NamedTempFile::new_in(dir).map_err(|_| IO)?;
    file.write_all(bytes).map_err(|_| IO)?;
    file.as_file().sync_all().map_err(|_| IO)?;
    file.persist(path).map_err(|_| IO)?;
    #[cfg(unix)]
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| IO)?;
    Ok(())
}

pub fn save_kit(scope: Scope) -> Result<OwnerKit> {
    let kit = OwnerKit::generate(scope)?;
    let expected = kit.public_key();
    save("offline/kit", &kit.export())?;
    drop(kit);
    load_kit(scope, expected)
}

pub fn load_kit(scope: Scope, expected: [u8; 32]) -> Result<OwnerKit> {
    let bytes = Zeroizing::new(fs::read("offline/kit").map_err(|_| IO)?);
    OwnerKit::import(&bytes, scope, expected)
}

// This fixture has one independently enrolled writer per generation. Its second device is a reader.
#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub receipt: Receipt,
    owner: [u8; 32],
    pub kit: [u8; 32],
    writer: [u8; 32],
    pub revision: u64,
    grant: Vec<u8>,
}

impl Record {
    pub fn retain(
        receipt: Receipt,
        owner: &Device,
        revision: u64,
        kit: &OwnerKit,
        key: &GroupKey,
    ) -> Result<Self> {
        let record = Self {
            receipt,
            owner: owner.proof.public_key(),
            kit: kit.public_key(),
            writer: owner.signer.writer(),
            revision,
            grant: kit.wrap_group(key)?,
        };
        record.save("host/pending")?;
        let saved = Self::read("host/pending")?;
        assert_eq!(saved.receipt, receipt);
        Ok(saved)
    }

    pub fn read(path: &str) -> Result<Self> {
        let record: Self =
            serde_json::from_slice(&fs::read(path).map_err(|_| IO)?).map_err(|_| INVALID)?;
        assert_eq!(record.writer, record.receipt.pin.writer());
        Ok(record)
    }

    fn save(&self, path: &str) -> Result<()> {
        save(path, &serde_json::to_vec(self).map_err(|_| INVALID)?)
    }

    pub fn prepare(&self, receipt: Receipt) -> Result<()> {
        assert_eq!(receipt.scope, self.receipt.scope);
        assert_eq!(receipt.pin.writer(), self.writer);
        assert_eq!(receipt.sequence, self.receipt.sequence + 1);
        let mut pending = self.clone();
        pending.receipt = receipt;
        pending.save("host/pending")?;
        assert_eq!(Self::read("host/pending")?.receipt, receipt);
        Ok(())
    }

    pub fn accept(&mut self, receipt: Receipt) -> Result<()> {
        assert_eq!(receipt.scope, self.receipt.scope);
        assert_eq!(receipt.pin.writer(), self.writer);
        assert!(receipt == self.receipt || receipt.sequence == self.receipt.sequence + 1);
        self.receipt = receipt;
        self.save("host/accepted")?;
        if Path::new("host/pending").exists() {
            fs::remove_file("host/pending").map_err(|_| IO)?;
        }
        Ok(())
    }

    pub fn key(&self, kit: &OwnerKit) -> Result<GroupKey> {
        kit.open_group(&self.grant, self.receipt.scope)
    }

    pub fn writers(&self) -> Result<Writers> {
        Writers::new(self.revision, vec![self.writer])
    }
}
