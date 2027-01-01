//! One host-selected origin. Suppress redirects, proxies and ambient credentials.
use crate::{COMMIT_UNCERTAIN, DENIED, STALE, identity::DeviceProof};
use serde::Serialize;
use std::{
    cell::{Cell, RefCell},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ureq::{
    Agent, Body,
    http::{HeaderValue, Response, Uri, header},
    tls::{Certificate, RootCerts, TlsConfig},
};
use vault::{INVALID, IO, Result, UNSUPPORTED, scoped::Id};
use vault_base::crypto;
use zeroize::Zeroizing;

const MAX_JSON: usize = 12 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Traffic {
    /// Completed HTTP requests and JSON bytes. Headers and TLS records are separate.
    pub requests: u64,
    pub sent: u64,
    pub received: u64,
    pub uploaded_packets: u64,
    pub uploaded_bytes: u64,
    pub downloaded_packets: u64,
    pub downloaded_bytes: u64,
}

pub(crate) struct Transport<'a> {
    agent: Agent,
    endpoint: String,
    token: RefCell<Zeroizing<String>>,
    pub(crate) proof: &'a DeviceProof,
    pub(crate) traffic: Cell<Traffic>,
}

fn validate_endpoint(endpoint: &str, loopback: bool) -> Result<()> {
    let uri = endpoint.parse::<Uri>().map_err(|_| INVALID)?;
    let authority = uri.authority().ok_or(INVALID)?.as_str();
    if authority.is_empty()
        || authority.contains('@')
        || authority.to_ascii_lowercase() != authority
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        || uri.host().is_none_or(str::is_empty)
        || authority.ends_with(':')
        || uri
            .port()
            .is_some_and(|_| uri.port_u16().is_none_or(|p| p == 0))
    {
        return Err(INVALID);
    }
    let canonical = if loopback {
        format!(
            "http://127.0.0.1:{}/v1/vault",
            uri.port_u16().ok_or(INVALID)?
        )
    } else {
        if uri.port_u16() == Some(443) {
            return Err(INVALID);
        }
        format!("https://{authority}/v1/vault")
    };
    if canonical != endpoint {
        return Err(INVALID);
    }
    Ok(())
}

impl<'a> Transport<'a> {
    pub(crate) fn new(
        endpoint: String,
        token: String,
        proof: &'a DeviceProof,
        loopback: bool,
        root: Option<&[u8]>,
    ) -> Result<Self> {
        validate_endpoint(&endpoint, loopback)?;
        let token = Self::credential(token)?;
        Self::connect(endpoint, token, proof, loopback, root)
    }

    fn credential(token: String) -> Result<Zeroizing<String>> {
        let token = Zeroizing::new(token);
        let suffix = token.strip_prefix("vlt_").ok_or(INVALID)?;
        if suffix.len() != 43
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(INVALID);
        }
        Ok(token)
    }

    pub(crate) fn refresh(&self, token: String) -> Result<()> {
        self.token.replace(Self::credential(token)?);
        Ok(())
    }

    fn connect(
        endpoint: String,
        token: Zeroizing<String>,
        proof: &'a DeviceProof,
        loopback: bool,
        root: Option<&[u8]>,
    ) -> Result<Self> {
        let mut config = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .max_response_header_size(8192)
            .timeout_global(Some(Duration::from_secs(30)));
        if let Some(der) = root {
            if der.is_empty() || loopback {
                return Err(INVALID);
            }
            let ca = Certificate::from_der(der).to_owned();
            config = config.tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::new_with_certs(&[ca]))
                    .build(),
            );
        }
        Ok(Self {
            agent: Agent::new_with_config(config.build()),
            endpoint,
            token: RefCell::new(token),
            proof,
            traffic: Cell::default(),
        })
    }

    pub(crate) fn post(&self, bytes: &[u8], commit: bool) -> Result<Vec<u8>> {
        if bytes.len() > MAX_JSON {
            return Err(UNSUPPORTED);
        }
        let nonce = Id::random()?.hex();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IO)?
            .as_secs();
        let proof = crypto::hex(&self.proof.public_key());
        let token = self.token.borrow();
        let message = format!(
            "vault-request-v1\nPOST\n{}\n{}\n{proof}\n{time}\n{nonce}\n{}\n",
            self.endpoint,
            crypto::fingerprint(token.as_bytes())?,
            crypto::fingerprint(bytes)?
        );
        let signature = self.proof.sign_request(message.as_bytes())?;
        let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut authorization = HeaderValue::from_str(&bearer).map_err(|_| INVALID)?;
        authorization.set_sensitive(true);
        let response = self
            .agent
            .post(self.endpoint.as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, authorization)
            .header("X-Vault-Key", proof)
            .header("X-Vault-Time", time.to_string())
            .header("X-Vault-Nonce", nonce)
            .header("X-Vault-Signature", crypto::hex(&signature))
            .send(bytes)
            .map_err(|_| if commit { COMMIT_UNCERTAIN } else { IO })?;
        let (status, body) =
            reply(response).map_err(|error| if commit { COMMIT_UNCERTAIN } else { error })?;
        let mut stats = self.traffic.get();
        stats.requests += 1;
        stats.sent += bytes.len() as u64;
        stats.received += body.len() as u64;
        self.traffic.set(stats);
        match (status, body.as_slice()) {
            (200, b"{}") => Ok(body),
            (200, _) if !commit => Ok(body),
            (400, br#"{"error":"invalid"}"#) => Err(INVALID),
            (403, br#"{"error":"denied"}"#) => Err(DENIED),
            (409, br#"{"error":"stale"}"#) => Err(STALE),
            (413, br#"{"error":"limit"}"#) => Err(UNSUPPORTED),
            (503, br#"{"error":"io"}"#) => Err(IO),
            _ if commit => Err(COMMIT_UNCERTAIN),
            _ => Err(INVALID),
        }
    }
}

fn reply(mut response: Response<Body>) -> Result<(u16, Vec<u8>)> {
    let status = response.status().as_u16();
    let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
    if types.next().is_none_or(|value| value != "application/json")
        || types.next().is_some()
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(INVALID);
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_JSON as u64)
        .read_to_vec()
        .map_err(|_| IO)?;
    if !body.starts_with(b"{")
        || !body.ends_with(b"}")
        || body.iter().any(|b| !b.is_ascii_graphic() || *b == b'\\')
    {
        return Err(INVALID);
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_origin_is_explicit_and_never_plaintext_off_loopback() {
        for url in [
            "http://example.org/v1/vault",
            "https://user@host/v1/vault",
            "https://name:443/v1/vault",
            "https://host/v1/vault?redirect",
            "https://host/v1/vault#fragment",
            "https://host:0/v1/vault",
        ] {
            assert!(validate_endpoint(url, false).is_err());
            assert!(validate_endpoint(url, true).is_err());
        }
        assert!(validate_endpoint("https://example.org/v1/vault", false).is_ok());
        assert!(validate_endpoint("http://127.0.0.1:8090/v1/vault", true).is_ok());
        assert!(validate_endpoint("http://127.0.0.1:8090/v1/vault", false).is_err());
    }
}
