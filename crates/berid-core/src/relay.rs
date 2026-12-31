//! Client side of the relay protocol (see `protocol/PROTOCOL.md`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    address::Address,
    error::{Error, Result, data, mls},
    vault::random,
};

/// Upper bound for one relay answer, so a hostile relay cannot fill the memory.
const MAX_RESPONSE: u64 = 16 * 1024 * 1024;

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Checks a relay URL. Plain HTTP is only allowed on this computer.
pub fn parse_relay(s: &str) -> Result<Url> {
    let bad = || Error::BadRelay(s.to_string());
    let mut u = Url::parse(s.trim()).map_err(|_| bad())?;
    let host = u.host_str().ok_or_else(bad)?.to_string();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    let clean =
        u.query().is_none() && u.fragment().is_none() && u.username().is_empty() && u.password().is_none();
    if !clean || !(u.scheme() == "https" || (u.scheme() == "http" && local)) {
        return Err(bad());
    }
    let path = u.path().trim_end_matches('/').to_string();
    u.set_path(&path);
    Ok(u)
}

pub(crate) struct Relay {
    agent: ureq::Agent,
    base: Url,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RelayInfo {
    pub name: String,
    pub version: String,
    pub protocol: u32,
    /// Longest time in seconds the relay keeps a poll open; 0 means it answers at once.
    pub max_wait: u32,
    /// The release file the relay says it runs, and the SHA-256 it says that file has.
    /// This is only its word: no server can prove from afar what it runs.
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Serialize)]
struct Keys<'a> {
    packages: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    last_resort: Option<&'a str>,
}

#[derive(Deserialize)]
pub(crate) struct Polled {
    pub messages: Vec<Incoming>,
    pub keys_left: u32,
}

#[derive(Deserialize)]
pub(crate) struct Incoming {
    pub id: String,
    pub body: String,
}

#[derive(Deserialize)]
struct Failure {
    message: String,
}

#[derive(Deserialize)]
struct Done {}

impl Relay {
    pub fn new(base: &str) -> Result<Self> {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .timeout_connect(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(concat!("berid/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Ok(Relay { agent, base: parse_relay(base)? })
    }

    fn url(&self, endpoint: &str) -> (String, String) {
        let path = format!("{}/v1/{endpoint}", self.base.path().trim_end_matches('/'));
        let mut u = self.base.clone();
        u.set_path(&path);
        (u.to_string(), path)
    }

    fn host(&self) -> String {
        let h = self.base.host_str().unwrap_or_default();
        match self.base.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        }
    }

    pub fn info(&self) -> Result<RelayInfo> {
        let r = self.agent.get(self.url("info").0).call();
        let info: RelayInfo = Self::answer(r)?;
        if info.protocol != 1 {
            return Err(Error::Relay {
                status: 200,
                message: format!("it speaks protocol {}, this berid speaks 1", info.protocol),
            });
        }
        Ok(info)
    }

    fn post<T: DeserializeOwned>(
        &self,
        signer: &SignatureKeyPair,
        endpoint: &str,
        body: &impl Serialize,
    ) -> Result<T> {
        let body = serde_json::to_vec(body).map_err(data)?;
        let (url, path) = self.url(endpoint);
        let time = now();
        let nonce = B64.encode(random::<16>()?);
        let text = string_to_sign(&self.host(), &path, time, &nonce, &body);
        let sig = signer.sign(text.as_bytes()).map_err(|_| mls("cannot sign the request"))?;
        let r = self
            .agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Berid-Key", B64.encode(signer.public()))
            .header("X-Berid-Time", time.to_string())
            .header("X-Berid-Nonce", nonce)
            .header("X-Berid-Signature", B64.encode(sig))
            .send(&body[..]);
        Self::answer(r)
    }

    fn answer<T: DeserializeOwned>(
        r: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<T> {
        let mut r = r.map_err(|e| network(e, "the relay"))?;
        let status = r.status().as_u16();
        let raw = r
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_to_vec()
            .map_err(|e| Error::Network(e.to_string()))?;
        if status == 200 {
            return serde_json::from_slice(&raw)
                .map_err(|_| Error::Network("this address does not answer like a berid relay".into()));
        }
        let message = serde_json::from_slice::<Failure>(&raw)
            .map(|f| f.message.chars().filter(|c| !c.is_control()).take(200).collect())
            .unwrap_or_else(|_| "no explanation".into());
        Err(Error::Relay { status, message })
    }

    pub fn publish(&self, s: &SignatureKeyPair, packages: &[String], last: Option<&str>) -> Result<()> {
        self.post::<Done>(s, "keys", &Keys { packages, last_resort: last }).map(|_| ())
    }

    /// Fetching a key and sending need a signature, but not ours: a key made up for
    /// this one request keeps the relay from learning who writes to whom.
    fn nobody() -> Result<SignatureKeyPair> {
        SignatureKeyPair::new(openmls_traits::types::SignatureScheme::ED25519).map_err(mls)
    }

    pub fn claim(&self, address: &Address) -> Result<Vec<u8>> {
        #[derive(Deserialize)]
        struct R {
            package: String,
        }
        let r: Result<R> = self.post(&Self::nobody()?, "claim", &serde_json::json!({ "address": address }));
        match r {
            Ok(r) => B64.decode(r.package).map_err(data),
            Err(Error::Relay { status: 404, .. }) => Err(Error::NotRegistered),
            Err(e) => Err(e),
        }
    }

    /// Hands one message to the relay for one or more people. Returns those whose
    /// mailbox did not take it.
    pub fn send(&self, to: &[Address], id: &str, body: &str) -> Result<Vec<Address>> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            failed: Vec<Address>,
        }
        let body = serde_json::json!({ "to": to, "id": id, "body": body });
        Ok(self.post::<R>(&Self::nobody()?, "send", &body)?.failed)
    }

    pub fn poll(&self, s: &SignatureKeyPair, wait: u32) -> Result<Polled> {
        self.post(s, "poll", &serde_json::json!({ "wait": wait }))
    }

    pub fn ack(&self, s: &SignatureKeyPair, ids: &[String]) -> Result<()> {
        self.post::<Done>(s, "ack", &serde_json::json!({ "ids": ids })).map(|_| ())
    }
}

/// A certificate from an authority the public does not know means that something
/// between us and the server opens the encrypted traffic.
pub(crate) fn network(e: impl std::fmt::Display, whom: &str) -> Error {
    let text = e.to_string();
    if text.contains("UnknownIssuer") { Error::Intercepted(whom.into()) } else { Error::Network(text) }
}

/// The host is part of the signed text, so a relay cannot replay a request at another one.
fn string_to_sign(host: &str, path: &str, time: u64, nonce: &str, body: &[u8]) -> String {
    let hash: String = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    format!("berid-request-v1\n{host}\n{path}\n{time}\n{nonce}\n{hash}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls() {
        assert_eq!(parse_relay("https://berid.link/relay/").unwrap().as_str(), "https://berid.link/relay");
        assert!(parse_relay("http://127.0.0.1:8787").is_ok());
        for bad in ["http://berid.link", "ftp://x", "https://a:b@x.org", "https://x.org/?a=1", "x"] {
            assert!(parse_relay(bad).is_err(), "{bad}");
        }
    }
}
