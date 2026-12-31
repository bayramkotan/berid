//! Proof instead of promises: is this program the one GitHub built from the public
//! source, and where does the connection to the relay really end?
//!
//! Every release file is signed by GitHub's build service through
//! [Sigstore](https://www.sigstore.dev). The certificate names the repository, the
//! commit and the workflow, and the signature is entered in a public log that cannot
//! be changed afterwards. Nobody, the author included, holds a key that could sign
//! something else in its place.
//!
//! A program cannot vouch for itself: a fake berid could show the same screen. The
//! same proof can therefore be checked with GitHub's own tool, see
//! [`independent_check`].

use std::{
    fs::File,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    sync::Arc,
    time::Duration,
};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sigstore_trust_root::{SigstoreInstance, TrustedRoot};
use sigstore_types::{Bundle, Sha256Hash};
use sigstore_verify::{VerificationPolicy, Verifier};
use x509_cert::der::Decode;

use crate::{
    error::{Error, Result, data},
    relay::{RelayInfo, network, parse_relay},
};

/// Where the source lives. Proofs from any other repository are refused.
pub const REPOSITORY: &str = "https://github.com/bayramkotan/berid";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const WORKFLOW: &str = ".github/workflows/release.yml";

/// Name of the release file this program was published as. Set by the release
/// workflow; missing in a copy that somebody compiled on their own.
pub const ASSET: Option<&str> = option_env!("BERID_ASSET");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Checked, and it holds.
    Proven,
    /// It could not be checked. Nothing is known to be wrong.
    Unproven,
    /// Checked, and it does not hold.
    Failed,
}

/// Where a file came from.
#[derive(Clone, Debug, Serialize)]
pub struct Origin {
    pub verdict: Verdict,
    pub reason: String,
    pub sha256: String,
    pub asset: Option<String>,
    pub tag: Option<String>,
    /// The commit GitHub built the file from, according to its signature.
    pub commit: Option<String>,
    /// The commit the tag points to on GitHub right now.
    pub commit_on_github: Option<String>,
    /// The build itself, with its public log.
    pub build: Option<String>,
    /// Entry in the public Sigstore log.
    pub log_entry: Option<String>,
    pub signed_at: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Thirty digits that are easy to read out over the phone.
pub(crate) fn spoken_code(secret: &[u8]) -> String {
    let digest = Sha256::new().chain_update(b"berid-chat-code-v1").chain_update(secret).finalize();
    digest[..30]
        .as_chunks::<5>()
        .0
        .iter()
        .map(|c| {
            let n = c.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The command that checks a file without trusting berid.
pub fn independent_check(file: &str) -> String {
    let repo = REPOSITORY.trim_start_matches("https://github.com/");
    format!("gh attestation verify \"{file}\" --repo {repo}")
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex(&h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// Checks the program that is running now.
pub fn check_app() -> Result<Origin> {
    // On Linux this is the file the kernel really started, even if somebody put
    // another one in its place since.
    let running = if cfg!(target_os = "linux") { "/proc/self/exe".into() } else { std::env::current_exe()? };
    let sha256 = file_sha256(&running)?;
    let Some(asset) = ASSET else {
        return Ok(unproven(
            sha256,
            None,
            "this copy was compiled by hand, not by GitHub, so there is no proof for it",
        ));
    };
    Ok(check_digest(sha256, asset))
}

/// Checks a downloaded release file. It must still have the name it was published under.
pub fn check_file(path: &Path) -> Result<Origin> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    Ok(check_digest(file_sha256(path)?, &name))
}

/// Compares what a relay says about itself with the published files. `None` if it says nothing.
///
/// Even [`Verdict::Proven`] only means that the claim names a genuine file.
pub fn check_relay_claim(info: &RelayInfo) -> Option<Origin> {
    let (asset, source) = (info.asset.as_deref()?, info.source.as_deref()?);
    let ours = asset.starts_with("berid-relay-php-") || asset.starts_with("berid-server-");
    if !ours || source.len() != 64 || !source.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Some(unproven(
            String::new(),
            None,
            "the relay describes itself in a way that makes no sense",
        ));
    }
    Some(check_digest(source.into(), asset))
}

/// Everything about this program and its connection that can be checked right now.
#[derive(Clone, Debug, Serialize)]
pub struct Facts {
    pub app: Origin,
    pub route: Option<Route>,
    /// Why there is no route.
    pub route_error: Option<String>,
    /// Something on the way tried to open the encrypted connection.
    pub intercepted: bool,
    pub relay: String,
    /// What the relay says it runs. Its own word, never proof.
    pub relay_claim: Option<Origin>,
    /// Checks this program without trusting it.
    pub independent_check: String,
    /// Seconds since 1970.
    pub checked_at: u64,
}

impl Facts {
    pub fn collect(relay: &str) -> Self {
        // Side by side, because each one waits for the network.
        std::thread::scope(|s| {
            let app = s.spawn(check_app);
            let route = s.spawn(|| trace(relay));
            let relay_claim = crate::relay_info(relay).ok().and_then(|i| check_relay_claim(&i));
            let app = app
                .join()
                .unwrap_or_else(|_| Err(data("the check stopped unexpectedly")))
                .unwrap_or_else(|e| unproven(String::new(), ASSET, &e.to_string()));
            let route = route.join().unwrap_or_else(|_| Err(data("the check stopped unexpectedly")));
            let exe = std::env::current_exe().map(|p| p.display().to_string());
            Facts {
                app,
                intercepted: matches!(route, Err(Error::Intercepted(_))),
                route_error: route.as_ref().err().map(ToString::to_string),
                route: route.ok(),
                relay: relay.into(),
                relay_claim,
                independent_check: independent_check(&exe.unwrap_or_else(|_| "berid".into())),
                checked_at: crate::relay::now(),
            }
        })
    }

    /// Something was checked and does not hold.
    pub fn failed(&self) -> bool {
        let bad = |o: &Origin| o.verdict == Verdict::Failed;
        self.intercepted || bad(&self.app) || self.relay_claim.as_ref().is_some_and(bad)
    }
}

fn unproven(sha256: String, asset: Option<&str>, reason: &str) -> Origin {
    Origin {
        verdict: Verdict::Unproven,
        reason: reason.into(),
        sha256,
        asset: asset.map(Into::into),
        tag: None,
        commit: None,
        commit_on_github: None,
        build: None,
        log_entry: None,
        signed_at: None,
    }
}

/// `v0.0.2` from `berid-v0.0.2-linux-amd64`.
fn tag_of(asset: &str) -> Option<String> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    if asset.len() > 100 || !asset.starts_with("berid-") || !asset.chars().all(safe) {
        return None;
    }
    asset.split('-').find_map(|part| {
        let numbers: Vec<&str> = part.strip_prefix('v')?.split('.').take(3).collect();
        let ok = numbers.len() == 3
            && numbers.iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        ok.then(|| format!("v{}", numbers.join(".")))
    })
}

fn check_digest(sha256: String, asset: &str) -> Origin {
    let mut o = unproven(sha256, Some(asset), "");
    let Some(tag) = tag_of(asset) else {
        o.reason = "the name is not that of a berid release file".into();
        return o;
    };
    o.tag = Some(tag.clone());
    let bundle = match get(&format!("{REPOSITORY}/releases/download/{tag}/{asset}.sigstore.json")) {
        Ok(Some(b)) => b,
        Ok(None) => {
            o.reason = "GitHub has no proof for a file of this name".into();
            return o;
        }
        Err(e) => {
            o.reason = format!("the proof could not be fetched: {e}");
            return o;
        }
    };
    let expected = Expected {
        repository: REPOSITORY.into(),
        workflow: WORKFLOW.into(),
        reference: format!("refs/tags/{tag}"),
    };
    match verify_bundle(&bundle, &o.sha256, &expected) {
        Err(e) => {
            o.verdict = Verdict::Failed;
            o.reason = format!("this is not the file GitHub built: {e}");
            return o;
        }
        Ok(s) => {
            o.verdict = Verdict::Proven;
            o.commit = Some(s.commit);
            o.build = s.build;
            o.log_entry = s.log_entry;
            o.signed_at = s.signed_at;
        }
    }
    o.reason = "GitHub built exactly this file from the public source".into();
    match commit_of_tag(&tag) {
        Ok(now) => {
            if now != o.commit {
                o.verdict = Verdict::Failed;
                o.reason =
                    format!("the source of {tag} on GitHub is no longer the one this file was built from");
            }
            o.commit_on_github = now;
        }
        Err(e) => o.reason += &format!(" (its source could not be compared again just now: {e})"),
    }
    o
}

struct Expected {
    repository: String,
    workflow: String,
    reference: String,
}

struct Signed {
    commit: String,
    build: Option<String>,
    log_entry: Option<String>,
    signed_at: Option<String>,
}

fn verify_bundle(json: &[u8], sha256: &str, want: &Expected) -> std::result::Result<Signed, String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let bundle: Bundle = serde_json::from_slice(json).map_err(|e| text(&e))?;
    let root = TrustedRoot::from_embedded(SigstoreInstance::PublicGood).map_err(|e| text(&e))?;
    let digest = Sha256Hash::from_hex(sha256).map_err(|e| text(&e))?;
    let identity = format!("{}/{}@{}", want.repository, want.workflow, want.reference);
    let policy = VerificationPolicy::new(identity, ISSUER);
    let result =
        Verifier::new(&root).and_then(|v| v.verify(digest, &bundle, &policy)).map_err(|e| text(&e))?;
    let complete = result.certificate_verified()
        && result.sct_verified()
        && result.tlog_verified()
        && result.identity_policy_checked();
    if !complete {
        return Err("the proof is incomplete".into());
    }
    let claims = &result.certificate().ok_or("the proof has no certificate")?.ci_claims;
    if claims.source_repository_uri.as_deref() != Some(&want.repository) {
        return Err("it was built from another repository".into());
    }
    if claims.source_repository_ref.as_deref() != Some(&want.reference) {
        return Err("it was built from another version of the source".into());
    }
    if claims.runner_environment.as_deref() != Some("github-hosted") {
        return Err("it was not built on GitHub's own machines".into());
    }
    let commit = claims.source_repository_digest.clone().ok_or("the proof does not name a commit")?;
    let entry = bundle.verification_material.tlog_entries.first();
    Ok(Signed {
        commit,
        build: claims.run_invocation_uri.clone(),
        log_entry: entry.map(|e| format!("https://search.sigstore.dev/?logIndex={}", e.log_index)),
        signed_at: result.verified_timestamps().first().map(|t| t.to_string()),
    })
}

fn get(url: &str) -> Result<Option<Vec<u8>>> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .https_only(true)
        .http_status_as_error(false)
        .user_agent(concat!("berid/", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent();
    let net = |e: ureq::Error| network(e, "GitHub");
    let mut r = agent.get(url).call().map_err(net)?;
    match r.status().as_u16() {
        200 => r.body_mut().with_config().limit(4 << 20).read_to_vec().map(Some).map_err(net),
        404 => Ok(None),
        s => Err(Error::Network(format!("GitHub answered {s}"))),
    }
}

/// Asks the repository itself, the way git does, which commit a tag points to.
fn commit_of_tag(tag: &str) -> Result<Option<String>> {
    let raw = get(&format!("{REPOSITORY}/info/refs?service=git-upload-pack"))?.unwrap_or_default();
    Ok(find_tag(&String::from_utf8_lossy(&raw), tag))
}

fn find_tag(refs: &str, tag: &str) -> Option<String> {
    // Each line is four length digits, the hash, a space and the name. An annotated
    // tag has a second line ending in ^{} with the commit behind it.
    let find = |name: String| {
        refs.lines().find_map(|l| {
            let (hash, rest) = l.split_once(' ')?;
            let hash = hash.get(hash.len().checked_sub(40)?..)?;
            (rest == name).then(|| hash.to_string())
        })
    };
    find(format!("refs/tags/{tag}^{{}}")).or_else(|| find(format!("refs/tags/{tag}")))
}

/// The encrypted connection to a relay, looked at from this side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tls {
    pub version: String,
    pub cipher: String,
    /// Who confirmed that the server owns the name.
    pub issuer: String,
    pub sha256: String,
    /// Seconds since 1970.
    pub valid_until: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Route {
    pub host: String,
    pub port: u16,
    /// The address we really connected to.
    pub ip: String,
    /// Everything the name resolves to at the moment.
    pub all_ips: Vec<String>,
    /// `None` only for a relay on this computer.
    pub tls: Option<Tls>,
    /// What the answering machine calls itself, and signs of a service in front of it.
    pub server: Vec<String>,
    /// Signs of a proxy service that ends the TLS connection before the relay does.
    pub in_front: Vec<String>,
    pub milliseconds: u64,
}

fn in_front(headers: &[String]) -> Vec<String> {
    let marks = ["cloudflare", "hcdn", "cloudfront", "akamai", "fastly", "varnish"];
    let hit = |h: &&String| {
        let l = h.to_lowercase();
        l.starts_with("via:") || marks.iter().any(|m| l.contains(m))
    };
    headers.iter().filter(hit).cloned().collect()
}

/// Connects to the relay now and reports where the connection ends.
///
/// Only the public certificate authorities built into berid count. A company proxy
/// or virus scanner that opens encrypted traffic uses its own authority, so the
/// connection fails instead of passing through it unnoticed.
pub fn trace(relay: &str) -> Result<Route> {
    trace_with(relay, RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
}

fn trace_with(relay: &str, roots: RootCertStore) -> Result<Route> {
    let u = parse_relay(relay)?;
    let host = u.host_str().unwrap_or_default().to_string();
    let net = |e: &dyn std::fmt::Display| network(e, &host);
    let port = u.port_or_known_default().unwrap_or(443);
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let start = std::time::Instant::now();
    let all: Vec<SocketAddr> = (bare.as_str(), port).to_socket_addrs().map_err(|e| net(&e))?.collect();
    let mut last = Error::Network("the name has no address".into());
    let mut socket = None;
    for a in &all {
        match TcpStream::connect_timeout(a, Duration::from_secs(10)) {
            Ok(s) => {
                socket = Some(s);
                break;
            }
            Err(e) => last = net(&e),
        }
    }
    let socket = socket.ok_or(last)?;
    socket.set_read_timeout(Some(Duration::from_secs(15)))?;
    socket.set_write_timeout(Some(Duration::from_secs(15)))?;
    let ip = socket.peer_addr()?.ip().to_string();
    let authority = u.port().map_or(host.clone(), |p| format!("{host}:{p}"));
    let request = format!(
        "GET {}/v1/info HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: berid/{}\r\nConnection: close\r\n\r\n",
        u.path().trim_end_matches('/'),
        env!("CARGO_PKG_VERSION")
    );

    let (tls, head) = if u.scheme() == "https" {
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(data)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let name = ServerName::try_from(bare).map_err(|e| net(&e))?;
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| net(&e))?;
        let mut stream = StreamOwned::new(conn, socket);
        let head = exchange(&mut stream, &request).map_err(|e| net(&e))?;
        (Some(describe(&stream.conn)?), head)
    } else {
        let mut socket = socket;
        (None, exchange(&mut socket, &request).map_err(|e| net(&e))?)
    };
    let server = telling_headers(&head);
    Ok(Route {
        host: host.clone(),
        port,
        ip,
        all_ips: all.iter().map(|a| a.ip().to_string()).collect(),
        tls,
        in_front: in_front(&server),
        server,
        milliseconds: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Sends the request and reads the headers of the answer.
fn exchange(s: &mut (impl Read + Write), request: &str) -> std::io::Result<String> {
    s.write_all(request.as_bytes())?;
    s.flush()?;
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while head.len() < 32 * 1024 && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(e) => return Err(e),
        }
    }
    let text = String::from_utf8_lossy(&head);
    Ok(text.split("\r\n\r\n").next().unwrap_or_default().to_string())
}

fn telling_headers(head: &str) -> Vec<String> {
    let telling = |l: &str| {
        let name = l.split(':').next().unwrap_or_default().to_ascii_lowercase();
        matches!(name.as_str(), "server" | "via" | "x-served-by" | "x-cache" | "cf-ray" | "x-hcdn-request-id")
    };
    let tidy = |l: &str| l.chars().filter(|c| !c.is_control()).take(120).collect();
    head.lines().skip(1).filter(|l| telling(l)).map(tidy).collect()
}

fn describe(conn: &ClientConnection) -> Result<Tls> {
    let der = conn.peer_certificates().and_then(|c| c.first()).ok_or_else(|| data("no certificate"))?;
    let cert = x509_cert::Certificate::from_der(der).map_err(data)?;
    let debug = |v: Option<String>| v.unwrap_or_else(|| "unknown".into()).replace('_', " ");
    Ok(Tls {
        version: debug(conn.protocol_version().map(|v| format!("{v:?}"))).replace("TLSv1 ", "TLS 1."),
        cipher: debug(conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite()))),
        issuer: cert.tbs_certificate.issuer.to_string(),
        sha256: sha256_hex(der),
        valid_until: cert.tbs_certificate.validity.not_after.to_unix_duration().as_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real attestation, made by GitHub Actions for another public project.
    const BUNDLE: &[u8] = include_bytes!("../testdata/github-attestation.sigstore.json");
    const DIGEST: &str = "54303491a8418fbed24344b513546182c29b43bf282ceb433af65e2299f9271f";

    fn signer() -> Expected {
        let bundle: Bundle = serde_json::from_slice(BUNDLE).unwrap();
        let root = TrustedRoot::from_embedded(SigstoreInstance::PublicGood).unwrap();
        let r = Verifier::new(&root)
            .unwrap()
            .verify(Sha256Hash::from_hex(DIGEST).unwrap(), &bundle, &VerificationPolicy::any_identity())
            .unwrap();
        let c = &r.certificate().unwrap().ci_claims;
        let repository = c.source_repository_uri.clone().unwrap();
        let san = r.identity().unwrap().as_str().to_string();
        let (workflow, reference) = san[repository.len() + 1..].split_once('@').unwrap();
        Expected { workflow: workflow.into(), reference: reference.into(), repository }
    }

    #[test]
    fn a_genuine_proof_holds() {
        let s = verify_bundle(BUNDLE, DIGEST, &signer()).unwrap();
        assert_eq!(s.commit.len(), 40);
        assert!(s.build.unwrap().starts_with("https://github.com/"));
        assert!(s.log_entry.is_some() && s.signed_at.is_some());
    }

    #[test]
    fn the_proof_of_our_own_release_holds() {
        let bundle = include_bytes!("../testdata/berid-v0.0.2-linux-amd64.sigstore.json");
        let digest = "f76ba7a3f1819284c546f8c1297841578e2fb5f1fd015d1f8d7fcb693f137dbe";
        let want = |tag: &str| Expected {
            repository: REPOSITORY.into(),
            workflow: WORKFLOW.into(),
            reference: format!("refs/tags/{tag}"),
        };
        let s = verify_bundle(bundle, digest, &want("v0.0.2")).unwrap();
        assert_eq!(s.commit, "5f2730cff49fe6ede453bb1b8a3ab86ad5209f80");
        assert!(verify_bundle(bundle, digest, &want("v0.0.3")).is_err());
    }

    #[test]
    fn everything_else_is_refused() {
        let changed_file = DIGEST.replace("5430", "5431");
        assert!(verify_bundle(BUNDLE, &changed_file, &signer()).is_err());

        let repo = Expected { repository: REPOSITORY.into(), ..signer() };
        assert!(verify_bundle(BUNDLE, DIGEST, &repo).is_err());
        let tag = Expected { reference: "refs/tags/v9.9.9".into(), ..signer() };
        assert!(verify_bundle(BUNDLE, DIGEST, &tag).is_err());
        let workflow = Expected { workflow: ".github/workflows/evil.yml".into(), ..signer() };
        assert!(verify_bundle(BUNDLE, DIGEST, &workflow).is_err());

        // A forged statement, and a signature that does not belong to it.
        let mut v: serde_json::Value = serde_json::from_slice(BUNDLE).unwrap();
        let payload = v["dsseEnvelope"]["payload"].as_str().unwrap().to_string();
        v["dsseEnvelope"]["payload"] = payload.replacen('J', "K", 1).into();
        assert!(verify_bundle(&serde_json::to_vec(&v).unwrap(), DIGEST, &signer()).is_err());

        // The public log entry is not optional.
        let mut v: serde_json::Value = serde_json::from_slice(BUNDLE).unwrap();
        v["verificationMaterial"]["tlogEntries"] = serde_json::json!([]);
        assert!(verify_bundle(&serde_json::to_vec(&v).unwrap(), DIGEST, &signer()).is_err());
    }

    #[test]
    fn names_of_release_files() {
        assert_eq!(tag_of("berid-v0.0.2-linux-amd64").as_deref(), Some("v0.0.2"));
        assert_eq!(tag_of("berid-relay-php-v0.1.12.php").as_deref(), Some("v0.1.12"));
        assert_eq!(tag_of("berid-v0.0.2-windows-amd64.exe").as_deref(), Some("v0.0.2"));
        for bad in ["berid", "evil-v0.0.2", "berid-v0.0", "berid-v0.0.2/../../x", "berid-va.b.c"] {
            assert_eq!(tag_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn tags_from_git() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let refs = format!(
            "001e# service=git-upload-pack\n0000003d{a} refs/heads/main\n003e{a} refs/tags/v0.0.1\n0041{b} refs/tags/v0.0.1^{{}}\n003e{a} refs/tags/v0.0.10\n0000"
        );
        assert_eq!(find_tag(&refs, "v0.0.1"), Some(b));
        assert_eq!(find_tag(&refs, "v0.0.10"), Some(a));
        assert_eq!(find_tag(&refs, "v0.0.2"), None);
    }

    /// A TLS server on this computer that answers once per connection.
    fn tls_server(certified: &rcgen::CertifiedKey<rcgen::KeyPair>) -> u16 {
        let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut s = StreamOwned::new(conn, s);
                let _ = s.read(&mut [0u8; 1024]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nServer: hcdn\r\nX-Other: 1\r\n\r\n{}");
                s.conn.send_close_notify();
                let _ = s.flush();
            }
        });
        port
    }

    #[test]
    fn a_connection_is_described_and_a_stranger_in_between_is_noticed() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let url = format!("https://localhost:{}/relay", tls_server(&certified));

        let mut roots = RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let r = trace_with(&url, roots).unwrap();
        let tls = r.tls.as_ref().unwrap();
        assert_eq!(tls.version, "TLS 1.3");
        assert_eq!(tls.sha256, sha256_hex(certified.cert.der()));
        assert_eq!(r.ip, "127.0.0.1");
        assert_eq!(r.server, ["Server: hcdn"]);
        assert_eq!(r.in_front, ["Server: hcdn"]);

        // With the public authorities the same server is an impostor.
        assert!(matches!(trace(&url), Err(Error::Intercepted(_))));
    }

    #[test]
    fn a_hand_made_copy_says_so() {
        if ASSET.is_none() {
            let o = check_app().unwrap();
            assert_eq!((o.verdict, o.sha256.len()), (Verdict::Unproven, 64));
        }
    }
}
