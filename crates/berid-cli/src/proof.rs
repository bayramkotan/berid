//! Showing what was checked, once or again and again.

use std::{path::Path, time::Duration};

use anyhow::{Context, Result, bail};
use berid_core::{
    DEFAULT_RELAY, Messenger,
    verify::{self, Facts, Origin, Route, Verdict},
};

use crate::{Names, clean, passphrase, when};

pub fn check(home: &Path, file: Option<&Path>, relay: Option<&str>, watch: bool, json: bool) -> Result<()> {
    if let Some(f) = file {
        let o = verify::check_file(f).with_context(|| f.display().to_string())?;
        if json {
            println!("{}", serde_json::to_string_pretty(&o)?);
        } else {
            print!("{}", describe_origin("FILE", &o, &f.display().to_string()));
        }
        return finish(o.verdict == Verdict::Failed);
    }
    let relay = match relay {
        Some(r) => r.to_string(),
        None if Messenger::exists(home) => {
            Messenger::open(home, &passphrase("Passphrase: ")?)?.relay_url()?
        }
        None => DEFAULT_RELAY.to_string(),
    };
    let facts = Facts::collect(&relay);
    if json {
        println!("{}", serde_json::to_string_pretty(&facts)?);
        return finish(facts.failed());
    }
    print!("{}", report(&facts));
    if watch {
        println!("\nwatching, press Ctrl+C to stop");
        let _guard = Watch::run(&relay, Some(facts));
        loop {
            std::thread::park();
        }
    }
    finish(facts.failed())
}

fn finish(failed: bool) -> Result<()> {
    if failed {
        bail!("the check FAILED, read the lines above before you go on");
    }
    Ok(())
}

fn report(f: &Facts) -> String {
    let mut out = describe_origin("THIS PROGRAM", &f.app, "the program that is running");
    out += "\n";
    let error = f.route_error.as_deref().unwrap_or_default();
    match &f.route {
        Some(r) => out += &describe_route(r),
        None if f.intercepted => {
            out += &format!("[FAIL] CONNECTION  to {}\n       {}\n", clean(&f.relay), clean(error));
            out += "       Nothing was sent. Try another network.\n";
        }
        None => {
            out += &format!("[ ?? ] CONNECTION  no safe connection to {}\n", clean(&f.relay));
            out += &format!("       {}\n", clean(error));
        }
    }
    out += "\n";
    out += &match &f.relay_claim {
        Some(o) if o.verdict == Verdict::Failed => format!(
            "[FAIL] THE RELAY  says it runs {}, but its own fingerprint is not that of the published file\n",
            clean(o.asset.as_deref().unwrap_or("something"))
        ),
        Some(o) if o.verdict == Verdict::Proven => format!(
            "[ ?? ] THE RELAY  says it runs {}, a genuine release file\n",
            clean(o.asset.as_deref().unwrap_or_default())
        ),
        Some(o) => format!("[ ?? ] THE RELAY  {}\n", clean(&o.reason)),
        None => "[ ?? ] THE RELAY  does not say what it runs\n".into(),
    };
    out += "       This is only its word: no server can prove from afar what it runs. That is why\n";
    out += "       berid does not rely on it. It gets encrypted messages and no keys, and requests\n";
    out += "       to send carry no name. It can see for whom a message is, when, its size, and the\n";
    out += "       IP address it came from.\n";
    out += "\nA fake berid could print all this too. To be sure, check it with a tool that is not berid:\n";
    out += &format!("  {}\n", f.independent_check);
    out
}

fn mark(v: Verdict) -> &'static str {
    match v {
        Verdict::Proven => "[ OK ]",
        Verdict::Unproven => "[ ?? ]",
        Verdict::Failed => "[FAIL]",
    }
}

fn describe_origin(title: &str, o: &Origin, what: &str) -> String {
    let mut out = format!("{} {title}  {}\n", mark(o.verdict), clean(&o.reason));
    let mut row = |name: &str, value: &Option<String>| {
        if let Some(v) = value {
            out += &format!("       {name:<18}{}\n", clean(v));
        }
    };
    row("checked", &Some(what.to_string()));
    row("SHA-256", &Some(o.sha256.clone()));
    row("published as", &o.asset);
    row("built from commit", &o.commit);
    row("on GitHub now", &o.commit_on_github);
    row("source", &o.commit.as_ref().map(|c| format!("{}/tree/{c}", verify::REPOSITORY)));
    row("build log", &o.build);
    row("public record", &o.log_entry);
    row("signed at", &o.signed_at);
    out
}

fn describe_route(r: &Route) -> String {
    let mut out = String::new();
    match &r.tls {
        Some(t) => {
            out += "[ OK ] CONNECTION  encrypted from this device to the address below; nothing on the way can open it\n";
            out += &format!("       this device\n         | {}, {}\n", clean(&t.version), clean(&t.cipher));
            out += &format!("       {} port {}  ({}, {} ms)\n", clean(&r.host), r.port, r.ip, r.milliseconds);
            out += &format!("       certificate       {}\n", t.sha256);
            out += &format!(
                "       confirmed by      {}, valid until {}\n",
                clean(&t.issuer),
                when(t.valid_until)
            );
        }
        None => {
            out += "[ OK ] CONNECTION  stays on this computer\n";
            out += &format!("       {} port {}  ({})\n", clean(&r.host), r.port, r.ip);
        }
    }
    let others: Vec<&str> = r.all_ips.iter().filter(|i| **i != r.ip).map(String::as_str).collect();
    if !others.is_empty() {
        out += &format!("       other addresses   {}\n", others.join(", "));
    }
    for h in &r.server {
        out += &format!("       it answers with   {}\n", clean(h));
    }
    if !r.in_front.is_empty() {
        out += "       NOTE: a proxy service stands in front of the relay and sees what the relay sees.\n";
    }
    let proxy = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
    if proxy.iter().any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty())) {
        out += "       NOTE: a proxy is set on this device. It passes on encrypted data it cannot open.\n";
    }
    out
}

/// How one chat is encrypted.
pub fn chat(me: &Messenger, id: &str) -> Result<()> {
    let names = Names::of(me);
    let name = names.chat(id);
    let Some(p) = me.chat_proof(id)? else {
        println!("There is no chat with {name} yet. Send a message first.");
        return Ok(());
    };
    println!("[ OK ] Exactly these {} hold keys of this chat:", p.members.len());
    for m in &p.members {
        println!("       {m}  {}", names.person(m));
    }
    println!("       encryption        MLS (RFC 9420), {}", p.cipher_suite);
    println!("       keys replaced     {} times", p.epoch.saturating_sub(1));
    println!();
    println!("       Compare this code with {name}, in person or on the phone:");
    println!();
    println!("           {}", p.code);
    println!();
    println!("       If all of you see the same digits, nobody is in between.");
    for (what, wire) in [("sent", &p.last_sent), ("received", &p.last_received)] {
        if let Some(w) = wire {
            println!();
            println!("       Last thing {what}, exactly as the relay saw it, {}:", when(w.time));
            println!("         {}...", clean(&w.head));
            println!("         {} bytes, SHA-256 {}", w.bytes, w.sha256);
        }
    }
    Ok(())
}

/// Checks again and again in the background while a chat is open, and speaks up only
/// when something is different from before.
pub struct Watch {
    relay: String,
}

impl Watch {
    pub fn start(relay: &str) -> Self {
        Self::run(relay, None)
    }

    fn run(relay: &str, known: Option<Facts>) -> Self {
        let url = relay.to_string();
        std::thread::spawn(move || {
            let mut last = match known {
                Some(f) => Summary::of(&f),
                None => {
                    let s = Summary::of(&Facts::collect(&url));
                    println!("{}", s.line());
                    s
                }
            };
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let s = Summary::of(&Facts::collect(&url));
                for change in last.changes(&s) {
                    println!("[live] {change}");
                }
                last = s.or(last);
            }
        });
        Watch { relay: relay.into() }
    }

    /// A fresh check, not the last one from the background.
    pub fn report(&self) -> String {
        report(&Facts::collect(&self.relay))
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Summary {
    app: Verdict,
    intercepted: bool,
    ip: Option<String>,
    certificate: Option<String>,
    relay_file: Option<(Verdict, String)>,
}

impl Summary {
    fn of(f: &Facts) -> Self {
        Summary {
            app: f.app.verdict,
            intercepted: f.intercepted,
            ip: f.route.as_ref().map(|r| r.ip.clone()),
            certificate: f.route.as_ref().and_then(|r| r.tls.as_ref()).map(|t| t.sha256.clone()),
            relay_file: f.relay_claim.as_ref().map(|o| (o.verdict, o.sha256.clone())),
        }
    }

    fn line(&self) -> String {
        let app = match self.app {
            Verdict::Proven => "[ OK ] this berid is the one GitHub built from the public source",
            Verdict::Failed => "[FAIL] this berid is NOT the published one, type /verify",
            Verdict::Unproven => "[ ?? ] there is no proof for this copy of berid, type /verify",
        };
        let route = match (&self.ip, &self.certificate) {
            _ if self.intercepted => {
                "[FAIL] something on the way tries to open the connection, type /verify".into()
            }
            (Some(ip), Some(_)) => format!("[ OK ] encrypted connection to the relay at {ip}"),
            (Some(ip), None) => format!("[ OK ] the relay is on this computer ({ip})"),
            _ => "[ ?? ] no safe connection to the relay".into(),
        };
        format!("{app}\n{route}")
    }

    /// Facts that are missing because the network is down are not changes.
    fn or(self, old: Summary) -> Summary {
        Summary {
            app: if self.app == Verdict::Unproven { old.app } else { self.app },
            intercepted: self.intercepted,
            ip: self.ip.or(old.ip),
            certificate: self.certificate.or(old.certificate),
            relay_file: self.relay_file.or(old.relay_file),
        }
    }

    fn changes(&self, new: &Summary) -> Vec<String> {
        let mut out = vec![];
        if new.app != self.app {
            match new.app {
                Verdict::Failed => out.push(
                    "[FAIL] this berid no longer matches the published one, run `berid verify`".to_string(),
                ),
                Verdict::Proven => {
                    out.push("[ OK ] this berid is the one GitHub built from the public source".into());
                }
                Verdict::Unproven => {}
            }
        }
        if new.intercepted && !self.intercepted {
            out.push(
                "[FAIL] something on the way tries to open the encrypted connection; it was refused".into(),
            );
        }
        if let (Some(a), Some(b)) = (&self.ip, &new.ip)
            && a != b
        {
            out.push(format!("the relay now answers from {b} (before: {a})"));
        }
        if let (Some(a), Some(b)) = (&self.certificate, &new.certificate)
            && a != b
        {
            out.push(format!("the relay has a new, valid certificate: {b}"));
        }
        if let (Some(a), Some(b)) = (&self.relay_file, &new.relay_file)
            && a != b
        {
            out.push(match b.0 {
                Verdict::Failed => "[FAIL] the relay now says something about itself that is not true".into(),
                _ => format!("the relay now says it runs another file: {}", clean(&b.1)),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_changes_are_reported() {
        let a = Summary {
            app: Verdict::Proven,
            intercepted: false,
            ip: Some("1.1.1.1".into()),
            certificate: Some("aa".into()),
            relay_file: Some((Verdict::Proven, "f".into())),
        };
        assert!(a.changes(&a).is_empty());
        let offline = Summary {
            app: Verdict::Unproven,
            intercepted: false,
            ip: None,
            certificate: None,
            relay_file: None,
        };
        assert!(a.changes(&offline).is_empty());
        assert_eq!(offline.clone().or(a.clone()), a);
        let other = Summary {
            app: Verdict::Failed,
            intercepted: true,
            ip: Some("2.2.2.2".into()),
            certificate: Some("bb".into()),
            relay_file: Some((Verdict::Failed, "g".into())),
        };
        assert_eq!(a.changes(&other).len(), 5);
    }
}
