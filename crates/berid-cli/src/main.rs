use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use berid_core::{
    Address, Contact, DEFAULT_RELAY, Delivery, Event, Message, Messenger,
    verify::{self, Origin, Route, Verdict},
};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

/// End-to-end encrypted messages from the terminal.
#[derive(Parser)]
#[command(name = "berid", version, arg_required_else_help = true)]
struct Cli {
    /// Folder that holds your identity and messages
    #[arg(long, global = true, env = "BERID_HOME", value_name = "FOLDER")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create your identity
    Init {
        /// Relay that keeps your messages until you collect them
        #[arg(long, default_value = DEFAULT_RELAY)]
        relay: String,
    },
    /// Show your address, to give to others
    Id,
    /// Add a contact, or rename one
    Add { name: String, address: String },
    /// List your contacts
    Contacts,
    /// Send a message
    Send {
        /// Contact name or address
        to: String,
        /// The message; without it, the text is read from standard input
        text: Vec<String>,
    },
    /// Collect new messages
    Recv,
    /// Keep collecting messages until Ctrl+C
    Listen,
    /// Talk to one person: type to send, new messages show up as they arrive
    Chat { with: String },
    /// Show the messages with one person
    History { with: String },
    /// Check live that this program is the one GitHub built from the public source, and
    /// where your connection goes
    Verify {
        /// Check a downloaded berid release file instead of the running program
        #[arg(long)]
        file: Option<PathBuf>,
        /// Check this relay instead of your own (no passphrase needed)
        #[arg(long, conflicts_with = "file")]
        relay: Option<String>,
        /// Repeat the check every minute and report every change
        #[arg(long, conflicts_with_all = ["file", "json"])]
        watch: bool,
        /// Print the facts as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show how one chat is encrypted: who holds keys, the code to compare, and what
    /// really went over the network
    Proof { with: String },
    /// Show the relay, or move to another one
    Relay { url: Option<String> },
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("berid: {}", clean(&format!("{e:#}")));
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let home = match cli.home {
        Some(h) => h,
        None => default_home().context("cannot find your home folder, set BERID_HOME")?,
    };
    if let Command::Init { relay } = &cli.command {
        return init(&home, relay);
    }
    if let Command::Verify { file, relay, watch, json } = &cli.command {
        return check(&home, file.as_deref(), relay.as_deref(), *watch, *json);
    }
    if !Messenger::exists(&home) {
        bail!(berid_core::Error::NoIdentity);
    }
    let me = Messenger::open(&home, &passphrase("Passphrase: ")?)?;
    match cli.command {
        Command::Init { .. } | Command::Verify { .. } => unreachable!(),
        Command::Id => println!("{}", me.address()),
        Command::Add { name, address } => {
            me.add_contact(&name, &address.parse()?)?;
            println!("{} is now a contact", clean(name.trim()));
        }
        Command::Contacts => {
            for c in me.contacts()? {
                println!("{}  {}", c.address, label(&c));
            }
        }
        Command::Send { to, text } => {
            let text = if text.is_empty() { io::read_to_string(io::stdin())? } else { text.join(" ") };
            me.send(&me.resolve(&to)?, text.trim_end())?;
            deliver(&me);
        }
        Command::Recv => {
            if let Err(e) = me.flush() {
                eprintln!("berid: some messages are still queued: {}", clean(&e.to_string()));
            }
            let mut any = false;
            loop {
                let events = me.receive(0)?;
                if events.is_empty() {
                    break;
                }
                any = true;
                show_all(&events, &me.contacts()?);
            }
            if !any {
                println!("no new messages");
            }
        }
        Command::Listen => {
            println!("waiting for messages, press Ctrl+C to stop");
            collect(&me, |events| show_all(&events, &me.contacts().unwrap_or_default()));
        }
        Command::Chat { with } => chat(me, &with, &home)?,
        Command::History { with } => {
            let peer = me.resolve(&with)?;
            let contacts = me.contacts()?;
            for m in me.history(&peer)? {
                show(&m, &contacts);
            }
        }
        Command::Proof { with } => proof(&me, &with)?,
        Command::Relay { url } => {
            if let Some(url) = url {
                me.set_relay(&url)?;
            }
            let i = me.relay_info()?;
            println!("{}  ({} {})", me.relay_url()?, clean(&i.name), clean(&i.version));
        }
    }
    Ok(())
}

fn init(home: &std::path::Path, relay: &str) -> Result<()> {
    if Messenger::exists(home) {
        bail!(berid_core::Error::IdentityExists);
    }
    let pass = passphrase("Choose a passphrase: ")?;
    if pass.is_empty() {
        bail!("the passphrase cannot be empty");
    }
    if std::env::var_os("BERID_PASSPHRASE").is_none() && *passphrase("Repeat it: ")? != *pass {
        bail!("the two passphrases are different");
    }
    let me = Messenger::create(home, &pass, relay)?;
    println!("Your address: {}", me.address());
    println!("Give it to people who want to write to you.");
    println!("Nobody can reset your passphrase: without it, this identity is lost.");
    if let Err(e) = me.register() {
        eprintln!("berid: not on the relay yet: {}", clean(&e.to_string()));
        eprintln!("berid: `berid recv` will try again");
    }
    Ok(())
}

/// Input and output run side by side, each with its own handle on the same identity.
fn chat(me: Messenger, with: &str, home: &std::path::Path) -> Result<()> {
    let peer = me.resolve(with)?;
    let contacts = me.contacts()?;
    let history = me.history(&peer)?;
    for m in history.iter().rev().take(10).rev() {
        show(m, &contacts);
    }
    let relay = me.relay_url()?;
    let guard = Watch::start(&relay);
    println!("-- type a message and press Enter; /verify checks everything again, /proof shows the");
    println!("   encryption of this chat, /quit leaves --");
    let pass = passphrase_again();
    let other = match pass {
        Some(p) => Messenger::open(home, &p)?,
        None => bail!("cannot open the identity twice"),
    };
    std::thread::spawn(move || {
        collect(&other, |events| show_all(&events, &other.contacts().unwrap_or_default()));
    });
    for line in io::stdin().lock().lines() {
        let line = line?;
        match line.trim() {
            "/quit" => break,
            "/verify" => print!("{}", guard.report()),
            "/proof" => {
                if let Err(e) = proof(&me, peer.as_str()) {
                    eprintln!("berid: {}", clean(&e.to_string()));
                }
            }
            "" => {}
            text => match me.send(&peer, text) {
                Ok(_) => deliver(&me),
                Err(e) => eprintln!("berid: not sent: {}", clean(&e.to_string())),
            },
        }
    }
    Ok(())
}

fn deliver(me: &Messenger) {
    if let Err(e) = me.flush() {
        eprintln!("berid: queued, will be sent with the next command: {}", clean(&e.to_string()));
    }
}

/// Asks the relay again and again. Relays that can hold a request open do so; with
/// the others there is a pause, so that they are not flooded.
fn collect(me: &Messenger, mut handle: impl FnMut(Vec<Event>)) {
    let mut online = true;
    loop {
        let start = Instant::now();
        let _ = me.flush();
        match me.receive(25) {
            Ok(events) => {
                if !online {
                    eprintln!("berid: connected again");
                    online = true;
                }
                let quiet = events.is_empty();
                handle(events);
                if quiet && start.elapsed() < Duration::from_secs(2) {
                    std::thread::sleep(Duration::from_secs(3));
                }
            }
            Err(e) => {
                if online {
                    eprintln!("berid: {}; trying again", clean(&e.to_string()));
                    online = false;
                }
                std::thread::sleep(Duration::from_secs(10));
            }
        }
    }
}

fn show_all(events: &[Event], contacts: &[Contact]) {
    for e in events {
        match e {
            Event::Message(m) => show(m, contacts),
            Event::Unreadable(why) => eprintln!("berid: one message could not be read: {}", clean(why)),
        }
    }
}

fn show(m: &Message, contacts: &[Contact]) {
    let who = contacts.iter().find(|c| c.address == m.peer).map_or_else(|| stranger(&m.peer), label);
    let line = match m.delivery {
        Delivery::Received => format!("[{}] {who}: {}", when(m.time), clean(&m.text)),
        Delivery::Sent => format!("[{}] you: {}", when(m.time), clean(&m.text)),
        Delivery::Queued => format!("[{}] you (queued): {}", when(m.time), clean(&m.text)),
    };
    let _ = writeln!(io::stdout(), "{line}");
}

fn label(c: &Contact) -> String {
    c.name.as_deref().map_or_else(|| stranger(&c.address), clean)
}

fn stranger(a: &Address) -> String {
    format!("unknown {a}")
}

/// Text from others may contain escape sequences that rewrite the terminal, or
/// marks that reverse the reading direction. Line breaks are kept, indented.
fn clean(s: &str) -> String {
    s.replace("\r\n", "\n")
        .chars()
        .map(|c| match c {
            '\n' => "\n    ".to_string(),
            '\t' => " ".to_string(),
            c if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') => {
                "\u{fffd}".to_string()
            }
            c => c.to_string(),
        })
        .collect()
}

/// `2026-12-29 12:08`, in UTC.
fn when(t: u64) -> String {
    let (days, secs) = ((t / 86_400).min(3_000_000) as i64, t % 86_400);
    // Civil date from the day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}Z", secs / 3600, secs / 60 % 60)
}

static ENTERED: std::sync::Mutex<Option<Zeroizing<String>>> = std::sync::Mutex::new(None);

fn passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    let p = match std::env::var("BERID_PASSPHRASE") {
        Ok(p) => Zeroizing::new(p),
        Err(_) if io::stderr().is_terminal() => Zeroizing::new(rpassword::prompt_password(prompt)?),
        Err(_) => bail!("no terminal to ask for the passphrase, set BERID_PASSPHRASE"),
    };
    *ENTERED.lock().unwrap() = Some(p.clone());
    Ok(p)
}

fn passphrase_again() -> Option<Zeroizing<String>> {
    ENTERED.lock().unwrap().take()
}

fn default_home() -> Option<PathBuf> {
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        env("APPDATA").map(|d| d.join("berid"))
    } else if cfg!(target_os = "macos") {
        std::env::home_dir().map(|h| h.join("Library/Application Support/berid"))
    } else {
        env("XDG_DATA_HOME")
            .or_else(|| std::env::home_dir().map(|h| h.join(".local/share")))
            .map(|d| d.join("berid"))
    }
}

// ---- proof -------------------------------------------------------------------

fn check(
    home: &std::path::Path,
    file: Option<&std::path::Path>,
    relay: Option<&str>,
    watch: bool,
    json: bool,
) -> Result<()> {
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
        println!("{}", serde_json::to_string_pretty(&facts.json())?);
        return finish(facts.failed());
    }
    print!("{}", facts.report());
    if watch {
        println!("\nwatching, press Ctrl+C to stop");
        let _guard = Watch::follow(&relay, facts);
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

/// Everything about this program and its connection that can be checked right now.
struct Facts {
    app: std::result::Result<Origin, String>,
    route: berid_core::Result<Route>,
    claim: Option<Origin>,
    relay: String,
}

impl Facts {
    fn collect(relay: &str) -> Self {
        // Side by side, because each one waits for the network.
        std::thread::scope(|s| {
            let app = s.spawn(|| verify::check_app().map_err(|e| e.to_string()));
            let route = s.spawn(|| verify::trace(relay));
            let claim = berid_core::relay_info(relay).ok().and_then(|i| verify::check_relay_claim(&i));
            let died = "the check stopped unexpectedly";
            Facts {
                app: app.join().unwrap_or_else(|_| Err(died.into())),
                route: route.join().unwrap_or_else(|_| Err(berid_core::Error::Network(died.into()))),
                claim,
                relay: relay.into(),
            }
        })
    }

    fn failed(&self) -> bool {
        let bad = |o: &Origin| o.verdict == Verdict::Failed;
        matches!(self.route, Err(berid_core::Error::Intercepted(_)))
            || self.app.as_ref().is_ok_and(bad)
            || self.claim.as_ref().is_some_and(bad)
    }

    fn json(&self) -> serde_json::Value {
        use serde_json::json;
        json!({
            "app": self.app.as_ref().map_or_else(|e| json!({ "error": e }), |o| json!(o)),
            "route": self.route.as_ref().map_or_else(|e| json!({ "error": e.to_string() }), |r| json!(r)),
            "relay": self.relay,
            "relay_claim": self.claim,
            "independent_check": own_check(),
        })
    }

    fn report(&self) -> String {
        let mut out = match &self.app {
            Ok(o) => describe_origin("THIS PROGRAM", o, "the program that is running"),
            Err(e) => format!("[ ?? ] THIS PROGRAM  could not be read: {}\n", clean(e)),
        };
        out += "\n";
        match &self.route {
            Ok(r) => out += &describe_route(r),
            Err(e @ berid_core::Error::Intercepted(_)) => {
                out += &format!(
                    "[FAIL] CONNECTION  to {}\n       {}\n",
                    clean(&self.relay),
                    clean(&e.to_string())
                );
                out += "       Nothing was sent. Try another network.\n";
            }
            Err(e) => {
                out += &format!("[ ?? ] CONNECTION  no safe connection to {}\n", clean(&self.relay));
                out += &format!("       {}\n", clean(&e.to_string()));
            }
        }
        out += "\n";
        out += &match &self.claim {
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
        out += "       berid does not rely on it. It gets encrypted messages and no keys. It can see\n";
        out += "       who writes to whom, when, how much, and from which IP address.\n";
        out +=
            "\nA fake berid could print all this too. To be sure, check it with a tool that is not berid:\n";
        out += &format!("  {}\n", own_check());
        out
    }
}

fn own_check() -> String {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "berid".into());
    verify::independent_check(&exe)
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
            out += &format!("       {name:<17}{}\n", clean(v));
        }
    };
    row("checked", &Some(what.to_string()));
    row("SHA-256", &Some(o.sha256.clone()));
    row("published as", &o.asset);
    row("built from commit", &o.commit.as_ref().map(|c| format!(" {c}")));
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
            out += &format!("       certificate      {}\n", t.sha256);
            out += &format!(
                "       confirmed by     {}, valid until {}\n",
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
        out += &format!("       other addresses  {}\n", others.join(", "));
    }
    for h in &r.server {
        out += &format!("       it answers with  {}\n", clean(h));
    }
    let front = r.in_front();
    if !front.is_empty() {
        out += "       NOTE: a proxy service stands in front of the relay and sees what the relay sees.\n";
    }
    let proxy = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
    if proxy.iter().any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty())) {
        out += "       NOTE: a proxy is set on this device. It passes on encrypted data it cannot open.\n";
    }
    out
}

fn proof(me: &Messenger, with: &str) -> Result<()> {
    let peer = me.resolve(with)?;
    let name = me.contacts()?.iter().find(|c| c.address == peer).map_or_else(|| stranger(&peer), label);
    let Some(p) = me.chat_proof(&peer)? else {
        println!("There is no chat with {name} yet. Send a message first.");
        return Ok(());
    };
    println!("[ OK ] Exactly two people hold keys of this chat:");
    println!("       you              {}", p.me);
    println!("       {:<16} {}", name.chars().take(16).collect::<String>(), p.peer);
    println!("       encryption       MLS (RFC 9420), {}", p.cipher_suite);
    println!();
    println!("       Compare this code with {name}, in person or on the phone:");
    println!();
    println!("           {}", p.code);
    println!();
    println!("       If both of you see the same digits, nobody is in between.");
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
struct Watch {
    now: std::sync::Arc<std::sync::Mutex<Option<Facts>>>,
    relay: String,
}

impl Watch {
    fn start(relay: &str) -> Self {
        Self::run(relay, None)
    }

    fn follow(relay: &str, known: Facts) -> Self {
        Self::run(relay, Some(known))
    }

    fn run(relay: &str, known: Option<Facts>) -> Self {
        let now = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (shared, url) = (now.clone(), relay.to_string());
        std::thread::spawn(move || {
            let mut last = match known {
                Some(f) => Summary::of(&f),
                None => {
                    let f = Facts::collect(&url);
                    let s = Summary::of(&f);
                    println!("{}", s.line());
                    *shared.lock().unwrap() = Some(f);
                    s
                }
            };
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let f = Facts::collect(&url);
                let s = Summary::of(&f);
                for change in last.changes(&s) {
                    println!("[live] {change}");
                }
                last = s.or(last);
                *shared.lock().unwrap() = Some(f);
            }
        });
        Watch { now, relay: relay.into() }
    }

    /// A fresh check, not the last one from the background.
    fn report(&self) -> String {
        let f = Facts::collect(&self.relay);
        let out = f.report();
        *self.now.lock().unwrap() = Some(f);
        out
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Summary {
    app: Option<Verdict>,
    ip: Option<String>,
    certificate: Option<String>,
    relay_file: Option<(Verdict, String)>,
}

impl Summary {
    fn of(f: &Facts) -> Self {
        Summary {
            app: f.app.as_ref().ok().map(|o| o.verdict),
            ip: f.route.as_ref().ok().map(|r| r.ip.clone()),
            certificate: f.route.as_ref().ok().and_then(|r| r.tls.as_ref()).map(|t| t.sha256.clone()),
            relay_file: f.claim.as_ref().map(|o| (o.verdict, o.sha256.clone())),
        }
    }

    fn line(&self) -> String {
        let app = match self.app {
            Some(Verdict::Proven) => "[ OK ] this berid is the one GitHub built from the public source",
            Some(Verdict::Failed) => "[FAIL] this berid is NOT the published one, type /verify",
            _ => "[ ?? ] there is no proof for this copy of berid, type /verify",
        };
        let route = match (&self.ip, &self.certificate) {
            (Some(ip), Some(_)) => format!("[ OK ] encrypted connection to the relay at {ip}"),
            (Some(ip), None) => format!("[ OK ] the relay is on this computer ({ip})"),
            _ => "[ ?? ] no safe connection to the relay".into(),
        };
        format!("{app}\n{route}")
    }

    /// Facts that are missing because the network is down are not changes.
    fn or(self, old: Summary) -> Summary {
        Summary {
            app: match self.app {
                Some(Verdict::Unproven) | None => old.app,
                known => known,
            },
            ip: self.ip.or(old.ip),
            certificate: self.certificate.or(old.certificate),
            relay_file: self.relay_file.or(old.relay_file),
        }
    }

    fn changes(&self, new: &Summary) -> Vec<String> {
        let mut out = vec![];
        if new.app == Some(Verdict::Failed) && self.app != new.app {
            out.push("[FAIL] this berid no longer matches the published one, run `berid verify`".to_string());
        }
        if new.app == Some(Verdict::Proven) && self.app != new.app {
            out.push("[ OK ] this berid is the one GitHub built from the public source".into());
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
    fn dates() {
        assert_eq!(when(0), "1970-01-01 00:00Z");
        assert_eq!(when(951_782_400), "2000-02-29 00:00Z");
        assert_eq!(when(1_798_546_080), "2026-12-29 12:08Z");
        when(u64::MAX);
    }

    #[test]
    fn only_real_changes_are_reported() {
        let a = Summary {
            app: Some(Verdict::Proven),
            ip: Some("1.1.1.1".into()),
            certificate: Some("aa".into()),
            relay_file: Some((Verdict::Proven, "f".into())),
        };
        assert!(a.changes(&a).is_empty());
        let offline = Summary { app: Some(Verdict::Unproven), ip: None, certificate: None, relay_file: None };
        assert!(a.changes(&offline).is_empty());
        assert_eq!(offline.clone().or(a.clone()), a);
        let other = Summary {
            app: Some(Verdict::Failed),
            ip: Some("2.2.2.2".into()),
            certificate: Some("bb".into()),
            relay_file: Some((Verdict::Failed, "g".into())),
        };
        assert_eq!(a.changes(&other).len(), 4);
    }

    #[test]
    fn terminal_tricks_are_removed() {
        assert_eq!(clean("a\x1b[2Jb\u{202e}c\nd"), "a\u{fffd}[2Jb\u{fffd}c\n    d");
    }
}
