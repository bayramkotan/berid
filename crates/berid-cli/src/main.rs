use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use berid_core::{Address, Contact, DEFAULT_RELAY, Delivery, Event, Message, Messenger};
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
    if !Messenger::exists(&home) {
        bail!(berid_core::Error::NoIdentity);
    }
    let me = Messenger::open(&home, &passphrase("Passphrase: ")?)?;
    match cli.command {
        Command::Init { .. } => unreachable!(),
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
    println!("-- type a message and press Enter, /quit to leave --");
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
    fn terminal_tricks_are_removed() {
        assert_eq!(clean("a\x1b[2Jb\u{202e}c\nd"), "a\u{fffd}[2Jb\u{fffd}c\n    d");
    }
}
