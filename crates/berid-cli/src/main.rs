mod proof;

use std::{
    collections::BTreeMap,
    io::{self, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use berid_core::{Address, DEFAULT_RELAY, Delivery, Event, Message, Messenger, Note, Settings, Status};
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
    /// Show or set the name you use towards people you accepted
    Name { name: Option<String> },
    /// Add a contact, or rename one
    Add { name: String, address: String },
    /// List your contacts
    Contacts,
    /// List your chats and groups, newest first
    Chats,
    /// Accept somebody who wrote first, or a group you were invited to
    Accept { who: String },
    /// Drop everything they send from now on
    Block { who: String },
    /// Send a message
    Send {
        /// Contact, group or address
        to: String,
        /// The message; without it, the text is read from standard input
        text: Vec<String>,
    },
    /// Send a file of up to 10 MB
    SendFile { to: String, file: PathBuf },
    /// Write the last file somebody sent to a folder
    Save { from: String, folder: PathBuf },
    /// Collect new messages
    Recv,
    /// Keep collecting messages until Ctrl+C
    Listen,
    /// Talk live: type to send, new messages show up as they arrive
    Chat { with: String },
    /// Show the messages with one person or group
    History { with: String },
    /// Make and change groups
    #[command(subcommand)]
    Group(Group),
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
    /// Start a chat over with fresh keys, if it is broken on one side
    Restart { with: String },
    /// Show the relay, or move to another one
    Relay { url: Option<String> },
    /// Write an encrypted backup of your identity, contacts and texts
    Backup { file: PathBuf },
    /// Bring a backup to life in an empty folder
    Restore { file: PathBuf },
    /// Change the passphrase
    Passphrase,
}

#[derive(Subcommand)]
enum Group {
    /// Make a group with these contacts
    New { name: String, people: Vec<String> },
    /// Add people to your group
    Add { group: String, people: Vec<String> },
    /// Remove somebody from your group
    Remove { group: String, who: String },
    /// Give your group a new name
    Rename { group: String, name: String },
    /// Leave a group; if it is yours, it is closed for everybody
    Leave { group: String },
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
    match &cli.command {
        Command::Init { relay } => return init(&home, relay),
        Command::Restore { file } => return restore(&home, file),
        Command::Verify { file, relay, watch, json } => {
            return proof::check(&home, file.as_deref(), relay.as_deref(), *watch, *json);
        }
        _ if !Messenger::exists(&home) => bail!(berid_core::Error::NoIdentity),
        _ => {}
    }
    let me = Messenger::open(&home, &passphrase("Passphrase: ")?)?;
    match cli.command {
        Command::Init { .. } | Command::Verify { .. } | Command::Restore { .. } => unreachable!(),
        Command::Id => println!("{}", me.address()),
        Command::Name { name } => match name {
            Some(n) => me.set_settings(Settings { nickname: Some(n), ..me.settings()? })?,
            None => println!("{}", clean(me.settings()?.nickname.as_deref().unwrap_or("no name set"))),
        },
        Command::Add { name, address } => {
            me.add_contact(&name, &address.parse()?)?;
            println!("{} is now a contact", clean(name.trim()));
            deliver(&me);
        }
        Command::Contacts => {
            let names = Names::of(&me);
            for c in me.contacts()? {
                let state = match (c.status, c.verified) {
                    (Status::Request, _) => "  (wants to write to you)",
                    (Status::Blocked, _) => "  (blocked)",
                    (_, true) => "  (compared)",
                    _ => "",
                };
                println!("{}  {}{state}", c.address, names.person(&c.address));
            }
        }
        Command::Chats => {
            let names = Names::of(&me);
            for c in me.chats()?.iter().filter(|c| c.last.is_some()) {
                let state = match (c.status, c.left) {
                    (_, true) => "  (left)",
                    (Status::Request, _) => "  (waits for: berid accept)",
                    (Status::Blocked, _) => "  (blocked)",
                    _ => "",
                };
                let kind = if c.group { format!("  group of {}", c.members.len()) } else { String::new() };
                let new = if c.unread > 0 { format!("  {} new", c.unread) } else { String::new() };
                println!("{}{kind}{new}{state}", names.chat(&c.id));
            }
        }
        Command::Accept { who } => {
            me.accept(&me.resolve(&who)?)?;
            deliver(&me);
        }
        Command::Block { who } => me.block(&me.resolve(&who)?)?,
        Command::Send { to, text } => {
            let text = if text.is_empty() { io::read_to_string(io::stdin())? } else { text.join(" ") };
            me.send(&me.resolve(&to)?, text.trim_end())?;
            deliver(&me);
        }
        Command::SendFile { to, file } => {
            let bytes = std::fs::read(&file).with_context(|| file.display().to_string())?;
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            me.send_file(&me.resolve(&to)?, &name, &bytes, "", None)?;
            deliver(&me);
        }
        Command::Save { from, folder } => save(&me, &me.resolve(&from)?, &folder)?,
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
                any |= show_all(&events, &Names::of(&me));
            }
            if !any {
                println!("no new messages");
            }
        }
        Command::Listen => {
            println!("waiting for messages, press Ctrl+C to stop");
            collect(&me, |events| {
                show_all(&events, &Names::of(&me));
            });
        }
        Command::Chat { with } => chat(me, &with)?,
        Command::History { with } => {
            let id = me.resolve(&with)?;
            let names = Names::of(&me);
            for m in me.history(&id)? {
                show(&m, &names, false);
            }
            me.mark_read(&id)?;
            let _ = me.flush();
        }
        Command::Group(g) => group(&me, g)?,
        Command::Proof { with } => proof::chat(&me, &me.resolve(&with)?)?,
        Command::Restart { with } => {
            me.restart_chat(&me.resolve(&with)?.parse()?)?;
            deliver(&me);
        }
        Command::Relay { url } => {
            if let Some(url) = url {
                me.set_relay(&url)?;
            }
            let i = me.relay_info()?;
            println!("{}  ({} {})", me.relay_url()?, clean(&i.name), clean(&i.version));
        }
        Command::Backup { file } => {
            if file.exists() {
                bail!("{} exists already", file.display());
            }
            let pass = new_passphrase("Choose a passphrase for the backup: ", "BERID_BACKUP_PASSPHRASE")?;
            std::fs::write(&file, me.backup(&pass)?)?;
            println!("Written to {}. Files are not in it, only texts.", file.display());
        }
        Command::Passphrase => {
            let old = secret("Old passphrase: ", "BERID_PASSPHRASE")?;
            let new = new_passphrase("New passphrase: ", "BERID_NEW_PASSPHRASE")?;
            me.change_passphrase(&old, &new)?;
        }
    }
    Ok(())
}

fn init(home: &Path, relay: &str) -> Result<()> {
    if Messenger::exists(home) {
        bail!(berid_core::Error::IdentityExists);
    }
    let pass = new_passphrase("Choose a passphrase: ", "BERID_PASSPHRASE")?;
    let me = Messenger::create(home, &pass, relay)?;
    println!("Your address: {}", me.address());
    println!("Give it to people who want to write to you.");
    println!("Nobody can reset your passphrase: without it, this identity is lost.");
    register(&me);
    Ok(())
}

fn restore(home: &Path, file: &Path) -> Result<()> {
    if Messenger::exists(home) {
        bail!(berid_core::Error::IdentityExists);
    }
    let raw = std::fs::read(file).with_context(|| file.display().to_string())?;
    let old = secret("Passphrase of the backup: ", "BERID_BACKUP_PASSPHRASE")?;
    let new = new_passphrase("Choose a passphrase for this device: ", "BERID_PASSPHRASE")?;
    let me = Messenger::restore(home, &new, &raw, &old)?;
    println!("Welcome back, {}", me.address());
    println!("Do not use this identity on the old device any more.");
    register(&me);
    let _ = me.receive(0);
    Ok(())
}

fn register(me: &Messenger) {
    if let Err(e) = me.register() {
        eprintln!("berid: not on the relay yet: {}", clean(&e.to_string()));
        eprintln!("berid: `berid recv` will try again");
    }
}

fn group(me: &Messenger, g: Group) -> Result<()> {
    let people = |names: Vec<String>| -> Result<Vec<Address>> {
        names.iter().map(|n| Ok(me.resolve(n)?.parse()?)).collect()
    };
    match g {
        Group::New { name, people: p } => {
            let id = me.create_room(&name, &people(p)?)?;
            println!("{id}");
        }
        Group::Add { group, people: p } => me.add_to_room(&me.resolve(&group)?, &people(p)?)?,
        Group::Remove { group, who } => {
            me.remove_from_room(&me.resolve(&group)?, &me.resolve(&who)?.parse()?)?;
        }
        Group::Rename { group, name } => me.rename_room(&me.resolve(&group)?, &name)?,
        Group::Leave { group } => me.leave_room(&me.resolve(&group)?)?,
    }
    deliver(me);
    Ok(())
}

fn save(me: &Messenger, chat: &str, folder: &Path) -> Result<()> {
    let from_them = |m: &&Message| m.file.is_some() && m.delivery == Delivery::Received;
    let history = me.history(chat)?;
    let m = history.iter().rev().find(from_them).context("there is no file in this chat")?;
    let name = m.file.as_ref().map(|f| f.name.clone()).unwrap_or_default();
    let bytes = me.file(chat, &m.id)?;
    let (stem, end) =
        name.rsplit_once('.').map_or((name.as_str(), String::new()), |(s, e)| (s, format!(".{e}")));
    // Never over something that is there already.
    for i in 0..1000 {
        let path = folder.join(if i == 0 { name.clone() } else { format!("{stem}-{i}{end}") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(&bytes)?;
                println!("{}", path.display());
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        }
    }
    bail!("too many files called {}", clean(&name))
}

fn chat(me: Messenger, with: &str) -> Result<()> {
    let id = me.resolve(with)?;
    let names = Names::of(&me);
    for m in me.history(&id)?.iter().rev().take(10).rev() {
        show(m, &names, false);
    }
    me.mark_read(&id)?;
    let guard = proof::Watch::start(&me.relay_url()?);
    println!("-- type a message and press Enter; /verify checks everything again, /proof shows the");
    println!("   encryption of this chat, /quit leaves --");
    let me = Arc::new(me);
    let (other, open) = (me.clone(), id.clone());
    std::thread::spawn(move || {
        collect(&other, |events| {
            show_all(&events, &Names::of(&other));
            let _ = other.mark_read(&open);
        });
    });
    for line in io::stdin().lock().lines() {
        let line = line?;
        match line.trim() {
            "/quit" => break,
            "/verify" => print!("{}", guard.report()),
            "/proof" => {
                if let Err(e) = proof::chat(&me, &id) {
                    eprintln!("berid: {}", clean(&e.to_string()));
                }
            }
            "" => {}
            text => match me.send(&id, text) {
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

// ---- showing -----------------------------------------------------------------

struct Names {
    me: Address,
    people: BTreeMap<Address, String>,
    /// People we named ourselves. All other names are only what they claim.
    ours: Vec<Address>,
    groups: BTreeMap<String, String>,
}

impl Names {
    fn of(me: &Messenger) -> Self {
        let contacts = me.contacts().unwrap_or_default();
        let chats = me.chats().unwrap_or_default();
        Names {
            me: me.address().clone(),
            people: me.names().unwrap_or_default(),
            ours: contacts.into_iter().filter(|c| c.name.is_some()).map(|c| c.address).collect(),
            groups: chats.into_iter().filter(|c| c.group).filter_map(|c| Some((c.id, c.name?))).collect(),
        }
    }

    fn person(&self, a: &Address) -> String {
        match self.people.get(a) {
            _ if *a == self.me => "you".into(),
            Some(n) if self.ours.contains(a) => clean(n),
            Some(n) => format!("{a} (says: {})", clean(n)),
            None => format!("unknown {a}"),
        }
    }

    fn chat(&self, id: &str) -> String {
        match id.parse() {
            Ok(a) => self.person(&a),
            Err(_) => clean(self.groups.get(id).map_or("group without a name", String::as_str)),
        }
    }
}

/// Shows messages and returns whether there were any.
fn show_all(events: &[Event], names: &Names) -> bool {
    let mut any = false;
    for e in events {
        match e {
            Event::Message(m) => {
                show(m, names, true);
                any = true;
            }
            Event::Changed(_) => {}
            Event::Unreadable(why) => eprintln!("berid: one message could not be read: {}", clean(why)),
        }
    }
    any
}

fn show(m: &Message, names: &Names, with_chat: bool) {
    let who = m.from.as_ref().map_or_else(|| names.chat(&m.chat), |a| names.person(a));
    let place = if with_chat && names.groups.contains_key(&m.chat) {
        format!(" in {}", names.chat(&m.chat))
    } else {
        String::new()
    };
    let state = match m.delivery {
        Delivery::Queued => " (queued)",
        Delivery::Delivered => " (arrived)",
        Delivery::Read => " (read)",
        _ => "",
    };
    let mut text = match (&m.note, m.deleted) {
        (Some(n), _) => {
            let what = match n {
                Note::GroupMade => "made the group".into(),
                Note::Added { who } => format!("added {}", names.person(who)),
                Note::Removed { who } => format!("removed {}", names.person(who)),
                Note::Left { .. } => "left".into(),
                Note::Renamed { name } => format!("named the group {}", clean(name)),
                Note::Closed => "closed the group".into(),
                Note::Restarted => "came back with fresh keys".into(),
            };
            let _ = writeln!(io::stdout(), "[{}] -- {who} {what} --", when(m.time));
            return;
        }
        (_, true) => "(deleted)".into(),
        _ => clean(&m.text),
    };
    if let Some(f) = &m.file {
        let ready = match (f.ready, with_chat) {
            (true, _) => "",
            (_, true) => ", arriving",
            _ => ", not here",
        };
        let file = format!("[file: {}, {} KB{ready}]", clean(&f.name), f.size.div_ceil(1024));
        text = if text.is_empty() { file } else { format!("{file} {text}") };
    }
    let emoji: String = m.reactions.values().map(|e| format!(" {}", clean(e))).collect();
    let _ = writeln!(io::stdout(), "[{}] {who}{place}{state}: {text}{emoji}", when(m.time));
}

/// Text from others may contain escape sequences that rewrite the terminal, or
/// marks that reverse the reading direction. Line breaks are kept, indented.
pub(crate) fn clean(s: &str) -> String {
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

/// `2026-12-29 12:08Z`, in UTC.
pub(crate) fn when(t: u64) -> String {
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

// ---- passphrases and folders -------------------------------------------------

pub(crate) fn passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    secret(prompt, "BERID_PASSPHRASE")
}

fn secret(prompt: &str, variable: &str) -> Result<Zeroizing<String>> {
    match std::env::var(variable) {
        Ok(p) => Ok(Zeroizing::new(p)),
        Err(_) if io::stderr().is_terminal() => Ok(Zeroizing::new(rpassword::prompt_password(prompt)?)),
        Err(_) => bail!("no terminal to ask for the passphrase, set {variable}"),
    }
}

fn new_passphrase(prompt: &str, variable: &str) -> Result<Zeroizing<String>> {
    let pass = secret(prompt, variable)?;
    if pass.is_empty() {
        bail!("the passphrase cannot be empty");
    }
    if std::env::var_os(variable).is_none() && *secret("Repeat it: ", variable)? != *pass {
        bail!("the two passphrases are different");
    }
    Ok(pass)
}

fn default_home() -> Option<PathBuf> {
    berid_core::default_home()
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
