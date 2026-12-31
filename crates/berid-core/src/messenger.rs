use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Mutex, RwLock, RwLockReadGuard},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use openmls::prelude::{
    tls_codec::{Deserialize as _, Serialize as _},
    *,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    address::Address,
    error::{Error, Result, data, mls},
    files::{Files, MAX_FILE, MAX_FILE_MB, PART, kind_of, safe_name},
    relay::{Relay, RelayInfo, now, parse_relay},
    state::*,
    vault::{Vault, random},
};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// Longest text of one message, in bytes.
pub const MAX_TEXT: usize = 16 * 1024;
/// Most people in a group besides us.
pub const MAX_ROOM: usize = 31;

const KEY_STOCK: u32 = 50;
const KEY_LOW: u32 = 15;
const DAY: u64 = 86_400;
const LAST_RESORT_AGE: u64 = 30 * DAY;
/// Relays keep messages for 30 days, so an id cannot come back after this.
const SEEN_AGE: u64 = 35 * DAY;
/// Fresh keys after this many messages, or after a day.
const REFRESH_AFTER: u32 = 50;
const REFRESH_AGE: u64 = DAY;
/// Messages from an epoch that has just ended may still be on their way.
const PAST_EPOCHS: usize = 5;
const MAX_STASH: usize = 300;
const STASH_AGE: u64 = 7 * DAY;
/// Envelopes above this size are kept outside the vault.
const SPILL: usize = 8 * 1024;
const ROOM: &str = "room:";

#[derive(Clone, Debug)]
pub enum Event {
    Message(Box<Message>),
    /// Something else changed in this chat: a receipt, a reaction, a file part, a member.
    Changed(String),
    /// Something arrived that could not be read. It is dropped, with the reason.
    Unreadable(String),
}

/// One line of the chat list.
#[derive(Clone, Debug, Serialize)]
pub struct Chat {
    pub id: String,
    pub group: bool,
    /// The name we gave it, or the group's name.
    pub name: Option<String>,
    /// The name they gave themselves.
    pub says: Option<String>,
    pub status: Status,
    pub verified: bool,
    /// We left, were removed, or the group was closed.
    pub left: bool,
    pub admin: Option<Address>,
    pub members: Vec<Address>,
    pub unread: usize,
    pub last: Option<Message>,
}

/// The facts about the encryption of one chat, read from its live key state.
#[derive(Clone, Debug, Serialize)]
pub struct ChatProof {
    pub chat: String,
    pub me: Address,
    /// Everybody who holds keys of this chat, us included.
    pub members: Vec<Address>,
    pub cipher_suite: String,
    /// How often the keys of this chat were replaced by fresh ones.
    pub epoch: u64,
    /// In a chat of two: derived from its first keys. Both sides see the same code; if
    /// they do not, they are not in the same chat and somebody may be in between. In a
    /// group: derived from the present keys, the same for everybody at the same epoch.
    pub code: String,
    pub last_sent: Option<Wire>,
    pub last_received: Option<Wire>,
}

#[derive(Serialize, Deserialize)]
struct Backup {
    berid_backup: u32,
    relay: String,
    signer: SignatureKeyPair,
    contacts: Vec<Contact>,
    messages: Vec<Message>,
    settings: Settings,
    #[serde(default)]
    rooms: Vec<Room>,
}

/// What to do with an envelope that was opened.
enum Opened {
    Events(Vec<Event>),
    /// The keys for it are not here yet, but may be on their way.
    Later,
}

/// One identity on this device, with its contacts and chats. Safe to share between threads.
pub struct Messenger {
    vault: RwLock<Vault>,
    address: Address,
    signer: SignatureKeyPair,
    sending: Mutex<()>,
}

impl Messenger {
    pub fn exists(dir: &Path) -> bool {
        Vault::exists(dir)
    }

    /// Makes a new identity. It works offline; call [`register`](Self::register) next.
    pub fn create(dir: &Path, passphrase: &str, relay: &str) -> Result<Self> {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(mls)?;
        Self::begin(dir, passphrase, &State::new(parse_relay(relay)?.to_string(), signer))
    }

    fn begin(dir: &Path, passphrase: &str, state: &State) -> Result<Self> {
        if Vault::exists(dir) {
            return Err(Error::IdentityExists);
        }
        let vault = Vault::create(dir, passphrase)?;
        let guard = vault.lock()?;
        if Vault::exists(dir) {
            return Err(Error::IdentityExists);
        }
        vault.write(&Zeroizing::new(serde_json::to_vec(state).map_err(data)?))?;
        drop(guard);
        Self::with(vault)
    }

    pub fn open(dir: &Path, passphrase: &str) -> Result<Self> {
        Self::with(Vault::open(dir, passphrase)?)
    }

    fn with(vault: Vault) -> Result<Self> {
        let state: State = serde_json::from_slice(&vault.read()?).map_err(data)?;
        Ok(Messenger {
            vault: RwLock::new(vault),
            address: Address::from_public_key(state.signer.public()),
            signer: state.signer,
            sending: Mutex::new(()),
        })
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    // ---- state ---------------------------------------------------------------

    fn vault(&self) -> Result<RwLockReadGuard<'_, Vault>> {
        self.vault.read().map_err(|_| data("lock poisoned"))
    }

    fn view(&self) -> Result<State> {
        serde_json::from_slice(&self.vault()?.read()?).map_err(data)
    }

    /// Runs `f` on the current state under the file lock. The result is written
    /// only if `f` succeeds.
    fn change<T>(&self, f: impl FnOnce(&mut State, &OpenMlsRustCrypto) -> Result<T>) -> Result<T> {
        let vault = self.vault()?;
        let _guard = vault.lock()?;
        let mut state: State = serde_json::from_slice(&vault.read()?).map_err(data)?;
        let provider = load_provider(&mut state)?;
        let out = f(&mut state, &provider)?;
        {
            let values = provider.storage().values.read().map_err(|_| data("lock poisoned"))?;
            state.mls = values.iter().map(|(k, v)| (B64.encode(k), B64.encode(v))).collect();
        }
        vault.write(&Zeroizing::new(serde_json::to_vec(&state).map_err(data)?))?;
        Ok(out)
    }

    fn relay(&self) -> Result<Relay> {
        Relay::new(&self.view()?.relay)
    }

    fn files(&self) -> Result<Files> {
        let vault = self.vault()?;
        Files::of(&vault)
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(self.view()?.settings)
    }

    pub fn set_settings(&self, mut settings: Settings) -> Result<()> {
        settings.nickname = settings.nickname.and_then(|n| tidy_name(&n).ok());
        self.change(|s, _| {
            s.settings = settings;
            Ok(())
        })
    }

    pub fn change_passphrase(&self, old: &str, new: &str) -> Result<()> {
        let mut vault = self.vault.write().map_err(|_| data("lock poisoned"))?;
        let dir = vault.dir().to_path_buf();
        Vault::open(&dir, old)?;
        let guard = vault.lock()?;
        let plain = vault.read()?;
        let fresh = Vault::create(&dir, new)?;
        fresh.write(&plain)?;
        drop(guard);
        *vault = fresh;
        Ok(())
    }

    // ---- backup --------------------------------------------------------------

    /// Identity, contacts and texts, encrypted under a passphrase of their own. Files
    /// and the keys of running chats are left out: using old chat keys again would be
    /// unsafe, so a restored berid greets everybody with fresh ones.
    pub fn backup(&self, passphrase: &str) -> Result<Vec<u8>> {
        let s = self.view()?;
        let b = Backup {
            berid_backup: 1,
            relay: s.relay,
            signer: s.signer,
            contacts: s.contacts,
            messages: s.messages,
            settings: s.settings,
            rooms: s.rooms,
        };
        Vault::export(passphrase, &Zeroizing::new(serde_json::to_vec(&b).map_err(data)?))
    }

    /// Brings a backup to life in an empty folder. The old copy must not be used any
    /// more: two devices with one identity take each other's messages away.
    pub fn restore(dir: &Path, passphrase: &str, backup: &[u8], backup_passphrase: &str) -> Result<Self> {
        let plain = Vault::import(backup_passphrase, backup)?;
        let b: Backup = serde_json::from_slice(&plain).map_err(|_| Error::BadBackup)?;
        if b.berid_backup != 1 {
            return Err(Error::BadBackup);
        }
        let mut s = State::new(b.relay, b.signer);
        s.greet =
            b.contacts.iter().filter(|c| c.status == Status::Accepted).map(|c| c.address.clone()).collect();
        s.contacts = b.contacts;
        s.settings = b.settings;
        // Whoever made a group has to add us again.
        s.rooms = b.rooms;
        s.rooms.iter_mut().for_each(|r| r.left = true);
        s.messages = b.messages;
        for m in &mut s.messages {
            if m.delivery == Delivery::Queued {
                m.delivery = Delivery::Sent;
            }
            if let Some(f) = &mut m.file {
                f.ready = false;
                f.missing.clear();
            }
        }
        Self::begin(dir, passphrase, &s)
    }

    // ---- relay ---------------------------------------------------------------

    pub fn relay_url(&self) -> Result<String> {
        Ok(self.view()?.relay)
    }

    pub fn relay_info(&self) -> Result<RelayInfo> {
        self.relay()?.info()
    }

    /// Moves to another relay. People must use the same relay to reach each other.
    pub fn set_relay(&self, url: &str) -> Result<RelayInfo> {
        let url = parse_relay(url)?.to_string();
        let info = Relay::new(&url)?.info()?;
        self.change(|s, _| {
            s.relay = url;
            s.last_resort_at = 0;
            Ok(())
        })?;
        self.register()?;
        Ok(info)
    }

    /// Puts key packages on the relay, so that others can start a chat with us.
    pub fn register(&self) -> Result<()> {
        self.stock_keys(0)
    }

    fn stock_keys(&self, left: u32) -> Result<()> {
        let renew = now().saturating_sub(self.view()?.last_resort_at) > LAST_RESORT_AGE;
        if left >= KEY_LOW && !renew {
            return Ok(());
        }
        let count = if left < KEY_LOW { KEY_STOCK - left } else { 0 };
        // Save the private halves first: a public key must never be out there
        // without the private one on disk.
        let (packages, last) = self.change(|_, p| {
            let packages = (0..count).map(|_| self.key_package(p, false)).collect::<Result<Vec<_>>>()?;
            let last = if renew { Some(self.key_package(p, true)?) } else { None };
            Ok((packages, last))
        })?;
        self.relay()?.publish(&self.signer, &packages, last.as_deref())?;
        if renew {
            self.change(|s, _| {
                s.last_resort_at = now();
                Ok(())
            })?;
        }
        Ok(())
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.address.as_str().into()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    fn key_package(&self, provider: &OpenMlsRustCrypto, last_resort: bool) -> Result<String> {
        let mut b = KeyPackage::builder();
        if last_resort {
            b = b.mark_as_last_resort();
        }
        let bundle = b.build(SUITE, provider, &self.signer, self.credential()).map_err(mls)?;
        Ok(B64.encode(bundle.key_package().tls_serialize_detached().map_err(mls)?))
    }

    // ---- people and chats ----------------------------------------------------

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        Ok(self.view()?.contacts)
    }

    /// What to call people: the name we gave them, or else the one they use themselves.
    pub fn names(&self) -> Result<BTreeMap<Address, String>> {
        let s = self.view()?;
        let mut names = s.names;
        for c in s.contacts {
            if let Some(n) = c.name.or(c.says) {
                names.insert(c.address, n);
            }
        }
        Ok(names)
    }

    /// Adds a contact, or gives an existing address a new name.
    pub fn add_contact(&self, name: &str, address: &Address) -> Result<()> {
        let name = tidy_name(name)?;
        if *address == self.address {
            return Err(Error::SelfMessage);
        }
        self.change(|s, p| {
            if s.contacts.iter().any(|c| c.address != *address && same_name(c, &name)) {
                return Err(Error::NameTaken(name));
            }
            let c = s.contact_mut(address, Status::Accepted);
            c.name = Some(name);
            if c.status == Status::Request { self.accept_in(s, p, address.as_str()) } else { Ok(()) }
        })
    }

    /// Finds a contact or group by name, or takes a full address or group id.
    pub fn resolve(&self, who: &str) -> Result<String> {
        let s = self.view()?;
        let who = who.trim();
        if let Some(c) = s.contacts.iter().find(|c| same_name(c, who)) {
            return Ok(c.address.to_string());
        }
        let room =
            |r: &&Room| r.name.to_lowercase() == who.to_lowercase() || who == format!("{ROOM}{}", r.id);
        if let Some(r) = s.rooms.iter().rev().find(room) {
            return Ok(format!("{ROOM}{}", r.id));
        }
        who.parse::<Address>().map(String::from).map_err(|_| Error::UnknownContact(who.into()))
    }

    /// We compared addresses or codes with this person outside berid.
    pub fn set_verified(&self, address: &Address, verified: bool) -> Result<()> {
        self.change(|s, _| {
            s.contact_mut(address, Status::Accepted).verified = verified;
            Ok(())
        })
    }

    /// Lets somebody who wrote first, or a group we were invited to, become a normal chat.
    pub fn accept(&self, chat: &str) -> Result<()> {
        self.change(|s, p| self.accept_in(s, p, chat))
    }

    fn accept_in(&self, s: &mut State, p: &OpenMlsRustCrypto, chat: &str) -> Result<()> {
        if let Some(id) = chat.strip_prefix(ROOM) {
            s.room_mut(id).ok_or(Error::UnknownChat)?.status = Status::Accepted;
        } else {
            let a: Address = chat.parse()?;
            s.contact_mut(&a, Status::Accepted).status = Status::Accepted;
        }
        self.greet(s, p, chat)
    }

    /// Tells a chat our name, if we have one and they have keys for us.
    fn greet(&self, s: &mut State, p: &OpenMlsRustCrypto, chat: &str) -> Result<()> {
        if s.settings.nickname.is_some() && group_of(s, chat).is_ok() {
            let hello = Payload::Hello { name: s.settings.nickname.clone() };
            self.seal(s, p, chat, &hello, None)?;
        }
        Ok(())
    }

    /// Whatever they send from now on is dropped unseen. They are not told.
    pub fn block(&self, chat: &str) -> Result<()> {
        self.change(|s, _| {
            if let Some(id) = chat.strip_prefix(ROOM) {
                s.room_mut(id).ok_or(Error::UnknownChat)?.status = Status::Blocked;
            } else {
                let a: Address = chat.parse()?;
                s.contact_mut(&a, Status::Blocked).status = Status::Blocked;
            }
            Ok(())
        })
    }

    /// Removes the messages of a chat from this device, and the chat from the list
    /// until something new arrives.
    pub fn forget(&self, chat: &str) -> Result<()> {
        let files = self.files()?;
        self.change(|s, _| {
            for m in s.messages.iter().filter(|m| m.chat == chat) {
                drop_file(&files, m);
            }
            s.messages.retain(|m| m.chat != chat);
            if let Some(id) = chat.strip_prefix(ROOM) {
                s.rooms.retain(|r| r.id != id || !r.left);
            }
            Ok(())
        })
    }

    /// The chat list, newest first.
    pub fn chats(&self) -> Result<Vec<Chat>> {
        let mut s = self.view()?;
        let provider = load_provider(&mut s)?;
        let mut last: BTreeMap<&str, (usize, &Message, usize)> = BTreeMap::new();
        for (i, m) in s.messages.iter().enumerate() {
            let e = last.entry(&m.chat).or_insert((i, m, 0));
            (e.0, e.1) = (i, m);
            e.2 += usize::from(m.unread);
        }
        let mut out: Vec<(usize, Chat)> = vec![];
        for c in &s.contacts {
            let l = last.get(c.address.as_str());
            out.push((
                l.map_or(0, |l| l.0 + 1),
                Chat {
                    id: c.address.to_string(),
                    group: false,
                    name: c.name.clone(),
                    says: c.says.clone(),
                    status: c.status,
                    verified: c.verified,
                    left: false,
                    admin: None,
                    members: vec![c.address.clone()],
                    unread: l.map_or(0, |l| l.2),
                    last: l.map(|l| l.1.clone()),
                },
            ));
        }
        for r in &s.rooms {
            let id = format!("{ROOM}{}", r.id);
            let members = load_group(&provider, &r.id).and_then(|g| members_of(&g)).unwrap_or_default();
            let l = last.get(id.as_str());
            out.push((
                l.map_or(0, |l| l.0 + 1),
                Chat {
                    group: true,
                    name: Some(r.name.clone()).filter(|n| !n.is_empty()),
                    says: None,
                    status: r.status,
                    verified: false,
                    left: r.left,
                    admin: Some(r.admin.clone()),
                    members,
                    unread: l.map_or(0, |l| l.2),
                    last: l.map(|l| l.1.clone()),
                    id,
                },
            ));
        }
        out.sort_by_key(|b| std::cmp::Reverse(b.0));
        Ok(out.into_iter().map(|c| c.1).collect())
    }

    /// The messages of a chat, oldest first.
    pub fn history(&self, chat: &str) -> Result<Vec<Message>> {
        let mut m = self.view()?.messages;
        m.retain(|m| m.chat == chat);
        Ok(m)
    }

    /// For a file on its way: how many of its parts are done, out of how many.
    pub fn progress(&self, chat: &str) -> Result<BTreeMap<String, (u32, u32)>> {
        let s = self.view()?;
        let files = s.messages.iter().filter(|m| m.chat == chat);
        Ok(files
            .filter_map(|m| {
                let f = m.file.as_ref()?;
                let open = if m.delivery == Delivery::Received {
                    f.missing.len()
                } else {
                    s.outbox.iter().filter(|o| o.message.as_ref() == Some(&m.id)).count()
                };
                let open = u32::try_from(open).unwrap_or(u32::MAX).min(f.parts);
                (open > 0).then(|| (m.id.clone(), (f.parts - open, f.parts)))
            })
            .collect())
    }

    /// Clears the unread marks, and tells the other person if we allow that.
    pub fn mark_read(&self, chat: &str) -> Result<()> {
        if !self.view()?.messages.iter().any(|m| m.unread && m.chat == chat) {
            return Ok(());
        }
        self.change(|s, p| {
            let mut ids = vec![];
            for m in s.messages.iter_mut().filter(|m| m.unread && m.chat == chat) {
                m.unread = false;
                ids.push(m.id.clone());
            }
            let known = chat.parse::<Address>().is_ok_and(|a| s.status(&a) == Some(Status::Accepted));
            if s.settings.read_receipts && known && group_of(s, chat).is_ok() {
                for ids in ids.chunks(200) {
                    self.seal(s, p, chat, &Payload::Receipt { ids: ids.to_vec(), read: true }, None)?;
                }
            }
            Ok(())
        })
    }

    /// Reads the live key state of a chat and checks that nobody is in it who does not
    /// belong there. `None` if there is no chat with this person yet.
    pub fn chat_proof(&self, chat: &str) -> Result<Option<ChatProof>> {
        let mut s = self.view()?;
        let Ok(id) = group_of(&s, chat) else { return Ok(None) };
        let provider = load_provider(&mut s)?;
        let group = load_group(&provider, &id)?;
        let members = members_of(&group)?;
        let code = match chat.parse::<Address>() {
            Ok(peer) => {
                if members.len() != 2 || !members.contains(&self.address) || !members.contains(&peer) {
                    return Err(data("this chat has somebody in it who does not belong there"));
                }
                s.groups.iter().find(|g| g.id == id).map(|g| g.code.clone()).unwrap_or_default()
            }
            Err(_) => code_of(&group),
        };
        Ok(Some(ChatProof {
            chat: chat.into(),
            me: self.address.clone(),
            members,
            cipher_suite: format!("{:?}", group.ciphersuite()),
            epoch: group.epoch().as_u64(),
            code,
            last_sent: s.sent.remove(chat),
            last_received: s.received.remove(chat),
        }))
    }

    // ---- sending -------------------------------------------------------------

    /// Encrypts a message and puts it in the outbox. [`flush`](Self::flush) delivers it.
    ///
    /// The first message to somebody needs the relay, to fetch their key.
    pub fn send(&self, chat: &str, text: &str) -> Result<Message> {
        self.reply(chat, text, None)
    }

    /// Like [`send`](Self::send), as an answer to an earlier message.
    pub fn reply(&self, chat: &str, text: &str, to: Option<String>) -> Result<Message> {
        if text.trim().is_empty() || text.len() > MAX_TEXT {
            return Err(Error::MessageSize(MAX_TEXT));
        }
        self.ensure_chat(chat)?;
        self.change(|s, p| {
            let (id, time) = (new_id()?, now());
            let payload = Payload::Text { text: text.into(), time, id: Some(id.clone()), reply: to.clone() };
            let envelope = self.seal(s, p, chat, &payload, None)?;
            let m = self.own(chat, id, text, time, to, None, envelope);
            s.messages.push(m.clone());
            Ok(m)
        })
    }

    pub fn send_file(
        &self,
        chat: &str,
        name: &str,
        bytes: &[u8],
        text: &str,
        reply: Option<String>,
    ) -> Result<Message> {
        if bytes.is_empty() || bytes.len() > MAX_FILE {
            return Err(Error::FileSize(MAX_FILE_MB));
        }
        if text.len() > MAX_TEXT {
            return Err(Error::MessageSize(MAX_TEXT));
        }
        self.ensure_chat(chat)?;
        let (local, key) = Files::new_name()?;
        self.files()?.put(&local, &key, bytes)?;
        self.change(|s, p| {
            let (id, time) = (new_id()?, now());
            let parts = u32::try_from(bytes.len().div_ceil(PART)).map_err(data)?;
            let file = FileInfo {
                name: safe_name(name),
                size: bytes.len() as u64,
                mime: kind_of(bytes).into(),
                ready: true,
                sha256: crate::verify::sha256_hex(bytes),
                parts,
                local,
                key,
                missing: vec![],
            };
            let head = Payload::File {
                id: id.clone(),
                name: file.name.clone(),
                size: file.size,
                mime: file.mime.clone(),
                sha256: file.sha256.clone(),
                parts,
                time,
                text: text.into(),
                reply: reply.clone(),
            };
            let mut envelope = self.seal(s, p, chat, &head, None)?;
            for (n, part) in (0u32..).zip(bytes.chunks(PART)) {
                let part = Payload::Part { id: id.clone(), n, data: B64.encode(part) };
                envelope = self.seal(s, p, chat, &part, Some(&id))?;
            }
            let m = self.own(chat, id, text, time, reply, Some(file), envelope);
            s.messages.push(m.clone());
            Ok(m)
        })
    }

    #[expect(clippy::too_many_arguments)]
    fn own(
        &self,
        chat: &str,
        id: String,
        text: &str,
        time: u64,
        reply: Option<String>,
        file: Option<FileInfo>,
        envelope: String,
    ) -> Message {
        Message {
            id,
            chat: chat.into(),
            from: Some(self.address.clone()),
            text: text.into(),
            time,
            delivery: Delivery::Queued,
            reply,
            file,
            note: None,
            reactions: BTreeMap::new(),
            deleted: false,
            unread: false,
            envelope,
        }
    }

    /// The content of a file, sent or received.
    pub fn file(&self, chat: &str, message: &str) -> Result<Zeroizing<Vec<u8>>> {
        let mut s = self.view()?;
        let f = s.message_mut(chat, message).and_then(|m| m.file.take()).ok_or(Error::FileMissing)?;
        if !f.ready {
            return Err(Error::FileMissing);
        }
        self.files()?.get(&f.local, &f.key)
    }

    /// Puts an emoji on a message, or takes it away again with an empty text.
    pub fn react(&self, chat: &str, message: &str, emoji: &str) -> Result<()> {
        let emoji = tidy_emoji(emoji);
        self.change(|s, p| {
            let m = s.message_mut(chat, message).ok_or(Error::UnknownChat)?;
            set_reaction(m, &self.address, &emoji);
            self.seal(s, p, chat, &Payload::React { id: message.into(), emoji }, None).map(|_| ())
        })
    }

    /// Removes one of our messages here and at everybody who has it. Nobody can force
    /// others to forget: an altered program may keep it.
    pub fn delete(&self, chat: &str, message: &str) -> Result<()> {
        let files = self.files()?;
        self.change(|s, p| {
            let me = self.address.clone();
            let m = s.message_mut(chat, message).ok_or(Error::UnknownChat)?;
            let own = m.from.as_ref() == Some(&me);
            erase(&files, m);
            if own {
                self.seal(s, p, chat, &Payload::Delete { id: message.into() }, None)?;
            }
            Ok(())
        })
    }

    /// Fetches keys and opens the encrypted chat, unless there is one already.
    fn ensure_chat(&self, chat: &str) -> Result<()> {
        let s = self.view()?;
        if chat.starts_with(ROOM) {
            return group_of(&s, chat).map(|_| ());
        }
        let peer: Address = chat.parse()?;
        if peer == self.address {
            return Err(Error::SelfMessage);
        }
        if s.active_group(&peer).is_none() {
            let raw = self.relay()?.claim(&peer)?;
            self.change(|s, p| match s.active_group(&peer) {
                Some(_) => Ok(()), // they wrote to us in the meantime
                None => self.start_chat(s, p, &peer, &raw),
            })?;
        }
        if s.status(&peer) == Some(Status::Request) {
            self.accept(chat)?; // answering somebody is accepting them
        }
        Ok(())
    }

    /// Starts over with fresh keys, for when a chat is broken on one side.
    pub fn restart_chat(&self, peer: &Address) -> Result<()> {
        let raw = self.relay()?.claim(peer)?;
        self.change(|s, p| {
            for g in s.groups.iter_mut().filter(|g| g.peer.as_ref() == Some(peer)) {
                g.retired = true;
            }
            self.start_chat(s, p, peer, &raw)?;
            self.seal(s, p, peer.as_str(), &Payload::Hello { name: s.settings.nickname.clone() }, None)?;
            s.greet.retain(|a| a != peer);
            Ok(())
        })
    }

    fn start_chat(&self, s: &mut State, p: &OpenMlsRustCrypto, to: &Address, raw: &[u8]) -> Result<()> {
        let package = checked_package(p, raw, to)?;
        let mut group = MlsGroup::new(p, &self.signer, &create_config(), self.credential()).map_err(mls)?;
        let (_, welcome, _) = group.add_members(p, &self.signer, &[package]).map_err(mls)?;
        group.merge_pending_commit(p).map_err(mls)?;
        self.queue(s, vec![to.clone()], &welcome, None)?;
        s.groups.push(GroupRef {
            id: B64.encode(group.group_id().as_slice()),
            peer: Some(to.clone()),
            joined: false,
            heard: false,
            retired: false,
            code: code_of(&group),
            refreshed: now(),
            sent: 0,
        });
        s.contact_mut(to, Status::Accepted);
        let accepted = s.status(to) == Some(Status::Accepted);
        if accepted { self.greet(s, p, to.as_str()) } else { Ok(()) }
    }

    /// Encrypts something for a chat and queues it. Returns the id of the envelope.
    fn seal(
        &self,
        s: &mut State,
        p: &OpenMlsRustCrypto,
        chat: &str,
        payload: &Payload,
        file: Option<&str>,
    ) -> Result<String> {
        let id = group_of(s, chat)?;
        let mut group = load_group(p, &id)?;
        self.refresh(s, p, &id, &mut group)?;
        let plain = Zeroizing::new(serde_json::to_vec(payload).map_err(data)?);
        let sealed = group.create_message(p, &self.signer, &plain).map_err(mls)?;
        if let Some(g) = s.groups.iter_mut().find(|g| g.id == id) {
            g.sent += 1;
        }
        let to = self.others(&group)?;
        let (envelope, wire) = self.queue(s, to, &sealed, file)?;
        s.sent.insert(chat.into(), wire);
        Ok(envelope)
    }

    fn others(&self, group: &MlsGroup) -> Result<Vec<Address>> {
        let mut to = members_of(group)?;
        to.retain(|a| *a != self.address);
        Ok(to)
    }

    fn queue(
        &self,
        s: &mut State,
        to: Vec<Address>,
        m: &MlsMessageOut,
        file: Option<&str>,
    ) -> Result<(String, Wire)> {
        let id = new_id()?;
        let mut body = B64.encode(m.tls_serialize_detached().map_err(mls)?);
        let wire = Wire::of(&body);
        if to.is_empty() {
            return Ok((id, wire));
        }
        if body.len() > SPILL {
            self.files()?.put_raw(&id, &body)?;
            body.clear();
        }
        s.outbox.push(Outgoing { id: id.clone(), to, body, message: file.map(Into::into) });
        Ok((id, wire))
    }

    /// Replaces our keys in a chat now and then, so that somebody who once got hold of
    /// them is locked out again.
    ///
    /// Two people changing the keys at the same moment would split the chat. So only
    /// one may do it at any time: in a chat of two they take turns, in a group it is
    /// the person who made it.
    fn refresh(&self, s: &mut State, p: &OpenMlsRustCrypto, id: &str, group: &mut MlsGroup) -> Result<()> {
        let time = now();
        let due = |g: &GroupRef| g.sent >= REFRESH_AFTER || time.saturating_sub(g.refreshed) > REFRESH_AGE;
        let Some(g) = s.groups.iter().find(|g| g.id == id) else { return Ok(()) };
        // Until they answered once, they may not even have the chat yet.
        let ours = match &g.peer {
            Some(_) => g.heard && turn(group, group.own_leaf_index()),
            None => s.room(id).is_some_and(|r| r.admin == self.address),
        };
        if !ours || !due(g) {
            return Ok(());
        }
        let bundle = group.self_update(p, &self.signer, LeafNodeParameters::default()).map_err(mls)?;
        let commit = bundle.into_commit();
        let to = self.others(group)?;
        group.merge_pending_commit(p).map_err(mls)?;
        self.queue(s, to, &commit, None)?;
        settle(s, id);
        Ok(())
    }

    /// Delivers the outbox, in order. Returns how many envelopes went out.
    ///
    /// If one person cannot be reached, the others still get theirs; the first
    /// error is returned at the end and the rest stays queued.
    pub fn flush(&self) -> Result<usize> {
        let _one = self.sending.lock().map_err(|_| data("lock poisoned"))?;
        let state = self.view()?;
        if state.outbox.is_empty() {
            return Ok(0);
        }
        let (relay, files) = (Relay::new(&state.relay)?, self.files()?);
        let mut blocked: Vec<Address> = vec![];
        let mut failure = None;
        let mut total = 0;
        // Saved in batches, so that the progress of a large file is visible.
        'all: for batch in state.outbox.chunks(16) {
            let mut left: BTreeMap<&str, Vec<Address>> = BTreeMap::new();
            let mut offline = false;
            for o in batch {
                let (stuck, to): (Vec<_>, Vec<_>) = o.to.iter().cloned().partition(|a| blocked.contains(a));
                if offline || to.is_empty() {
                    left.insert(&o.id, o.to.clone());
                    continue;
                }
                let body = if o.body.is_empty() { files.get_raw(&o.id) } else { Ok(o.body.clone()) };
                // An envelope whose file is gone can never be sent.
                let Ok(body) = body else { continue };
                let failed = match relay.send(&to, &o.id, &body) {
                    Ok(f) => {
                        if !f.is_empty() {
                            failure.get_or_insert(Error::Relay {
                                status: 507,
                                message: "a mailbox is full or gone".into(),
                            });
                        }
                        f
                    }
                    Err(e) => {
                        let lost = matches!(e, Error::Network(_) | Error::Intercepted(_));
                        offline |= lost || matches!(e, Error::Relay { status: 429 | 500.., .. });
                        failure.get_or_insert(e);
                        to
                    }
                };
                if failed.is_empty() && stuck.is_empty() {
                    total += 1;
                } else {
                    blocked.extend(failed.iter().cloned());
                    left.insert(&o.id, [stuck, failed].concat());
                }
            }
            let ids: Vec<&str> = batch.iter().map(|o| o.id.as_str()).collect();
            if ids.iter().any(|i| left.get(i).is_none_or(|l| Some(l) != of(batch, i))) {
                self.change(|s, _| {
                    s.outbox.retain_mut(|o| match (ids.contains(&o.id.as_str()), left.get(o.id.as_str())) {
                        (false, _) => true,
                        (true, None) => false,
                        (true, Some(to)) => {
                            o.to.clone_from(to);
                            true
                        }
                    });
                    for m in s.messages.iter_mut().filter(|m| m.delivery == Delivery::Queued) {
                        let envelope = if m.envelope.is_empty() { &m.id } else { &m.envelope };
                        if ids.contains(&envelope.as_str()) && !left.contains_key(envelope.as_str()) {
                            m.delivery = Delivery::Sent;
                        }
                    }
                    Ok(())
                })?;
                ids.iter().filter(|i| !left.contains_key(*i)).for_each(|i| files.drop_raw(i));
            }
            if offline {
                break 'all;
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(total),
        }
    }

    // ---- groups --------------------------------------------------------------

    /// Makes a group. Only its maker can add and remove people.
    pub fn create_room(&self, name: &str, people: &[Address]) -> Result<String> {
        let name = tidy_name(name)?;
        let people = self.claim_all(people)?;
        self.change(|s, p| {
            let gid = [&b"room"[..], &random::<16>()?].concat();
            let config = create_config();
            let gid = GroupId::from_slice(&gid);
            let mut group =
                MlsGroup::new_with_group_id(p, &self.signer, &config, gid, self.credential()).map_err(mls)?;
            let packages =
                people.iter().map(|(a, raw)| checked_package(p, raw, a)).collect::<Result<Vec<_>>>()?;
            let (_, welcome, _) = group.add_members(p, &self.signer, &packages).map_err(mls)?;
            group.merge_pending_commit(p).map_err(mls)?;
            let to = self.others(&group)?;
            self.queue(s, to, &welcome, None)?;
            let id = B64.encode(group.group_id().as_slice());
            let chat = format!("{ROOM}{id}");
            s.groups.push(room_group(&id, false, &group));
            s.rooms.push(Room {
                id,
                name: name.clone(),
                admin: self.address.clone(),
                status: Status::Accepted,
                left: false,
            });
            note(s, &chat, &self.address, Note::GroupMade, false)?;
            self.seal(s, p, &chat, &Payload::Room { name }, None)?;
            self.greet(s, p, &chat)?;
            Ok(chat)
        })
    }

    fn claim_all(&self, people: &[Address]) -> Result<Vec<(Address, Vec<u8>)>> {
        let mut people = people.to_vec();
        people.sort();
        people.dedup();
        people.retain(|a| *a != self.address);
        if people.is_empty() || people.len() > MAX_ROOM {
            return Err(Error::RoomSize(MAX_ROOM));
        }
        let relay = self.relay()?;
        people.into_iter().map(|a| relay.claim(&a).map(|raw| (a, raw))).collect()
    }

    /// The group behind a chat id, if we made it.
    fn own_room(&self, s: &State, chat: &str) -> Result<Room> {
        let r = chat.strip_prefix(ROOM).and_then(|id| s.room(id)).ok_or(Error::UnknownChat)?;
        match (r.left, r.admin == self.address) {
            (true, _) => Err(Error::Left),
            (_, false) => Err(Error::NotAdmin),
            _ => Ok(r.clone()),
        }
    }

    pub fn add_to_room(&self, chat: &str, people: &[Address]) -> Result<()> {
        let room = self.own_room(&self.view()?, chat)?;
        let people = self.claim_all(people)?;
        self.change(|s, p| {
            let mut group = load_group(p, &room.id)?;
            let before = members_of(&group)?;
            let new: Vec<_> = people.iter().filter(|(a, _)| !before.contains(a)).collect();
            if new.is_empty() || before.len() + new.len() > MAX_ROOM + 1 {
                return Err(Error::RoomSize(MAX_ROOM));
            }
            let packages =
                new.iter().map(|(a, raw)| checked_package(p, raw, a)).collect::<Result<Vec<_>>>()?;
            let to = self.others(&group)?;
            let (commit, welcome, _) = group.add_members(p, &self.signer, &packages).map_err(mls)?;
            group.merge_pending_commit(p).map_err(mls)?;
            self.queue(s, to, &commit, None)?;
            self.queue(s, new.iter().map(|(a, _)| a.clone()).collect(), &welcome, None)?;
            settle(s, &room.id);
            for (a, _) in new {
                note(s, chat, &self.address, Note::Added { who: a.clone() }, false)?;
            }
            // The newcomers do not know the name yet.
            self.seal(s, p, chat, &Payload::Room { name: room.name.clone() }, None)?;
            self.greet(s, p, chat)
        })
    }

    pub fn remove_from_room(&self, chat: &str, who: &Address) -> Result<()> {
        self.change(|s, p| {
            self.own_room(s, chat)?;
            if *who == self.address {
                return Err(Error::NotAdmin);
            }
            self.expel(s, p, chat, who)?;
            note(s, chat, &self.address, Note::Removed { who: who.clone() }, false)
        })
    }

    fn expel(&self, s: &mut State, p: &OpenMlsRustCrypto, chat: &str, who: &Address) -> Result<()> {
        let id = group_of(s, chat)?;
        let mut group = load_group(p, &id)?;
        let leaf = group
            .members()
            .find(|m| Address::from_public_key(&m.signature_key) == *who)
            .map(|m| m.index)
            .ok_or_else(|| Error::UnknownContact(who.to_string()))?;
        let to = self.others(&group)?;
        let (commit, _, _) = group.remove_members(p, &self.signer, &[leaf]).map_err(mls)?;
        group.merge_pending_commit(p).map_err(mls)?;
        self.queue(s, to, &commit, None)?;
        settle(s, &id);
        Ok(())
    }

    pub fn rename_room(&self, chat: &str, name: &str) -> Result<()> {
        let name = tidy_name(name)?;
        self.change(|s, p| {
            let room = self.own_room(s, chat)?;
            self.seal(s, p, chat, &Payload::Room { name: name.clone() }, None)?;
            if let Some(r) = s.room_mut(&room.id) {
                r.name.clone_from(&name);
            }
            note(s, chat, &self.address, Note::Renamed { name }, false)
        })
    }

    /// Leaves a group. If we made it, it is closed for everybody.
    pub fn leave_room(&self, chat: &str) -> Result<()> {
        self.change(|s, p| {
            group_of(s, chat)?;
            let admin = self.own_room(s, chat).is_ok();
            self.seal(s, p, chat, if admin { &Payload::Close } else { &Payload::Leave }, None)?;
            let id = chat.trim_start_matches(ROOM).to_string();
            s.room_mut(&id).ok_or(Error::UnknownChat)?.left = true;
            let me = self.address.clone();
            note(s, chat, &me, if admin { Note::Closed } else { Note::Left { who: me.clone() } }, false)
        })
    }

    // ---- receiving -----------------------------------------------------------

    /// Fetches and decrypts one batch of what is waiting; call it until it returns nothing.
    ///
    /// `wait` asks the relay to hold the request open for that many seconds if there is
    /// nothing; relays may ignore it.
    pub fn receive(&self, wait: u32) -> Result<Vec<Event>> {
        if self.view()?.last_resort_at == 0 {
            // Before waiting: until our keys are there, nobody can write to us.
            self.register()?;
        }
        self.greet_after_restore();
        let relay = self.relay()?;
        let polled = relay.poll(&self.signer, wait)?;
        let mut events = vec![];
        if !polled.messages.is_empty() {
            events = self.change(|s, p| {
                let time = now();
                s.seen.retain(|_, t| time.saturating_sub(*t) < SEEN_AGE);
                let mut queue = VecDeque::new();
                for m in &polled.messages {
                    if s.seen.insert(m.id.clone(), time).is_none() {
                        queue.push_back(Stashed { id: m.id.clone(), body: m.body.clone(), time });
                    }
                }
                self.open_all(s, p, queue)
            })?;
            // Only now that everything is on disk may the relay forget it. If this
            // fails, the messages come again and are skipped as already seen.
            let ids: Vec<String> = polled.messages.into_iter().map(|m| m.id).collect();
            let _ = relay.ack(&self.signer, &ids);
            let _ = self.flush(); // receipts
        }
        // Not worth losing the messages above for; the next call tries again.
        let _ = self.stock_keys(polled.keys_left);
        Ok(events)
    }

    fn greet_after_restore(&self) {
        let Ok(s) = self.view() else { return };
        for a in s.greet {
            match self.restart_chat(&a) {
                Err(Error::NotRegistered) => {
                    let _ = self.change(|s, _| {
                        s.greet.retain(|g| *g != a);
                        Ok(())
                    });
                }
                Err(_) => return, // offline, try again next time
                Ok(()) => {}
            }
        }
    }

    fn open_all(
        &self,
        s: &mut State,
        p: &OpenMlsRustCrypto,
        mut queue: VecDeque<Stashed>,
    ) -> Result<Vec<Event>> {
        let mut events = vec![];
        let mut arrived: BTreeMap<String, Vec<String>> = BTreeMap::new();
        while let Some(m) = queue.pop_front() {
            let epochs = |s: &State| -> u64 {
                s.groups
                    .iter()
                    .filter_map(|g| load_group(p, &g.id).ok())
                    .map(|g| g.epoch().as_u64() + 1)
                    .sum()
            };
            let before = (s.groups.len(), if s.stash.is_empty() { 0 } else { epochs(s) });
            match self.open_envelope(s, p, &m) {
                Ok(Opened::Events(e)) => {
                    for e in &e {
                        if let Event::Message(m) = e
                            && m.delivery == Delivery::Received
                            && m.note.is_none()
                        {
                            arrived.entry(m.chat.clone()).or_default().push(m.id.clone());
                        }
                    }
                    events.extend(e);
                }
                Ok(Opened::Later) => {
                    s.stash.retain(|x| m.time.saturating_sub(x.time) < STASH_AGE);
                    if s.stash.len() < MAX_STASH {
                        s.stash.push(m);
                    }
                    continue;
                }
                Err(e) => events.push(Event::Unreadable(e.to_string())),
            }
            // New keys may open what had to wait.
            if !s.stash.is_empty() && before != (s.groups.len(), epochs(s)) {
                for x in std::mem::take(&mut s.stash).into_iter().rev() {
                    queue.push_front(x);
                }
            }
        }
        for (chat, ids) in arrived {
            let known = chat.parse::<Address>().is_ok_and(|a| s.status(&a) == Some(Status::Accepted));
            if known && group_of(s, &chat).is_ok() {
                self.seal(s, p, &chat, &Payload::Receipt { ids, read: false }, None)?;
            }
        }
        Ok(events)
    }

    fn open_envelope(&self, s: &mut State, p: &OpenMlsRustCrypto, m: &Stashed) -> Result<Opened> {
        let raw = B64.decode(&m.body).map_err(|_| data("not base64"))?;
        let pm = match MlsMessageIn::tls_deserialize_exact(&raw).map_err(mls)?.extract() {
            MlsMessageBodyIn::Welcome(w) => return self.join(s, p, w).map(Opened::Events),
            MlsMessageBodyIn::PrivateMessage(pm) => pm,
            _ => return Err(data("an unexpected kind of message")),
        };
        let id = B64.encode(pm.group_id().as_slice());
        let Some(g) = s.groups.iter().find(|g| g.id == id) else { return Ok(Opened::Later) };
        let peer = g.peer.clone();
        let mut group = load_group(p, &id)?;
        if !group.is_active() {
            return Ok(Opened::Events(vec![])); // we were removed
        }
        if pm.epoch() > group.epoch() {
            return Ok(Opened::Later);
        }
        let processed = group.process_message(p, pm).map_err(mls)?;
        let Sender::Member(leaf) = *processed.sender() else {
            return Err(data("a message from somebody who is not in the chat"));
        };
        let from = checked_address(processed.credential(), &key_of(&group, leaf, &processed)?)?;
        if from == self.address {
            return Err(data("a message that claims to be from ourselves"));
        }
        let chat = match &peer {
            Some(a) if *a != from => return Err(data("a message from somebody else in a chat of two")),
            Some(a) => a.to_string(),
            None => format!("{ROOM}{id}"),
        };
        s.received.insert(chat.clone(), Wire::of(&m.body));
        if let Some(g) = s.groups.iter_mut().find(|g| g.id == id) {
            g.heard = true;
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let plain = Zeroizing::new(app.into_bytes());
                let payload = serde_json::from_slice(&plain).map_err(data)?;
                self.take(s, p, &chat, from, &m.id, payload).map(Opened::Events)
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                self.take_commit(s, p, &chat, &id, group, leaf, from, *staged).map(Opened::Events)
            }
            _ => Err(data("a proposal, which berid does not use")),
        }
    }

    /// A change of the keys or the members. Only accepted from whoever may make it now.
    #[expect(clippy::too_many_arguments)]
    fn take_commit(
        &self,
        s: &mut State,
        p: &OpenMlsRustCrypto,
        chat: &str,
        id: &str,
        mut group: MlsGroup,
        leaf: LeafNodeIndex,
        from: Address,
        staged: StagedCommit,
    ) -> Result<Vec<Event>> {
        let kinds = staged.queued_proposals().count();
        let mut added = vec![];
        for a in staged.add_proposals() {
            let node = a.add_proposal().key_package().leaf_node();
            added.push(checked_address(node.credential(), node.signature_key().as_slice())?);
        }
        let mut removed = vec![];
        for r in staged.remove_proposals() {
            let m = group.member_at(r.remove_proposal().removed()).ok_or_else(|| data("no such member"))?;
            removed.push(Address::from_public_key(&m.signature_key));
        }
        if let Some(node) = staged.update_path_leaf_node()
            && checked_address(node.credential(), node.signature_key().as_slice())? != from
        {
            return Err(Error::KeyMismatch);
        }
        let room = s.room(id).cloned();
        let allowed = match &room {
            Some(r) => r.admin == from && kinds == added.len() + removed.len(),
            None => kinds == 0 && turn(&group, leaf),
        };
        if !allowed {
            return Err(data("a change of the chat by somebody who may not make it"));
        }
        group.merge_staged_commit(p, staged).map_err(mls)?;
        settle(s, id);
        for who in added {
            note(s, chat, &from, Note::Added { who }, true)?;
        }
        for who in removed {
            if who == self.address
                && let Some(r) = s.room_mut(id)
            {
                r.left = true;
            }
            note(s, chat, &from, Note::Removed { who }, true)?;
        }
        Ok(vec![Event::Changed(chat.into())])
    }

    /// One decrypted message from somebody else.
    fn take(
        &self,
        s: &mut State,
        p: &OpenMlsRustCrypto,
        chat: &str,
        from: Address,
        envelope: &str,
        payload: Payload,
    ) -> Result<Vec<Event>> {
        let room = chat.strip_prefix(ROOM).and_then(|id| s.room(id)).cloned();
        let status = match &room {
            Some(r) if s.status(&from) == Some(Status::Blocked) || r.left => {
                // Housekeeping of the group goes on, their words are not shown.
                if matches!(payload, Payload::Leave | Payload::Close | Payload::Room { .. }) {
                    r.status
                } else {
                    Status::Blocked
                }
            }
            Some(r) => r.status,
            None => s.contact_mut(&from, Status::Request).status,
        };
        if status == Status::Blocked {
            return Ok(vec![]);
        }
        let changed = || Ok(vec![Event::Changed(chat.to_string())]);
        let blank = |id: String, text: String, time: u64, reply: Option<String>, file| Message {
            id,
            chat: chat.into(),
            from: Some(from.clone()),
            text,
            time,
            delivery: Delivery::Received,
            reply,
            file,
            note: None,
            reactions: BTreeMap::new(),
            deleted: false,
            unread: true,
            envelope: String::new(),
        };
        match payload {
            Payload::Text { text, time, id, reply } => {
                let id = id.filter(|i| is_id(i)).unwrap_or_else(|| envelope.into());
                add(s, blank(id, text, time, reply, None))
            }
            Payload::File { id, name, size, sha256, parts, time, text, reply, .. } => {
                let size_ok = size > 0
                    && size <= MAX_FILE as u64
                    && u64::from(parts) == size.div_ceil(PART as u64)
                    && is_id(&id);
                if !size_ok {
                    return Err(data(format!("{from} sent a file that is too large")));
                }
                let (local, key) = Files::new_name()?;
                let file = FileInfo {
                    name: safe_name(&name),
                    size,
                    mime: "application/octet-stream".into(),
                    ready: false,
                    sha256,
                    parts,
                    local,
                    key,
                    // Strangers cannot fill the disk: their files are not collected.
                    missing: if status == Status::Accepted { (0..parts).collect() } else { vec![] },
                };
                add(s, blank(id, text, time, reply, Some(file)))
            }
            Payload::Part { id, n, data: part } => {
                let files = self.files()?;
                let me = Some(&from);
                let Some(m) = s.message_mut(chat, &id).filter(|m| m.from.as_ref() == me) else {
                    return Ok(vec![]);
                };
                let Some(f) = m.file.as_mut() else { return Ok(vec![]) };
                let Some(at) = f.missing.iter().position(|x| *x == n) else { return Ok(vec![]) };
                let part = B64.decode(part).map_err(data)?;
                let last = n + 1 == f.parts;
                let expected = if last { f.size as usize - PART * n as usize } else { PART };
                if part.len() != expected {
                    return Err(data(format!("{from} sent a file with a part of the wrong size")));
                }
                files.put(&format!("{}.{n}", f.local), &f.key, &part)?;
                f.missing.remove(at);
                if f.missing.is_empty() {
                    let mut whole = Zeroizing::new(Vec::with_capacity(f.size as usize));
                    for n in 0..f.parts {
                        whole.extend_from_slice(&files.get(&format!("{}.{n}", f.local), &f.key)?);
                    }
                    if crate::verify::sha256_hex(&whole) != f.sha256 {
                        return Err(data(format!("{from} sent a file that is not what was announced")));
                    }
                    files.put(&f.local, &f.key, &whole)?;
                    f.mime = kind_of(&whole).into();
                    f.ready = true;
                    (0..f.parts).for_each(|n| files.remove(&format!("{}.{n}", f.local)));
                }
                changed()
            }
            Payload::Receipt { ids, read } => {
                let to = if read { Delivery::Read } else { Delivery::Delivered };
                let mine = |m: &&mut Message| m.delivery < to && m.chat == chat && room.is_none();
                for m in s.messages.iter_mut().filter(mine) {
                    if ids.contains(&m.id) {
                        m.delivery = to;
                    }
                }
                changed()
            }
            Payload::React { id, emoji } => {
                if let Some(m) = s.message_mut(chat, &id) {
                    set_reaction(m, &from, &tidy_emoji(&emoji));
                }
                changed()
            }
            Payload::Delete { id } => {
                let files = self.files()?;
                if let Some(m) = s.message_mut(chat, &id).filter(|m| m.from.as_ref() == Some(&from)) {
                    erase(&files, m);
                }
                changed()
            }
            Payload::Hello { name } => {
                if let Some(name) = name.and_then(|n| tidy_name(&n).ok()) {
                    match room {
                        None => s.contact_mut(&from, Status::Request).says = Some(name),
                        Some(_) => drop(s.names.insert(from.clone(), name)),
                    }
                }
                changed()
            }
            Payload::Room { name } => {
                let Some(r) = room.filter(|r| r.admin == from) else {
                    return Err(data("a group name from somebody who did not make the group"));
                };
                let name = tidy_name(&name)?;
                if r.name != name {
                    if !r.name.is_empty() {
                        note(s, chat, &from, Note::Renamed { name: name.clone() }, true)?;
                    }
                    if let Some(r) = s.room_mut(&r.id) {
                        r.name = name;
                    }
                }
                changed()
            }
            Payload::Leave => {
                let Some(r) = room else { return Ok(vec![]) };
                note(s, chat, &from, Note::Left { who: from.clone() }, true)?;
                if r.admin == self.address && !r.left {
                    // They may be gone already if they left twice.
                    let _ = self.expel(s, p, chat, &from);
                }
                changed()
            }
            Payload::Close => {
                let Some(r) = room.filter(|r| r.admin == from) else { return Ok(vec![]) };
                if let Some(r) = s.room_mut(&r.id) {
                    r.left = true;
                }
                note(s, chat, &from, Note::Closed, true)?;
                changed()
            }
            Payload::Unknown => Err(data(format!("{from} sent something that needs a newer berid"))),
        }
    }

    /// Accepts an invitation to a chat of two or to a group.
    fn join(&self, s: &mut State, p: &OpenMlsRustCrypto, welcome: Welcome) -> Result<Vec<Event>> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .padding_size(256)
            .max_past_epochs(PAST_EPOCHS)
            .sender_ratchet_configuration(ratchet())
            .build();
        // Nothing is replaced before the checks below: that only happens in `rejoin`.
        let staged = StagedWelcome::build_from_welcome(p, &config, welcome)
            .map_err(mls)?
            .replace_old_group()
            .build()
            .map_err(mls)?;
        let members = staged
            .members()
            .map(|m| checked_address(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        let sender = staged.welcome_sender().map_err(mls)?;
        let from = checked_address(sender.credential(), sender.signature_key().as_slice())?;
        let gid = staged.group_context().group_id().as_slice().to_vec();
        let is_room = gid.starts_with(b"room") && gid.len() == 20;
        let fits = if is_room { members.len() <= MAX_ROOM + 1 } else { members.len() == 2 };
        if !fits || from == self.address || !members.contains(&self.address) {
            return Err(data("an invitation that makes no sense"));
        }
        let id = B64.encode(&gid);
        if s.groups.iter().any(|g| g.id == id) {
            return self.rejoin(s, p, staged, &id, &from);
        }
        if s.status(&from) == Some(Status::Blocked) {
            return Ok(vec![]);
        }
        let group = staged.into_group(p).map_err(mls)?;
        if is_room {
            // Somebody we accepted may invite us; anybody else has to ask first.
            let status = match s.status(&from) {
                Some(Status::Accepted) => Status::Accepted,
                _ => Status::Request,
            };
            let chat = format!("{ROOM}{id}");
            s.groups.push(room_group(&id, true, &group));
            s.rooms.retain(|r| r.id != id);
            s.rooms.push(Room { id, name: String::new(), admin: from.clone(), status, left: false });
            note(s, &chat, &from, Note::Added { who: self.address.clone() }, true)?;
            if status == Status::Accepted {
                self.greet(s, p, &chat)?;
            }
            return Ok(vec![Event::Changed(chat)]);
        }
        // A second invitation from somebody we already talked to means that they lost
        // their keys. If we only wrote to them so far, both of us started at once.
        let mut restarted = false;
        for g in s.groups.iter_mut().filter(|g| g.peer.as_ref() == Some(&from) && !g.retired) {
            if g.joined || g.heard {
                g.retired = true;
                restarted = true;
            }
        }
        s.groups.push(GroupRef {
            id,
            peer: Some(from.clone()),
            joined: true,
            heard: true,
            retired: false,
            code: code_of(&group),
            refreshed: now(),
            sent: 0,
        });
        let status = s.contact_mut(&from, Status::Request).status;
        let chat = from.to_string();
        if restarted {
            note(s, &chat, &from, Note::Restarted, true)?;
        }
        // If we wrote first as well, they know our name already.
        let first = s.groups.iter().filter(|g| g.peer.as_ref() == Some(&from)).count() == 1;
        if status == Status::Accepted && (first || restarted) {
            self.greet(s, p, &chat)?;
        }
        Ok(vec![Event::Changed(chat)])
    }

    /// Back in a group we were in before.
    fn rejoin(
        &self,
        s: &mut State,
        p: &OpenMlsRustCrypto,
        staged: StagedWelcome,
        id: &str,
        from: &Address,
    ) -> Result<Vec<Event>> {
        let mut old = load_group(p, id)?;
        let back = s.room(id).is_some_and(|r| r.left && r.admin == *from) && !old.is_active();
        if !back {
            return Err(data("an invitation to a chat that already exists"));
        }
        old.delete(p.storage()).map_err(mls)?;
        let group = staged.into_group(p).map_err(mls)?;
        s.groups.retain(|g| g.id != id);
        s.groups.push(room_group(id, true, &group));
        if let Some(r) = s.room_mut(id) {
            r.left = false;
        }
        let chat = format!("{ROOM}{id}");
        note(s, &chat, from, Note::Added { who: self.address.clone() }, true)?;
        Ok(vec![Event::Changed(chat)])
    }
}

// ---- small things ------------------------------------------------------------

impl Wire {
    fn of(body: &str) -> Self {
        let raw = B64.decode(body).unwrap_or_default();
        Wire {
            time: now(),
            bytes: raw.len(),
            sha256: crate::verify::sha256_hex(&raw),
            head: body.chars().take(96).collect(),
        }
    }
}

fn of<'a>(batch: &'a [Outgoing], id: &str) -> Option<&'a Vec<Address>> {
    batch.iter().find(|o| o.id == id).map(|o| &o.to)
}

fn add(s: &mut State, m: Message) -> Result<Vec<Event>> {
    // An id that exists already is a repetition, or somebody trying to replace a message.
    if s.messages.iter().any(|x| x.id == m.id && x.chat == m.chat) {
        return Ok(vec![]);
    }
    s.messages.push(m.clone());
    Ok(vec![Event::Message(Box::new(m))])
}

fn note(s: &mut State, chat: &str, from: &Address, note: Note, received: bool) -> Result<()> {
    s.messages.push(Message {
        id: new_id()?,
        chat: chat.into(),
        from: Some(from.clone()),
        text: String::new(),
        time: now(),
        delivery: if received { Delivery::Received } else { Delivery::Sent },
        reply: None,
        file: None,
        note: Some(note),
        reactions: BTreeMap::new(),
        deleted: false,
        unread: false,
        envelope: String::new(),
    });
    Ok(())
}

fn drop_file(files: &Files, m: &Message) {
    if let Some(f) = &m.file {
        files.remove(&f.local);
        (0..f.parts).for_each(|n| files.remove(&format!("{}.{n}", f.local)));
    }
}

fn erase(files: &Files, m: &mut Message) {
    drop_file(files, m);
    m.text.clear();
    m.file = None;
    m.reply = None;
    m.reactions.clear();
    m.deleted = true;
    m.unread = false;
}

fn set_reaction(m: &mut Message, who: &Address, emoji: &str) {
    if emoji.is_empty() || m.deleted {
        m.reactions.remove(who);
    } else {
        m.reactions.insert(who.clone(), emoji.into());
    }
}

fn tidy_emoji(e: &str) -> String {
    let e: String = e.trim().chars().filter(|c| !c.is_control() && !c.is_ascii_graphic()).collect();
    if e.chars().count() <= 10 { e } else { String::new() }
}

/// A name for a contact, a group or ourselves. It must not look like an address.
fn tidy_name(name: &str) -> Result<String> {
    let odd = |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let name = name.trim();
    let ok = (1..=40).contains(&name.chars().count()) && !name.chars().any(odd);
    if !ok || name.parse::<Address>().is_ok() || name.starts_with(ROOM) {
        return Err(Error::BadName);
    }
    Ok(name.into())
}

fn new_id() -> Result<String> {
    Ok(B64.encode(random::<16>()?))
}

fn is_id(s: &str) -> bool {
    s.len() == 22 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn same_name(c: &Contact, name: &str) -> bool {
    c.name.as_ref().is_some_and(|n| n.to_lowercase() == name.to_lowercase())
}

/// The group that messages for this chat go into.
fn group_of(s: &State, chat: &str) -> Result<String> {
    if let Some(id) = chat.strip_prefix(ROOM) {
        let r = s.room(id).ok_or(Error::UnknownChat)?;
        return if r.left { Err(Error::Left) } else { Ok(id.into()) };
    }
    s.active_group(&chat.parse()?).ok_or(Error::UnknownChat)
}

fn room_group(id: &str, joined: bool, group: &MlsGroup) -> GroupRef {
    GroupRef {
        id: id.into(),
        peer: None,
        joined,
        heard: joined,
        retired: false,
        code: code_of(group),
        refreshed: now(),
        sent: 0,
    }
}

/// Whose turn it is to change the keys of a chat of two.
fn turn(group: &MlsGroup, leaf: LeafNodeIndex) -> bool {
    u64::from(leaf.u32()) == group.epoch().as_u64() % 2
}

/// The keys were just replaced.
fn settle(s: &mut State, id: &str) {
    if let Some(g) = s.groups.iter_mut().find(|g| g.id == id) {
        g.refreshed = now();
        g.sent = 0;
    }
}

fn code_of(group: &MlsGroup) -> String {
    crate::verify::spoken_code(group.epoch_authenticator().as_slice())
}

fn members_of(group: &MlsGroup) -> Result<Vec<Address>> {
    group.members().map(|m| checked_address(&m.credential, &m.signature_key)).collect()
}

/// The key of the member who sent this. Somebody removed since is still known by the
/// address in the credential that the message was checked against.
fn key_of(group: &MlsGroup, leaf: LeafNodeIndex, m: &ProcessedMessage) -> Result<Vec<u8>> {
    group
        .members()
        .find(|x| x.index == leaf && x.credential == *m.credential())
        .map(|x| x.signature_key)
        .ok_or_else(|| data("a late message from somebody who is no longer in the chat"))
}

fn load_provider(state: &mut State) -> Result<OpenMlsRustCrypto> {
    let provider = OpenMlsRustCrypto::default();
    {
        let mut values = provider.storage().values.write().map_err(|_| data("lock poisoned"))?;
        for (k, v) in state.mls.drain(..) {
            values.insert(B64.decode(k).map_err(data)?, B64.decode(v).map_err(data)?);
        }
    }
    Ok(provider)
}

fn load_group(p: &OpenMlsRustCrypto, id: &str) -> Result<MlsGroup> {
    let id = GroupId::from_slice(&B64.decode(id).map_err(data)?);
    MlsGroup::load(p.storage(), &id).map_err(mls)?.ok_or_else(|| data("chat state is missing"))
}

/// The address inside a credential must be the hash of the key next to it.
fn checked_address(credential: &Credential, key: &[u8]) -> Result<Address> {
    let address = Address::from_public_key(key);
    let claimed = BasicCredential::try_from(credential.clone()).map_err(mls)?;
    if claimed.identity() != address.as_str().as_bytes() {
        return Err(Error::KeyMismatch);
    }
    Ok(address)
}

/// A key from the relay, accepted only if it belongs to the address we asked for.
fn checked_package(p: &OpenMlsRustCrypto, raw: &[u8], of: &Address) -> Result<KeyPackage> {
    let package = KeyPackageIn::tls_deserialize_exact(raw)
        .map_err(mls)?
        .validate(p.crypto(), ProtocolVersion::Mls10)
        .map_err(mls)?;
    let leaf = package.leaf_node();
    if checked_address(leaf.credential(), leaf.signature_key().as_slice())? != *of {
        return Err(Error::KeyMismatch);
    }
    if package.ciphersuite() != SUITE {
        return Err(mls("the other side uses an unknown cipher suite"));
    }
    Ok(package)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .padding_size(256)
        .max_past_epochs(PAST_EPOCHS)
        .sender_ratchet_configuration(ratchet())
        .build()
}

/// Tolerates messages that arrive out of order or were lost on the way.
fn ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(200, 2000)
}
