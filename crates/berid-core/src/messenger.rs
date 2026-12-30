use std::{collections::BTreeMap, path::Path};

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
    relay::{Incoming, Relay, RelayInfo, now, parse_relay},
    vault::{Vault, random},
};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// Longest text of one message, in bytes.
pub const MAX_TEXT: usize = 16 * 1024;

const KEY_STOCK: u32 = 50;
const KEY_LOW: u32 = 15;
const DAY: u64 = 86_400;
const LAST_RESORT_AGE: u64 = 30 * DAY;
/// Relays keep messages for 30 days, so an id cannot come back after this.
const SEEN_AGE: u64 = 35 * DAY;
/// Both sides may open a chat at the same moment, which gives two groups.
/// More than a few with the same person is somebody misbehaving.
const MAX_GROUPS_PER_PEER: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub address: Address,
    /// `None` for somebody who wrote first and was not added yet.
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    /// Written here, not on the relay yet.
    Queued,
    /// Accepted by the relay.
    Sent,
    /// Written by the other side.
    Received,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub peer: Address,
    pub text: String,
    /// Seconds since 1970, as claimed by the sender.
    pub time: u64,
    pub delivery: Delivery,
}

/// What really travelled over the network for one message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Wire {
    pub time: u64,
    pub bytes: usize,
    pub sha256: String,
    /// The first bytes, base64url, exactly as the relay got them.
    pub head: String,
}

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

/// The facts about the encryption of one chat, read from its live key state.
#[derive(Clone, Debug, Serialize)]
pub struct ChatProof {
    pub me: Address,
    pub peer: Address,
    /// Everybody who holds keys of this chat. Always exactly `me` and `peer`.
    pub members: Vec<Address>,
    pub cipher_suite: String,
    pub epoch: u64,
    /// Derived from the keys of the chat. Both sides see the same code; if they do
    /// not, they are not in the same chat and somebody may be in between.
    pub code: String,
    pub last_sent: Option<Wire>,
    pub last_received: Option<Wire>,
}

#[derive(Clone, Debug)]
pub enum Event {
    Message(Message),
    /// Something arrived that could not be read. It is dropped, with the reason.
    Unreadable(String),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Payload {
    Text {
        text: String,
        time: u64,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Serialize, Deserialize)]
struct Outgoing {
    id: String,
    to: Address,
    body: String,
}

#[derive(Serialize, Deserialize)]
struct GroupRef {
    id: String,
    peer: Address,
}

#[derive(Serialize, Deserialize)]
struct State {
    relay: String,
    signer: SignatureKeyPair,
    mls: Vec<(String, String)>,
    groups: Vec<GroupRef>,
    contacts: Vec<Contact>,
    messages: Vec<Message>,
    outbox: Vec<Outgoing>,
    seen: BTreeMap<String, u64>,
    last_resort_at: u64,
    #[serde(default)]
    sent: BTreeMap<Address, Wire>,
    #[serde(default)]
    received: BTreeMap<Address, Wire>,
}

/// One identity on this device, with its contacts and chats.
pub struct Messenger {
    vault: Vault,
    address: Address,
    signer: SignatureKeyPair,
}

impl Messenger {
    pub fn exists(dir: &Path) -> bool {
        Vault::exists(dir)
    }

    /// Makes a new identity. It works offline; call [`register`](Self::register) next.
    pub fn create(dir: &Path, passphrase: &str, relay: &str) -> Result<Self> {
        if Vault::exists(dir) {
            return Err(Error::IdentityExists);
        }
        let relay = parse_relay(relay)?.to_string();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(mls)?;
        let vault = Vault::create(dir, passphrase)?;
        let _guard = vault.lock()?;
        if Vault::exists(dir) {
            return Err(Error::IdentityExists);
        }
        let state = State {
            relay,
            signer,
            mls: vec![],
            groups: vec![],
            contacts: vec![],
            messages: vec![],
            outbox: vec![],
            seen: BTreeMap::new(),
            last_resort_at: 0,
            sent: BTreeMap::new(),
            received: BTreeMap::new(),
        };
        vault.write(&Zeroizing::new(serde_json::to_vec(&state).map_err(data)?))?;
        drop(_guard);
        Self::with(vault)
    }

    pub fn open(dir: &Path, passphrase: &str) -> Result<Self> {
        Self::with(Vault::open(dir, passphrase)?)
    }

    fn with(vault: Vault) -> Result<Self> {
        let state: State = serde_json::from_slice(&vault.read()?).map_err(data)?;
        Ok(Messenger {
            vault,
            address: Address::from_public_key(state.signer.public()),
            signer: state.signer,
        })
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    // ---- state ---------------------------------------------------------------

    fn view(&self) -> Result<State> {
        serde_json::from_slice(&self.vault.read()?).map_err(data)
    }

    /// Runs `f` on the current state under the file lock. The result is written
    /// only if `f` succeeds.
    fn change<T>(&self, f: impl FnOnce(&mut State, &OpenMlsRustCrypto) -> Result<T>) -> Result<T> {
        let _guard = self.vault.lock()?;
        let mut state = self.view()?;
        let provider = load_provider(&mut state)?;
        let out = f(&mut state, &provider)?;
        {
            let values = provider.storage().values.read().map_err(|_| data("lock poisoned"))?;
            state.mls = values.iter().map(|(k, v)| (B64.encode(k), B64.encode(v))).collect();
        }
        let plain = Zeroizing::new(serde_json::to_vec(&state).map_err(data)?);
        self.vault.write(&plain)?;
        Ok(out)
    }

    fn relay(&self) -> Result<Relay> {
        Relay::new(&self.view()?.relay)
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

    // ---- contacts ------------------------------------------------------------

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        Ok(self.view()?.contacts)
    }

    /// Adds a contact, or gives an existing address a new name.
    pub fn add_contact(&self, name: &str, address: &Address) -> Result<()> {
        let name = name.trim();
        let ok = (1..=40).contains(&name.chars().count()) && !name.chars().any(char::is_control);
        if !ok || name.parse::<Address>().is_ok() {
            return Err(Error::BadName);
        }
        if *address == self.address {
            return Err(Error::SelfMessage);
        }
        self.change(|s, _| {
            let taken = |c: &Contact| c.address != *address && same_name(c, name);
            if s.contacts.iter().any(taken) {
                return Err(Error::NameTaken(name.into()));
            }
            match s.contacts.iter_mut().find(|c| c.address == *address) {
                Some(c) => c.name = Some(name.into()),
                None => s.contacts.push(Contact { address: address.clone(), name: Some(name.into()) }),
            }
            Ok(())
        })
    }

    /// Finds a contact by name, or takes a full address.
    pub fn resolve(&self, who: &str) -> Result<Address> {
        if let Some(c) = self.contacts()?.iter().find(|c| same_name(c, who.trim())) {
            return Ok(c.address.clone());
        }
        who.parse().map_err(|_| Error::UnknownContact(who.into()))
    }

    pub fn history(&self, peer: &Address) -> Result<Vec<Message>> {
        let mut m = self.view()?.messages;
        m.retain(|m| m.peer == *peer);
        Ok(m)
    }

    /// Reads the live key state of a chat and checks that nobody else is in it.
    /// `None` if there is no chat with this person yet.
    pub fn chat_proof(&self, peer: &Address) -> Result<Option<ChatProof>> {
        let mut s = self.view()?;
        let Some(id) = active_group(&s, peer) else { return Ok(None) };
        let provider = load_provider(&mut s)?;
        let group = load_group(&provider, &id)?;
        let members = group
            .members()
            .map(|m| checked_address(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        if members.len() != 2 || !members.contains(&self.address) || !members.contains(peer) {
            return Err(data("this chat has somebody in it who does not belong there"));
        }
        Ok(Some(ChatProof {
            me: self.address.clone(),
            peer: peer.clone(),
            members,
            cipher_suite: format!("{:?}", group.ciphersuite()),
            epoch: group.epoch().as_u64(),
            code: crate::verify::spoken_code(group.epoch_authenticator().as_slice()),
            last_sent: s.sent.remove(peer),
            last_received: s.received.remove(peer),
        }))
    }

    // ---- sending -------------------------------------------------------------

    /// Encrypts a message and puts it in the outbox. [`flush`](Self::flush) delivers it.
    ///
    /// The first message to somebody needs the relay, to fetch their key.
    pub fn send(&self, to: &Address, text: &str) -> Result<Message> {
        if text.trim().is_empty() || text.len() > MAX_TEXT {
            return Err(Error::MessageSize(MAX_TEXT));
        }
        if *to == self.address {
            return Err(Error::SelfMessage);
        }
        if active_group(&self.view()?, to).is_none() {
            let raw = self.relay()?.claim(&self.signer, to)?;
            self.change(|s, p| match active_group(s, to) {
                Some(_) => Ok(()), // they wrote to us in the meantime
                None => self.start_chat(s, p, to, &raw),
            })?;
        }
        self.change(|s, p| {
            let id = active_group(s, to).ok_or_else(|| data("chat is missing"))?;
            let mut group = load_group(p, &id)?;
            let time = now();
            let payload = serde_json::to_vec(&Payload::Text { text: text.into(), time }).map_err(data)?;
            let sealed = group.create_message(p, &self.signer, &payload).map_err(mls)?;
            let out = outgoing(to, &sealed)?;
            let message = Message {
                id: out.id.clone(),
                peer: to.clone(),
                text: text.into(),
                time,
                delivery: Delivery::Queued,
            };
            s.sent.insert(to.clone(), Wire::of(&out.body));
            s.outbox.push(out);
            s.messages.push(message.clone());
            Ok(message)
        })
    }

    fn start_chat(&self, s: &mut State, p: &OpenMlsRustCrypto, to: &Address, raw: &[u8]) -> Result<()> {
        let package = KeyPackageIn::tls_deserialize_exact(raw)
            .map_err(mls)?
            .validate(p.crypto(), ProtocolVersion::Mls10)
            .map_err(mls)?;
        let leaf = package.leaf_node();
        if checked_address(leaf.credential(), leaf.signature_key().as_slice())? != *to {
            return Err(Error::KeyMismatch);
        }
        if package.ciphersuite() != SUITE {
            return Err(mls("the other side uses an unknown cipher suite"));
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .use_ratchet_tree_extension(true)
            .padding_size(256)
            .sender_ratchet_configuration(ratchet())
            .build();
        let mut group = MlsGroup::new(p, &self.signer, &config, self.credential()).map_err(mls)?;
        let (_, welcome, _) = group.add_members(p, &self.signer, &[package]).map_err(mls)?;
        group.merge_pending_commit(p).map_err(mls)?;
        s.outbox.push(outgoing(to, &welcome)?);
        s.groups.push(GroupRef { id: B64.encode(group.group_id().as_slice()), peer: to.clone() });
        if !s.contacts.iter().any(|c| c.address == *to) {
            s.contacts.push(Contact { address: to.clone(), name: None });
        }
        Ok(())
    }

    /// Delivers the outbox, in order. Returns how many chat messages went out.
    ///
    /// If one person cannot be reached, the others still get theirs; the first
    /// error is returned at the end and the rest stays queued.
    pub fn flush(&self) -> Result<usize> {
        let state = self.view()?;
        if state.outbox.is_empty() {
            return Ok(0);
        }
        let relay = Relay::new(&state.relay)?;
        let (mut done, mut blocked, mut failure) = (vec![], vec![], None);
        for o in &state.outbox {
            if blocked.contains(&&o.to) {
                continue;
            }
            match relay.send(&self.signer, &o.to, &o.id, &o.body) {
                Ok(()) => done.push(o.id.clone()),
                Err(e) => {
                    let offline = matches!(e, Error::Network(_) | Error::Intercepted(_));
                    failure.get_or_insert(e);
                    blocked.push(&o.to);
                    if offline {
                        break;
                    }
                }
            }
        }
        let count = if done.is_empty() {
            0
        } else {
            self.change(|s, _| {
                s.outbox.retain(|o| !done.contains(&o.id));
                let mut n = 0;
                for m in s.messages.iter_mut().filter(|m| m.delivery == Delivery::Queued) {
                    if done.contains(&m.id) {
                        m.delivery = Delivery::Sent;
                        n += 1;
                    }
                }
                Ok(n)
            })?
        };
        match failure {
            Some(e) => Err(e),
            None => Ok(count),
        }
    }

    // ---- receiving -----------------------------------------------------------

    /// Fetches and decrypts one batch of what is waiting; call it until it returns nothing.
    ///
    /// `wait` asks the relay to hold the
    /// request open for that many seconds if there is nothing; relays may ignore it.
    pub fn receive(&self, wait: u32) -> Result<Vec<Event>> {
        let relay = self.relay()?;
        let polled = relay.poll(&self.signer, wait)?;
        let mut events = vec![];
        if !polled.messages.is_empty() {
            events = self.change(|s, p| {
                let time = now();
                s.seen.retain(|_, t| time.saturating_sub(*t) < SEEN_AGE);
                let mut events = vec![];
                for m in &polled.messages {
                    if s.seen.contains_key(&m.id) {
                        continue;
                    }
                    s.seen.insert(m.id.clone(), time);
                    match self.open_message(s, p, m) {
                        Ok(Some(message)) => {
                            s.received.insert(message.peer.clone(), Wire::of(&m.body));
                            s.messages.push(message.clone());
                            events.push(Event::Message(message));
                        }
                        Ok(None) => {}
                        Err(e) => events.push(Event::Unreadable(e.to_string())),
                    }
                }
                Ok(events)
            })?;
            // Only now that everything is on disk may the relay forget it. If this
            // fails, the messages come again and are skipped as already seen.
            let ids: Vec<String> = polled.messages.into_iter().map(|m| m.id).collect();
            let _ = relay.ack(&self.signer, &ids);
        }
        // Not worth losing the messages above for; the next call tries again.
        let _ = self.stock_keys(polled.keys_left);
        Ok(events)
    }

    fn open_message(&self, s: &mut State, p: &OpenMlsRustCrypto, m: &Incoming) -> Result<Option<Message>> {
        let raw = B64.decode(&m.body).map_err(|_| data("not base64"))?;
        match MlsMessageIn::tls_deserialize_exact(&raw).map_err(mls)?.extract() {
            MlsMessageBodyIn::Welcome(w) => self.join(s, p, w).map(|_| None),
            MlsMessageBodyIn::PrivateMessage(pm) => {
                let id = B64.encode(pm.group_id().as_slice());
                let peer = s
                    .groups
                    .iter()
                    .find(|g| g.id == id)
                    .map(|g| g.peer.clone())
                    .ok_or_else(|| data("a message for a chat that does not exist here"))?;
                let mut group = load_group(p, &id)?;
                let processed = group.process_message(p, pm).map_err(mls)?;
                let ProcessedMessageContent::ApplicationMessage(app) = processed.into_content() else {
                    return Err(data("a group change, which this version does not accept"));
                };
                match serde_json::from_slice(&app.into_bytes()).map_err(data)? {
                    Payload::Text { text, time } => {
                        Ok(Some(Message { id: m.id.clone(), peer, text, time, delivery: Delivery::Received }))
                    }
                    Payload::Unknown => Err(data(format!("{peer} sent something that needs a newer berid"))),
                }
            }
            _ => Err(data("an unexpected kind of message")),
        }
    }

    /// Accepts an invitation, if it really is a chat of two between us and its sender.
    fn join(&self, s: &mut State, p: &OpenMlsRustCrypto, welcome: Welcome) -> Result<()> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .padding_size(256)
            .sender_ratchet_configuration(ratchet())
            .build();
        let staged = StagedWelcome::new_from_welcome(p, &config, welcome, None).map_err(mls)?;
        let members = staged
            .members()
            .map(|m| checked_address(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        let sender = staged.welcome_sender().map_err(mls)?;
        let peer = checked_address(sender.credential(), sender.signature_key().as_slice())?;
        if members.len() != 2 || peer == self.address || !members.contains(&self.address) {
            return Err(data("an invitation that is not a chat of two"));
        }
        let id = B64.encode(staged.group_context().group_id().as_slice());
        if s.groups.iter().any(|g| g.id == id) {
            return Err(data("an invitation to a chat that already exists"));
        }
        if s.groups.iter().filter(|g| g.peer == peer).count() >= MAX_GROUPS_PER_PEER {
            return Err(data("too many invitations from the same address"));
        }
        staged.into_group(p).map_err(mls)?;
        s.groups.push(GroupRef { id, peer: peer.clone() });
        if !s.contacts.iter().any(|c| c.address == peer) {
            s.contacts.push(Contact { address: peer, name: None });
        }
        Ok(())
    }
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

fn same_name(c: &Contact, name: &str) -> bool {
    c.name.as_ref().is_some_and(|n| n.to_lowercase() == name.to_lowercase())
}

/// If both sides opened a chat at once there are two groups. Taking the smallest
/// id makes both of them settle on the same one.
fn active_group(s: &State, peer: &Address) -> Option<String> {
    s.groups.iter().filter(|g| g.peer == *peer).map(|g| g.id.clone()).min()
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

fn outgoing(to: &Address, m: &MlsMessageOut) -> Result<Outgoing> {
    Ok(Outgoing {
        id: B64.encode(random::<16>()?),
        to: to.clone(),
        body: B64.encode(m.tls_serialize_detached().map_err(mls)?),
    })
}

/// Tolerates messages that arrive out of order or were lost on the way.
fn ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(32, 2000)
}
