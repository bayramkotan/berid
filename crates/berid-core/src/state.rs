//! What is kept in the vault, and the messages people exchange inside the encryption.

use std::collections::BTreeMap;

use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Deserializer, Serialize};

use crate::address::Address;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Accepted,
    /// Wrote first and was not accepted yet. They get no sign that we are here.
    Request,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub address: Address,
    /// The name we gave them.
    pub name: Option<String>,
    /// The name they gave themselves. Anybody can claim any name.
    #[serde(default)]
    pub says: Option<String>,
    #[serde(default)]
    pub status: Status,
    /// We compared addresses or codes with them outside berid.
    #[serde(default)]
    pub verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Delivery {
    /// Written here, not on the relay yet.
    Queued,
    /// Accepted by the relay.
    Sent,
    /// It reached their device.
    Delivered,
    /// They opened the chat.
    Read,
    /// Written by somebody else.
    Received,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub mime: String,
    /// All parts are here and the content is what the sender announced.
    pub ready: bool,
    pub sha256: String,
    #[serde(default)]
    pub parts: u32,
    /// Where it is kept, and the key it is encrypted with. Not for display.
    #[serde(default)]
    pub(crate) local: String,
    #[serde(default)]
    pub(crate) key: String,
    /// Parts still to come, in order of their number.
    #[serde(default)]
    pub(crate) missing: Vec<u32>,
}

/// Something that happened in a chat, shown between the messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Note {
    GroupMade,
    Added {
        who: Address,
    },
    Removed {
        who: Address,
    },
    Left {
        who: Address,
    },
    Renamed {
        name: String,
    },
    Closed,
    /// They came with fresh keys, for example after restoring a backup.
    Restarted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    /// The address of the other person, or `room:...` for a group.
    #[serde(alias = "peer")]
    pub chat: String,
    /// Who wrote it. `None` in old messages, where the chat says it.
    #[serde(default)]
    pub from: Option<Address>,
    pub text: String,
    /// Seconds since 1970, as claimed by the sender.
    pub time: u64,
    pub delivery: Delivery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<Note>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reactions: BTreeMap<Address, String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub unread: bool,
    /// The envelope that completes this message on the relay.
    #[serde(default)]
    pub(crate) envelope: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Payload {
    Text {
        text: String,
        time: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<String>,
    },
    File {
        id: String,
        name: String,
        size: u64,
        mime: String,
        sha256: String,
        parts: u32,
        time: u64,
        #[serde(default)]
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<String>,
    },
    Part {
        id: String,
        n: u32,
        data: String,
    },
    Receipt {
        ids: Vec<String>,
        read: bool,
    },
    React {
        id: String,
        emoji: String,
    },
    Delete {
        id: String,
    },
    /// Says hello, and optionally what we call ourselves.
    Hello {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// The name of a group, from the person who made it.
    Room {
        name: String,
    },
    Leave,
    Close,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Outgoing {
    pub id: String,
    #[serde(deserialize_with = "one_or_many")]
    pub to: Vec<Address>,
    /// Empty if it is large and lies in the outbox folder instead.
    pub body: String,
    #[serde(default)]
    pub message: Option<String>,
}

fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Address>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        One(Address),
        Many(Vec<Address>),
    }
    Ok(match Either::deserialize(d)? {
        Either::One(a) => vec![a],
        Either::Many(v) => v,
    })
}

fn yes() -> bool {
    true
}

/// One MLS group. A chat of two may have several over time, a room has one.
#[derive(Serialize, Deserialize)]
pub(crate) struct GroupRef {
    pub id: String,
    /// The other person; `None` for a room.
    pub peer: Option<Address>,
    /// They invited us, rather than we them.
    #[serde(default = "yes")]
    pub joined: bool,
    /// Something from them arrived in it, so they do have it.
    #[serde(default)]
    pub heard: bool,
    /// Replaced by a newer one. Still read, never written to.
    #[serde(default)]
    pub retired: bool,
    /// Code of the first epoch, the same on both sides.
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub refreshed: u64,
    #[serde(default)]
    pub sent: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Room {
    /// Group id, without the `room:` in front.
    pub id: String,
    pub name: String,
    pub admin: Address,
    pub status: Status,
    pub left: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Stashed {
    pub id: String,
    pub body: String,
    pub time: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    /// What we call ourselves towards people we accepted.
    pub nickname: Option<String>,
    pub read_receipts: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { nickname: None, read_receipts: true }
    }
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

#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub relay: String,
    pub signer: SignatureKeyPair,
    pub mls: Vec<(String, String)>,
    pub groups: Vec<GroupRef>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<Message>,
    pub outbox: Vec<Outgoing>,
    pub seen: BTreeMap<String, u64>,
    pub last_resort_at: u64,
    #[serde(default)]
    pub sent: BTreeMap<String, Wire>,
    #[serde(default)]
    pub received: BTreeMap<String, Wire>,
    #[serde(default)]
    pub rooms: Vec<Room>,
    #[serde(default)]
    pub stash: Vec<Stashed>,
    #[serde(default)]
    pub settings: Settings,
    /// People to greet with fresh keys after restoring a backup.
    #[serde(default)]
    pub greet: Vec<Address>,
    /// What people in groups call themselves, whether they are contacts or not.
    #[serde(default)]
    pub names: BTreeMap<Address, String>,
}

impl State {
    pub fn new(relay: String, signer: SignatureKeyPair) -> Self {
        State {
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
            rooms: vec![],
            stash: vec![],
            settings: Settings::default(),
            greet: vec![],
            names: BTreeMap::new(),
        }
    }

    pub fn contact(&self, a: &Address) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.address == *a)
    }

    pub fn status(&self, a: &Address) -> Option<Status> {
        self.contact(a).map(|c| c.status)
    }

    /// The contact, made with this status if there is none yet.
    pub fn contact_mut(&mut self, a: &Address, status: Status) -> &mut Contact {
        let i = self.contacts.iter().position(|c| c.address == *a).unwrap_or_else(|| {
            self.contacts.push(Contact {
                address: a.clone(),
                name: None,
                says: None,
                status,
                verified: false,
            });
            self.contacts.len() - 1
        });
        &mut self.contacts[i]
    }

    pub fn room(&self, id: &str) -> Option<&Room> {
        self.rooms.iter().find(|r| r.id == id)
    }

    pub fn room_mut(&mut self, id: &str) -> Option<&mut Room> {
        self.rooms.iter_mut().find(|r| r.id == id)
    }

    /// If both sides opened a chat at once there are two groups. Taking the smallest
    /// id makes both of them settle on the same one.
    pub fn active_group(&self, peer: &Address) -> Option<String> {
        self.groups.iter().filter(|g| g.peer.as_ref() == Some(peer) && !g.retired).map(|g| g.id.clone()).min()
    }

    pub fn message_mut(&mut self, chat: &str, id: &str) -> Option<&mut Message> {
        self.messages.iter_mut().rev().find(|m| m.id == id && m.chat == chat)
    }
}
