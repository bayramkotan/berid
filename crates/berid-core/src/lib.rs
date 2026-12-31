//! Core of **berid**, an end-to-end encrypted messenger.
//!
//! * Encryption is MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) through
//!   [OpenMLS](https://openmls.tech). A chat between two people is a group of two.
//! * An [`Address`] is the hash of its owner's key, so nobody, the relay included,
//!   can swap the key behind an address without being noticed.
//! * Everything on disk lives in one file, encrypted with a key derived from the
//!   passphrase.
//!
//! ```no_run
//! # fn main() -> berid_core::Result<()> {
//! let me = berid_core::Messenger::create("./data".as_ref(), "passphrase", berid_core::DEFAULT_RELAY)?;
//! println!("my address: {}", me.address());
//! me.register()?;
//! for event in me.receive(0)? {
//!     println!("{event:?}");
//! }
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

mod address;
mod error;
mod files;
mod messenger;
mod relay;
mod state;
mod vault;
pub mod verify;

pub use address::Address;
pub use error::{Error, Result};
pub use files::MAX_FILE_MB;
pub use messenger::{Chat, ChatProof, Event, MAX_ROOM, MAX_TEXT, Messenger};
pub use relay::{RelayInfo, parse_relay};
pub use state::{Contact, Delivery, FileInfo, Message, Note, Settings, Status, Wire};

/// The relay used when nothing else is configured.
pub const DEFAULT_RELAY: &str = "https://berid.link/relay";

/// Asks a relay about itself. Needs no identity.
pub fn relay_info(url: &str) -> Result<RelayInfo> {
    relay::Relay::new(url)?.info()
}

/// Where berid keeps its data on this system unless told otherwise.
pub fn default_home() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(h) = env("BERID_HOME") {
        return Some(h);
    }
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
