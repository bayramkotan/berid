use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::Error;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const LEN: usize = 32;

/// A berid address: 160 bits of the SHA-256 hash of the owner's Ed25519 key,
/// written as 32 lowercase base32 characters.
///
/// The address *is* the fingerprint of the key. A relay that hands out somebody
/// else's key is therefore caught by every client, without a manual check.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Address(String);

impl Address {
    pub fn from_public_key(key: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"berid-address-v1");
        h.update(key);
        let digest = h.finalize();
        let mut out = String::with_capacity(LEN);
        // 20 bytes are exactly 32 groups of 5 bits, so there is no padding.
        for chunk in digest[..20].as_chunks::<5>().0 {
            let n = chunk.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
            for i in (0..8).rev() {
                out.push(ALPHABET[((n >> (i * 5)) & 31) as usize] as char);
            }
        }
        Address(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// First eight characters, for lists. Never use it to identify anybody.
    pub fn short(&self) -> &str {
        &self.0[..8]
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Address {
    type Err = Error;

    /// Accepts upper case, and the spaces or dashes people add when copying.
    fn from_str(s: &str) -> Result<Self, Error> {
        let clean: String = s
            .trim()
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if clean.len() == LEN && clean.bytes().all(|b| ALPHABET.contains(&b)) {
            Ok(Address(clean))
        } else {
            Err(Error::BadAddress(s.chars().take(80).collect()))
        }
    }
}

impl TryFrom<String> for Address {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}

impl From<Address> for String {
    fn from(a: Address) -> String {
        a.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector() {
        // Shared with the Go and PHP relays: see protocol/vectors.json.
        assert_eq!(
            Address::from_public_key(&[7u8; 32]).as_str(),
            include_str!("../testdata/address_07.txt").trim()
        );
    }

    #[test]
    fn parsing_is_forgiving_but_strict() {
        let a = Address::from_public_key(&[7u8; 32]);
        let spaced = format!(" {}-{} ", a.as_str()[..16].to_uppercase(), &a.as_str()[16..]);
        assert_eq!(spaced.parse::<Address>().unwrap(), a);
        assert!("abc".parse::<Address>().is_err());
        assert!("1".repeat(32).parse::<Address>().is_err());
        assert!("ü".repeat(16).parse::<Address>().is_err());
    }
}
