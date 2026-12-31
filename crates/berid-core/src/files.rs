//! Files are kept outside the vault, each encrypted with a key of its own that lies
//! inside the vault. Large envelopes that wait to be sent lie next to them; those are
//! already encrypted for their recipients.

use std::{fs, path::PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use zeroize::Zeroizing;

use crate::{
    error::{Result, data},
    vault::{Vault, decrypt, encrypt, random, replace},
};

/// Largest file, in megabytes.
pub const MAX_FILE_MB: usize = 10;
pub(crate) const MAX_FILE: usize = MAX_FILE_MB * 1024 * 1024;
pub(crate) const PART: usize = 80 * 1024;

pub(crate) struct Files(PathBuf);

impl Files {
    pub fn of(vault: &Vault) -> Result<Self> {
        let dir = vault.dir().join("files");
        fs::create_dir_all(&dir)?;
        Ok(Files(dir))
    }

    pub fn new_name() -> Result<(String, String)> {
        Ok((B64.encode(random::<16>()?), B64.encode(random::<32>()?)))
    }

    fn key(text: &str) -> Result<Zeroizing<[u8; 32]>> {
        let raw = Zeroizing::new(B64.decode(text).map_err(data)?);
        Ok(Zeroizing::new(raw.as_slice().try_into().map_err(data)?))
    }

    pub fn put(&self, name: &str, key: &str, plain: &[u8]) -> Result<()> {
        replace(&self.0.join(name), &encrypt(&*Self::key(key)?, plain, name.as_bytes())?)
    }

    pub fn get(&self, name: &str, key: &str) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(&*Self::key(key)?, &fs::read(self.0.join(name))?, name.as_bytes())
    }

    pub fn put_raw(&self, name: &str, body: &str) -> Result<()> {
        replace(&self.0.join(format!("{name}.out")), body.as_bytes())
    }

    pub fn get_raw(&self, name: &str) -> Result<String> {
        Ok(fs::read_to_string(self.0.join(format!("{name}.out")))?)
    }

    pub fn drop_raw(&self, name: &str) {
        let _ = fs::remove_file(self.0.join(format!("{name}.out")));
    }

    pub fn remove(&self, name: &str) {
        if !name.is_empty() {
            let _ = fs::remove_file(self.0.join(name));
        }
    }
}

/// A file name from somebody else, made harmless: no folders, no hidden files, no
/// control or direction marks that make `exe` look like `txt`.
pub(crate) fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = last
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .take(120)
        .collect();
    let clean = clean.trim_matches([' ', '.']).to_string();
    let stem = clean.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")));
    match (clean.is_empty(), reserved) {
        (true, _) => "file".into(),
        (_, true) => format!("_{clean}"),
        _ => clean,
    }
}

/// Only kinds that are safe to show directly are named; the rest is just data.
pub(crate) fn kind_of(bytes: &[u8]) -> &'static str {
    match bytes {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [0xff, 0xd8, 0xff, ..] => "image/jpeg",
        [b'G', b'I', b'F', b'8', ..] => "image/gif",
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => "image/webp",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_others_are_harmless() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\x\\rapor 2026.pdf"), "rapor 2026.pdf");
        assert_eq!(safe_name("ödev\u{202e}fdp.exe"), "ödevfdp.exe");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("con.txt"), "_con.txt");
        assert_eq!(safe_name("///"), "file");
    }
}
