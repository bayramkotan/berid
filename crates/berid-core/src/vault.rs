//! The encrypted file that holds everything: identity, MLS state, contacts, history.
//!
//! Layout: `BERID1` | 16 byte salt | 24 byte nonce | XChaCha20-Poly1305 ciphertext.
//! The key comes from the passphrase through Argon2id (64 MiB, 3 passes).

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

use crate::error::{Error, Result, data};

const MAGIC: &[u8; 6] = b"BERID1";
const SALT: usize = 16;
const NONCE: usize = 24;
const HEADER: usize = MAGIC.len() + SALT;

pub(crate) struct Vault {
    dir: PathBuf,
    salt: [u8; SALT],
    key: Zeroizing<[u8; 32]>,
}

/// Held while one process reads, changes and writes the vault. Two processes
/// changing the MLS state at the same time would reuse message keys.
pub(crate) struct Guard(File);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(data)?;
    Ok(b)
}

fn derive(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(data)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(data)?;
    Ok(key)
}

/// `nonce | ciphertext` with XChaCha20-Poly1305.
pub(crate) fn encrypt(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; NONCE] = random()?;
    let sealed = XChaCha20Poly1305::new(&(*key).into())
        .encrypt(&nonce.into(), Payload { msg: plain, aad })
        .map_err(data)?;
    Ok([&nonce[..], &sealed].concat())
}

pub(crate) fn decrypt(key: &[u8; 32], raw: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, sealed) = raw.split_at_checked(NONCE).ok_or(Error::Unlock)?;
    let nonce: [u8; NONCE] = nonce.try_into().map_err(data)?;
    XChaCha20Poly1305::new(&(*key).into())
        .decrypt(&nonce.into(), Payload { msg: sealed, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Unlock)
}

/// Writes a file only its owner can read, in one step.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Vault {
    fn file(dir: &Path) -> PathBuf {
        dir.join("berid.vault")
    }

    pub fn exists(dir: &Path) -> bool {
        Self::file(dir).exists()
    }

    pub fn create(dir: &Path, passphrase: &str) -> Result<Self> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let salt = random()?;
        let key = derive(passphrase, &salt)?;
        Ok(Vault { dir: dir.into(), salt, key })
    }

    pub fn open(dir: &Path, passphrase: &str) -> Result<Self> {
        if !Self::exists(dir) {
            return Err(Error::NoIdentity);
        }
        let raw = fs::read(Self::file(dir))?;
        if raw.len() < HEADER || &raw[..MAGIC.len()] != MAGIC {
            return Err(Error::Unlock);
        }
        let salt: [u8; SALT] = raw[MAGIC.len()..HEADER].try_into().map_err(data)?;
        let key = derive(passphrase, &salt)?;
        let v = Vault { dir: dir.into(), salt, key };
        v.read()?;
        Ok(v)
    }

    pub fn lock(&self) -> Result<Guard> {
        let f =
            OpenOptions::new().create(true).truncate(false).write(true).open(self.dir.join("berid.lock"))?;
        f.lock()?;
        Ok(Guard(f))
    }

    pub fn read(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.unseal(&fs::read(Self::file(&self.dir))?)
    }

    /// Writes a new file next to the old one and renames it, so a crash leaves
    /// either the old state or the new one, never half of each.
    pub fn write(&self, plain: &[u8]) -> Result<()> {
        replace(&Self::file(&self.dir), &self.seal(plain)?)
    }

    fn unseal(&self, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if raw.len() < HEADER + NONCE || raw[..HEADER] != self.header() {
            return Err(Error::Unlock);
        }
        decrypt(&self.key, &raw[HEADER..], &raw[..HEADER])
    }

    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = self.header().to_vec();
        out.extend(encrypt(&self.key, plain, &self.header())?);
        Ok(out)
    }

    /// Encrypts something for keeping elsewhere, under its own passphrase.
    pub fn export(passphrase: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let salt = random()?;
        Vault { dir: PathBuf::new(), salt, key: derive(passphrase, &salt)? }.seal(plain)
    }

    pub fn import(passphrase: &str, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if raw.len() < HEADER || &raw[..MAGIC.len()] != MAGIC {
            return Err(Error::BadBackup);
        }
        let salt: [u8; SALT] = raw[MAGIC.len()..HEADER].try_into().map_err(data)?;
        Vault { dir: PathBuf::new(), salt, key: derive(passphrase, &salt)? }.unseal(raw)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn header(&self) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..MAGIC.len()].copy_from_slice(MAGIC);
        h[MAGIC.len()..].copy_from_slice(&self.salt);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_wrong_passphrase_and_tampering() {
        let dir = tempfile::tempdir().unwrap();
        Vault::create(dir.path(), "correct horse").unwrap().write(b"secret").unwrap();
        let v = Vault::open(dir.path(), "correct horse").unwrap();
        assert_eq!(&*v.read().unwrap(), b"secret");
        assert!(matches!(Vault::open(dir.path(), "wrong"), Err(Error::Unlock)));

        let path = Vault::file(dir.path());
        let mut raw = fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        *raw.last_mut().unwrap() ^= 1;
        fs::write(&path, raw).unwrap();
        assert!(matches!(v.read(), Err(Error::Unlock)));
    }
}
