//! The leaf book: a durable record of every one-time key that has signed.
//!
//! White paper §6, design rule 2: a one-time key must never sign twice, for
//! a fee bump, a re-sign after eviction, or anything else. The leaf book
//! enforces it in the type system: [`crate::wots::WotsKey::sign`] needs a
//! [`Permit`], and the only way to get one is [`LeafBook::reserve`], which
//! appends the key to an on-disk journal and syncs it to disk *before*
//! returning. A crash after the reservation burns the key; it never lets the
//! key sign twice.
//!
//! What it cannot catch: restoring the journal from an older backup (the
//! same failure Tesseract found for its KES counter, PR #152 there). Keep
//! the journal somewhere that is never rolled back.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::hash::{hex, unhex, Hash};

const HEADER: &str = "tesseract-bitcoin leaf book v1";

#[derive(Debug)]
pub enum LeafBookError {
    AlreadyUsed,
    Corrupt(String),
    Io(std::io::Error),
}

impl From<std::io::Error> for LeafBookError {
    fn from(e: std::io::Error) -> Self {
        LeafBookError::Io(e)
    }
}

/// Permission to make exactly one signature with one key. Not `Clone`.
#[derive(Debug)]
pub struct Permit {
    key_id: Hash,
}

impl Permit {
    pub fn key_id(&self) -> &Hash {
        &self.key_id
    }
}

pub struct LeafBook {
    path: PathBuf,
    used: BTreeSet<Hash>,
}

impl LeafBook {
    /// Open the journal at `path`, creating it if absent. Refuses a journal
    /// with any line it does not understand: a damaged journal could hide a
    /// used key.
    pub fn open(path: &Path) -> Result<Self, LeafBookError> {
        let mut used = BTreeSet::new();
        if path.exists() {
            let f = BufReader::new(File::open(path)?);
            let mut lines = f.lines();
            match lines.next() {
                Some(Ok(h)) if h == HEADER => {}
                _ => return Err(LeafBookError::Corrupt("missing header".into())),
            }
            for (n, line) in lines.enumerate() {
                let line = line?;
                let id = line
                    .strip_prefix("used ")
                    .and_then(unhex)
                    .and_then(|b| <Hash>::try_from(b.as_slice()).ok())
                    .ok_or_else(|| LeafBookError::Corrupt(format!("line {}", n + 2)))?;
                if !used.insert(id) {
                    return Err(LeafBookError::Corrupt(format!(
                        "duplicate key on line {}",
                        n + 2
                    )));
                }
            }
        } else {
            let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
            writeln!(f, "{HEADER}")?;
            f.sync_all()?;
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                File::open(dir)?.sync_all()?;
            }
        }
        Ok(LeafBook {
            path: path.to_path_buf(),
            used,
        })
    }

    pub fn is_used(&self, key_id: &Hash) -> bool {
        self.used.contains(key_id)
    }

    pub fn len(&self) -> usize {
        self.used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    /// Record `key_id` as used, durably, and return the one permit it gets.
    pub fn reserve(&mut self, key_id: &Hash) -> Result<Permit, LeafBookError> {
        if self.used.contains(key_id) {
            return Err(LeafBookError::AlreadyUsed);
        }
        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        writeln!(f, "used {}", hex(key_id))?;
        f.sync_all()?;
        self.used.insert(*key_id);
        Ok(Permit { key_id: *key_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wots::{verify, WotsKey};

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("tob-leafbook-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn a_key_signs_once_even_across_restarts() {
        let path = tmp("restart");
        let key = WotsKey::<16>::from_secret([5; 32]);
        let id = key.key_id();
        let mut book = LeafBook::open(&path).unwrap();
        let permit = book.reserve(&id).unwrap();
        let sig = key.sign(permit, &[1; 32]);
        assert!(verify::<16>(&key.public_key(), &sig, &[1; 32]));
        // A fee bump wants to re-sign: refused.
        assert!(matches!(book.reserve(&id), Err(LeafBookError::AlreadyUsed)));
        // So does a fresh process reading the same journal.
        drop(book);
        let mut again = LeafBook::open(&path).unwrap();
        assert!(again.is_used(&id));
        assert!(matches!(
            again.reserve(&id),
            Err(LeafBookError::AlreadyUsed)
        ));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_reservation_without_a_signature_still_burns_the_key() {
        // Crash between reserve and sign: the permit is lost, the key stays used.
        let path = tmp("crash");
        let id = WotsKey::<16>::from_secret([6; 32]).key_id();
        let mut book = LeafBook::open(&path).unwrap();
        let _permit = book.reserve(&id).unwrap();
        drop(book);
        assert!(LeafBook::open(&path).unwrap().is_used(&id));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn damaged_journals_are_refused() {
        for (name, body) in [
            ("nohdr", "used 00\n".to_string()),
            ("badhex", format!("{HEADER}\nused zz\n")),
            ("short", format!("{HEADER}\nused {}\n", hex(&[1; 31]))),
            (
                "dup",
                format!("{HEADER}\nused {0}\nused {0}\n", hex(&[1; 32])),
            ),
            ("junk", format!("{HEADER}\nhello\n")),
        ] {
            let path = tmp(name);
            std::fs::write(&path, body).unwrap();
            assert!(
                matches!(LeafBook::open(&path), Err(LeafBookError::Corrupt(_))),
                "{name}"
            );
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    #[should_panic(expected = "permit is for another key")]
    fn a_permit_signs_only_its_own_key() {
        let path = tmp("other");
        let mut book = LeafBook::open(&path).unwrap();
        let a = WotsKey::<16>::from_secret([1; 32]);
        let b = WotsKey::<16>::from_secret([2; 32]);
        let permit = book.reserve(&a.key_id()).unwrap();
        std::fs::remove_file(&path).unwrap();
        b.sign(permit, &[0; 32]);
    }
}
