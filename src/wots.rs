//! WOTS+ one-time signatures over SHA-256, for P2MR leaves.
//!
//! The construction is Tesseract's (`src/wots.rs` there), with SHA-256 and
//! this crate's own domain tags, generic over the hash length `N`:
//!
//! * `N = 16`: 32 message digits + 3 checksum digits = 35 chains, 560-byte
//!   signature. NIST category 1, as Tesseract's hash KES and SLH-DSA-128.
//! * `N = 32`: 64 + 3 = 67 chains, 2,144-byte signature.
//!
//! Winternitz w = 16. A public key is `public seed (N) || root (N)`, so it
//! fits in a leaf script as one push. The signed digest binds the key and
//! the BIP 341 sighash: `H("tob/wots/msg", seed, root, sighash)[..N]`.
//!
//! ONE TIME. Two signatures from one key let anyone forge (white paper §6,
//! `examples/forge.rs`). Signing requires a [`crate::leafbook::Permit`],
//! which only a durable reservation in a [`crate::leafbook::LeafBook`] gives.
//!
//! PROTOTYPE CRYPTOGRAPHY: written for this project, not reviewed.

use crate::hash::{framed, Hash};
use crate::leafbook::Permit;

pub const W: u32 = 16;

/// Number of message digits for an N-byte digest.
pub const fn len1(n: usize) -> usize {
    2 * n
}
/// Checksum digits: max checksum 2N·15 = 960 for N = 32, under 16^3.
pub const LEN2: usize = 3;
pub const fn len(n: usize) -> usize {
    len1(n) + LEN2
}
pub const fn sig_len(n: usize) -> usize {
    len(n) * n
}

fn trunc<const N: usize>(h: Hash) -> [u8; N] {
    h[..N].try_into().unwrap()
}

/// Base-16 digits of an N-byte digest, high nibble first, then the 3-digit
/// big-endian checksum `sum(15 - d)`.
pub fn digits<const N: usize>(msg: &[u8; N]) -> Vec<u32> {
    let mut d = Vec::with_capacity(len(N));
    for byte in msg {
        d.push((byte >> 4) as u32);
        d.push((byte & 15) as u32);
    }
    let csum: u32 = d.iter().map(|x| W - 1 - x).sum();
    d.extend([(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]);
    d
}

/// `steps` steps of chain `i` starting at position `start`.
pub fn chain<const N: usize>(
    x: [u8; N],
    start: u32,
    steps: u32,
    seed: &[u8; N],
    i: usize,
) -> [u8; N] {
    let mut x = x;
    for j in start..start + steps {
        x = trunc(framed(
            "tob/wots/f",
            &[
                seed,
                &(i as u64).to_le_bytes(),
                &(j as u64).to_le_bytes(),
                &x,
            ],
        ));
    }
    x
}

fn compress<const N: usize>(ends: &[[u8; N]], seed: &[u8; N]) -> [u8; N] {
    let flat: Vec<u8> = ends.iter().flatten().copied().collect();
    trunc(framed("tob/wots/pk", &[seed, &flat]))
}

/// The N-byte digest a key signs for a sighash.
pub fn message_digest<const N: usize>(seed: &[u8; N], root: &[u8; N], sighash: &Hash) -> [u8; N] {
    trunc(framed("tob/wots/msg", &[seed, root, sighash]))
}

/// A WOTS+ secret: one 32-byte seed. Everything else is derived from it.
pub struct WotsKey<const N: usize> {
    secret: Hash,
}

impl<const N: usize> WotsKey<N> {
    pub fn from_secret(secret: Hash) -> Self {
        WotsKey { secret }
    }

    fn seed(&self) -> [u8; N] {
        trunc(framed(
            "tob/wots/seed",
            &[&self.secret, &(N as u64).to_le_bytes()],
        ))
    }

    fn chain_start(&self, i: usize) -> [u8; N] {
        trunc(framed(
            "tob/wots/sk",
            &[
                &self.secret,
                &(N as u64).to_le_bytes(),
                &(i as u64).to_le_bytes(),
            ],
        ))
    }

    /// `seed || root`, 2N bytes: the leaf script's push.
    pub fn public_key(&self) -> Vec<u8> {
        let seed = self.seed();
        let ends: Vec<[u8; N]> = (0..len(N))
            .map(|i| chain(self.chain_start(i), 0, W - 1, &seed, i))
            .collect();
        let mut pk = seed.to_vec();
        pk.extend(compress(&ends, &seed));
        pk
    }

    /// A 32-byte identity for the leaf book: SHA-256 framing of the public key.
    pub fn key_id(&self) -> Hash {
        framed("tob/wots/key-id", &[&self.public_key()])
    }

    /// Sign a sighash. Consumes the permit the leaf book issued for this key.
    pub fn sign(&self, permit: Permit, sighash: &Hash) -> Vec<u8> {
        assert_eq!(permit.key_id(), &self.key_id(), "permit is for another key");
        self.sign_unchecked(sighash)
    }

    /// Sign without a permit. Only for demonstrations and tests of what reuse
    /// gives away (`examples/forge.rs`).
    #[doc(hidden)]
    pub fn sign_unchecked(&self, sighash: &Hash) -> Vec<u8> {
        let pk = self.public_key();
        let (seed, root) = split::<N>(&pk).unwrap();
        let d = digits(&message_digest(&seed, &root, sighash));
        let mut sig = Vec::with_capacity(sig_len(N));
        for (i, di) in d.iter().enumerate() {
            sig.extend(chain(self.chain_start(i), 0, *di, &seed, i));
        }
        sig
    }
}

fn split<const N: usize>(pk: &[u8]) -> Option<([u8; N], [u8; N])> {
    if pk.len() != 2 * N {
        return None;
    }
    Some((pk[..N].try_into().unwrap(), pk[N..].try_into().unwrap()))
}

/// The chain values a signature carries, one per digit.
pub fn chain_values<const N: usize>(sig: &[u8]) -> Option<Vec<[u8; N]>> {
    if sig.len() != sig_len(N) {
        return None;
    }
    Some(sig.chunks(N).map(|c| c.try_into().unwrap()).collect())
}

/// Verify a signature on a sighash against a 2N-byte public key.
pub fn verify<const N: usize>(pk: &[u8], sig: &[u8], sighash: &Hash) -> bool {
    let (Some((seed, root)), Some(vals)) = (split::<N>(pk), chain_values::<N>(sig)) else {
        return false;
    };
    let d = digits(&message_digest(&seed, &root, sighash));
    let ends: Vec<[u8; N]> = vals
        .iter()
        .enumerate()
        .map(|(i, v)| chain(*v, d[i], W - 1 - d[i], &seed, i))
        .collect();
    compress(&ends, &seed) == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<const N: usize>() {
        let k = WotsKey::<N>::from_secret([9; 32]);
        let pk = k.public_key();
        assert_eq!(pk.len(), 2 * N);
        let sh = [1u8; 32];
        let sig = k.sign_unchecked(&sh);
        assert_eq!(sig.len(), sig_len(N));
        assert!(verify::<N>(&pk, &sig, &sh));
        assert!(!verify::<N>(&pk, &sig, &[2u8; 32]));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!verify::<N>(&pk, &bad, &sh));
        assert!(!verify::<N>(&pk, &sig[1..], &sh));
        assert!(!verify::<N>(&pk[1..], &sig, &sh));
        let other = WotsKey::<N>::from_secret([8; 32]).public_key();
        assert!(!verify::<N>(&other, &sig, &sh));
    }

    #[test]
    fn sizes_match_the_paper() {
        assert_eq!(sig_len(16), 560);
        assert_eq!(sig_len(32), 2144);
        roundtrip::<16>();
        roundtrip::<32>();
    }

    #[test]
    fn checksum_digits_match_tesseract() {
        // Tesseract src/wots.rs: all-zero digest -> checksum 480 = [1, 14, 0]; all-0xff -> 0.
        assert_eq!(&digits(&[0u8; 16])[32..], &[1, 14, 0]);
        assert_eq!(&digits(&[0xffu8; 16])[32..], &[0, 0, 0]);
        // N = 32: 960 = 0x3c0.
        assert_eq!(&digits(&[0u8; 32])[64..], &[3, 12, 0]);
    }
}
