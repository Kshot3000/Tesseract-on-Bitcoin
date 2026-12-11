//! Post-quantum signature checks for P2MR leaf scripts.
//!
//! A leaf is `<public key> <opcode>`. The opcode is an `OP_SUCCESSx` that a
//! soft fork would redefine as the scheme's check (BIP 342 lets such an
//! opcode lift the 520-byte stack-element limit, which every scheme here but
//! WOTS+ n=16 needs). The assignments below are this project's, for regtest
//! and our own signet only. One is not ours: BIP 360's reference test
//! vectors (`p2mr_pqc_construction.json`) put a 32-byte key in front of
//! 0x7f (`OP_SUBSTR`, an `OP_SUCCESS` in tapscript) with 64-byte private
//! keys. Those keys are valid SLH-DSA-SHAKE-128s keys (the public root
//! recomputes from the seeds; `tests/bip360_vectors.rs` checks every one),
//! so 0x7f here is SLH-DSA-SHAKE-128s. SLH-DSA-SHA2-128s, the variant
//! Tesseract measured, gets its own opcode.
//!
//! Every scheme signs the 32-byte BIP 341 script-path sighash. A signature is
//! the scheme's signature, optionally followed by one hash-type byte, the
//! same rule as BIP 342 applies to Schnorr signatures.

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::slh_dsa_sha2_128s as slh;
use fips205::slh_dsa_shake_128s as shake;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

use crate::hash::{framed, Hash};
use crate::wots;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scheme {
    SlhDsaShake128s,
    SlhDsaSha2_128s,
    MlDsa44,
    Wots16,
    Wots32,
}

pub const ALL: [Scheme; 5] = [
    Scheme::SlhDsaShake128s,
    Scheme::SlhDsaSha2_128s,
    Scheme::MlDsa44,
    Scheme::Wots16,
    Scheme::Wots32,
];

impl Scheme {
    pub fn opcode(self) -> u8 {
        match self {
            Scheme::SlhDsaShake128s => 0x7f,
            Scheme::SlhDsaSha2_128s => 0xba,
            Scheme::MlDsa44 => 0xbb,
            Scheme::Wots16 => 0xbc,
            Scheme::Wots32 => 0xbd,
        }
    }

    pub fn from_opcode(op: u8) -> Option<Self> {
        ALL.into_iter().find(|s| s.opcode() == op)
    }

    pub fn pk_len(self) -> usize {
        match self {
            Scheme::SlhDsaShake128s => shake::PK_LEN,
            Scheme::SlhDsaSha2_128s => slh::PK_LEN,
            Scheme::MlDsa44 => ml_dsa_44::PK_LEN,
            Scheme::Wots16 => 32,
            Scheme::Wots32 => 64,
        }
    }

    pub fn sig_len(self) -> usize {
        match self {
            Scheme::SlhDsaShake128s => shake::SIG_LEN,
            Scheme::SlhDsaSha2_128s => slh::SIG_LEN,
            Scheme::MlDsa44 => ml_dsa_44::SIG_LEN,
            Scheme::Wots16 => wots::sig_len(16),
            Scheme::Wots32 => wots::sig_len(32),
        }
    }

    pub fn one_time(self) -> bool {
        matches!(self, Scheme::Wots16 | Scheme::Wots32)
    }

    pub fn name(self) -> &'static str {
        match self {
            Scheme::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            Scheme::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Scheme::MlDsa44 => "ML-DSA-44",
            Scheme::Wots16 => "WOTS+ n=16",
            Scheme::Wots32 => "WOTS+ n=32",
        }
    }

    /// Check a bare signature (no hash-type byte) on a sighash.
    pub fn verify(self, pk: &[u8], sig: &[u8], sighash: &Hash) -> bool {
        if pk.len() != self.pk_len() || sig.len() != self.sig_len() {
            return false;
        }
        match self {
            Scheme::SlhDsaShake128s => {
                let Ok(pk) = shake::PublicKey::try_from_bytes(pk.try_into().unwrap()) else {
                    return false;
                };
                pk.verify(sighash, sig.try_into().unwrap(), b"")
            }
            Scheme::SlhDsaSha2_128s => {
                let Ok(pk) = slh::PublicKey::try_from_bytes(pk.try_into().unwrap()) else {
                    return false;
                };
                pk.verify(sighash, sig.try_into().unwrap(), b"")
            }
            Scheme::MlDsa44 => {
                let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(pk.try_into().unwrap()) else {
                    return false;
                };
                pk.verify(sighash, sig.try_into().unwrap(), b"")
            }
            Scheme::Wots16 => wots::verify::<16>(pk, sig, sighash),
            Scheme::Wots32 => wots::verify::<32>(pk, sig, sighash),
        }
    }
}

/// A stateless post-quantum signing key (SLH-DSA or ML-DSA). Reuse is safe.
pub enum StatelessKey {
    Shake(Box<shake::PrivateKey>, [u8; shake::PK_LEN]),
    Slh(Box<slh::PrivateKey>, [u8; slh::PK_LEN]),
    Ml(Box<ml_dsa_44::PrivateKey>, Box<[u8; ml_dsa_44::PK_LEN]>),
}

impl StatelessKey {
    /// Derive a key from a 32-byte seed. Deterministic, for tests and regtest.
    pub fn from_seed(scheme: Scheme, seed: &Hash) -> Self {
        let part = |tag: &str| -> [u8; 16] { framed(tag, &[seed])[..16].try_into().unwrap() };
        match scheme {
            Scheme::SlhDsaShake128s => {
                let (pk, sk) = shake::KG::keygen_from_seed(
                    &part("tob/slh/sk-seed"),
                    &part("tob/slh/sk-prf"),
                    &part("tob/slh/pk-seed"),
                );
                StatelessKey::Shake(Box::new(sk), pk.into_bytes())
            }
            Scheme::SlhDsaSha2_128s => {
                let (pk, sk) = slh::KG::keygen_from_seed(
                    &part("tob/slh/sk-seed"),
                    &part("tob/slh/sk-prf"),
                    &part("tob/slh/pk-seed"),
                );
                StatelessKey::Slh(Box::new(sk), pk.into_bytes())
            }
            Scheme::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&framed("tob/mldsa/seed", &[seed]));
                StatelessKey::Ml(Box::new(sk), Box::new(pk.into_bytes()))
            }
            _ => panic!("{} is a one-time scheme: use wots::WotsKey", scheme.name()),
        }
    }

    /// Load an SLH-DSA-SHAKE-128s key from its 64-byte FIPS 205 encoding.
    /// `None` unless the public root recomputes from the seeds.
    pub fn shake_from_bytes(sk: &[u8; shake::SK_LEN]) -> Option<Self> {
        let sk = shake::PrivateKey::try_from_bytes(*sk).ok()?;
        let pk = sk.get_public_key().into_bytes();
        Some(StatelessKey::Shake(Box::new(sk), pk))
    }

    /// Load an SLH-DSA-SHA2-128s key from its 64-byte FIPS 205 encoding.
    pub fn slh_from_bytes(sk: &[u8; slh::SK_LEN]) -> Option<Self> {
        let sk = slh::PrivateKey::try_from_bytes(*sk).ok()?;
        let pk = sk.get_public_key().into_bytes();
        Some(StatelessKey::Slh(Box::new(sk), pk))
    }

    pub fn scheme(&self) -> Scheme {
        match self {
            StatelessKey::Shake(..) => Scheme::SlhDsaShake128s,
            StatelessKey::Slh(..) => Scheme::SlhDsaSha2_128s,
            StatelessKey::Ml(..) => Scheme::MlDsa44,
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        match self {
            StatelessKey::Shake(_, pk) => pk.to_vec(),
            StatelessKey::Slh(_, pk) => pk.to_vec(),
            StatelessKey::Ml(_, pk) => pk.to_vec(),
        }
    }

    /// Deterministic signature on a sighash (FIPS 205's deterministic variant;
    /// FIPS 204 with an all-zero `rnd`, its deterministic variant).
    pub fn sign(&self, sighash: &Hash) -> Vec<u8> {
        match self {
            StatelessKey::Shake(sk, _) => sk.try_sign(sighash, b"", false).expect("sign").to_vec(),
            StatelessKey::Slh(sk, _) => sk.try_sign(sighash, b"", false).expect("sign").to_vec(),
            StatelessKey::Ml(sk, _) => sk
                .try_sign_with_seed(&[0u8; 32], sighash, b"")
                .expect("sign")
                .to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stateless_schemes_sign_and_verify() {
        for s in [
            Scheme::SlhDsaShake128s,
            Scheme::SlhDsaSha2_128s,
            Scheme::MlDsa44,
        ] {
            let k = StatelessKey::from_seed(s, &[4; 32]);
            let pk = k.public_key();
            assert_eq!(pk.len(), s.pk_len());
            let sig = k.sign(&[7; 32]);
            assert_eq!(sig.len(), s.sig_len());
            assert!(s.verify(&pk, &sig, &[7; 32]), "{}", s.name());
            assert!(!s.verify(&pk, &sig, &[8; 32]));
            let mut bad = sig.clone();
            bad[10] ^= 1;
            assert!(!s.verify(&pk, &bad, &[7; 32]));
            assert!(!s.verify(&pk, &sig[1..], &[7; 32]));
            // Deterministic, so reruns give identical bytes.
            assert_eq!(k.sign(&[7; 32]), sig);
        }
    }

    #[test]
    fn sizes_match_the_paper() {
        assert_eq!(
            (
                Scheme::SlhDsaShake128s.pk_len(),
                Scheme::SlhDsaShake128s.sig_len()
            ),
            (32, 7856)
        );
        assert_eq!(
            (
                Scheme::SlhDsaSha2_128s.pk_len(),
                Scheme::SlhDsaSha2_128s.sig_len()
            ),
            (32, 7856)
        );
        assert_eq!(
            (Scheme::MlDsa44.pk_len(), Scheme::MlDsa44.sig_len()),
            (1312, 2420)
        );
        assert_eq!(
            (Scheme::Wots16.pk_len(), Scheme::Wots16.sig_len()),
            (32, 560)
        );
        assert_eq!(
            (Scheme::Wots32.pk_len(), Scheme::Wots32.sig_len()),
            (64, 2144)
        );
        for s in ALL {
            assert_eq!(Scheme::from_opcode(s.opcode()), Some(s));
        }
    }
}
