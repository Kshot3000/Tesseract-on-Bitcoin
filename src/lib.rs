//! Tesseract on Bitcoin: post-quantum signatures for BIP 360 P2MR outputs.
//!
//! Research prototype, not audited. Regtest and signet only: the
//! post-quantum opcodes in [`pq`] are not part of Bitcoin.
//!
//! * [`p2mr`]: script trees, outputs, addresses, control blocks, and spend
//!   verification, checked against BIP 360's own test vectors.
//! * [`sighash`]: the BIP 341 script-path signature message.
//! * [`pq`]: SLH-DSA-SHA2-128s, ML-DSA-44 and WOTS+ leaf checks.
//! * [`wots`]: WOTS+ over SHA-256 (Tesseract's construction), one-time.
//! * [`leafbook`]: the journal that stops a one-time key signing twice.
//! * [`spend`]: build and sign a P2MR spend.

pub mod bech32;
pub mod hash;
pub mod leafbook;
pub mod p2mr;
pub mod pq;
pub mod script;
pub mod sighash;
pub mod spend;
pub mod tx;
pub mod wots;
