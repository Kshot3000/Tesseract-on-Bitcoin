//! Build and sign P2MR spends.

use k256::schnorr::SigningKey;

use crate::hash::Hash;
use crate::leafbook::Permit;
use crate::p2mr::{leaf_hash, SpendError, Tree};
use crate::pq::StatelessKey;
use crate::sighash::script_path_sighash;
use crate::tx::{Transaction, TxOut};
use crate::wots::WotsKey;

/// Who signs. A one-time key brings the permit its leaf book issued.
pub enum Signer<'a> {
    Schnorr(&'a SigningKey),
    Stateless(&'a StatelessKey),
    Wots16(&'a WotsKey<16>, Permit),
    Wots32(&'a WotsKey<32>, Permit),
}

/// The sighash input `index` signs when spending leaf `leaf` of `tree`.
pub fn leaf_sighash(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    tree: &Tree,
    leaf: usize,
    hash_type: u8,
) -> Result<Hash, SpendError> {
    let (version, script, _) = tree
        .control_blocks()
        .into_iter()
        .nth(leaf)
        .ok_or(SpendError::UnsupportedScript)?;
    Ok(script_path_sighash(
        tx,
        index,
        prevouts,
        hash_type,
        &leaf_hash(version, &script),
        None,
    )?)
}

/// Sign input `index` through leaf `leaf` of `tree` and set its witness to
/// `[signature, leaf script, control block]`.
pub fn sign_input(
    tx: &mut Transaction,
    index: usize,
    prevouts: &[TxOut],
    tree: &Tree,
    leaf: usize,
    signer: Signer,
    hash_type: u8,
) -> Result<(), SpendError> {
    let (_, script, control) = tree
        .control_blocks()
        .into_iter()
        .nth(leaf)
        .ok_or(SpendError::UnsupportedScript)?;
    let sighash = leaf_sighash(tx, index, prevouts, tree, leaf, hash_type)?;
    let mut sig = match signer {
        Signer::Schnorr(k) => k
            .sign_raw(&sighash, &[0u8; 32])
            .map_err(|_| SpendError::InvalidSignature)?
            .to_bytes()
            .to_vec(),
        Signer::Stateless(k) => k.sign(&sighash),
        Signer::Wots16(k, p) => k.sign(p, &sighash),
        Signer::Wots32(k, p) => k.sign(p, &sighash),
    };
    if hash_type != 0 {
        sig.push(hash_type);
    }
    tx.inputs[index].witness = vec![sig, script, control];
    Ok(())
}
