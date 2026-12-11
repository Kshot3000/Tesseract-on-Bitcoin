//! The BIP 341 signature message for a script-path spend.
//!
//! P2MR (BIP 360) spends use exactly tapscript's message: `ext_flag = 1`,
//! with the tapleaf hash, key version 0 and the last executed
//! OP_CODESEPARATOR position. Post-quantum signatures in this crate sign the
//! same 32-byte sighash a Schnorr signature would.

use crate::hash::{sha256, tagged_hash, Hash};
use crate::tx::{serialize_witness, write_var_bytes, Transaction, TxOut};

pub const SIGHASH_DEFAULT: u8 = 0x00;
pub const SIGHASH_ALL: u8 = 0x01;
pub const SIGHASH_NONE: u8 = 0x02;
pub const SIGHASH_SINGLE: u8 = 0x03;
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighashError {
    InvalidHashType,
    InputIndexOutOfRange,
    PrevoutCountMismatch,
    SingleWithoutOutput,
}

pub fn valid_hash_type(t: u8) -> bool {
    matches!(t, 0x00..=0x03 | 0x81..=0x83)
}

fn sha_of(f: impl Fn(&mut Vec<u8>)) -> Hash {
    let mut b = Vec::new();
    f(&mut b);
    sha256(&b)
}

fn ser_output(b: &mut Vec<u8>, o: &TxOut) {
    b.extend_from_slice(&o.value.to_le_bytes());
    write_var_bytes(b, &o.script_pubkey);
}

/// The script-path spend message, epoch byte included, as BIP 341 hashes it.
pub fn script_path_message(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    hash_type: u8,
    leaf_hash: &Hash,
    annex: Option<&[u8]>,
    codesep_pos: u32,
) -> Result<Vec<u8>, SighashError> {
    if !valid_hash_type(hash_type) {
        return Err(SighashError::InvalidHashType);
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(SighashError::PrevoutCountMismatch);
    }
    let input = tx
        .inputs
        .get(index)
        .ok_or(SighashError::InputIndexOutOfRange)?;
    let out_type = if hash_type == SIGHASH_DEFAULT {
        SIGHASH_ALL
    } else {
        hash_type & 3
    };
    let acp = hash_type & SIGHASH_ANYONECANPAY != 0;

    let mut m = vec![0x00, hash_type]; // epoch 0, hash_type
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&tx.lock_time.to_le_bytes());
    if !acp {
        m.extend(sha_of(|b| {
            for i in &tx.inputs {
                b.extend_from_slice(&i.prevout.txid);
                b.extend_from_slice(&i.prevout.vout.to_le_bytes());
            }
        }));
        m.extend(sha_of(|b| {
            for p in prevouts {
                b.extend_from_slice(&p.value.to_le_bytes());
            }
        }));
        m.extend(sha_of(|b| {
            for p in prevouts {
                write_var_bytes(b, &p.script_pubkey);
            }
        }));
        m.extend(sha_of(|b| {
            for i in &tx.inputs {
                b.extend_from_slice(&i.sequence.to_le_bytes());
            }
        }));
    }
    if out_type == SIGHASH_ALL {
        m.extend(sha_of(|b| {
            for o in &tx.outputs {
                ser_output(b, o);
            }
        }));
    }
    let ext_flag = 1u8;
    m.push(ext_flag * 2 + annex.is_some() as u8);
    if acp {
        m.extend_from_slice(&input.prevout.txid);
        m.extend_from_slice(&input.prevout.vout.to_le_bytes());
        m.extend_from_slice(&prevouts[index].value.to_le_bytes());
        write_var_bytes(&mut m, &prevouts[index].script_pubkey);
        m.extend_from_slice(&input.sequence.to_le_bytes());
    } else {
        m.extend_from_slice(&(index as u32).to_le_bytes());
    }
    if let Some(a) = annex {
        m.extend(sha_of(|b| write_var_bytes(b, a)));
    }
    if out_type == SIGHASH_SINGLE {
        let o = tx
            .outputs
            .get(index)
            .ok_or(SighashError::SingleWithoutOutput)?;
        m.extend(sha_of(|b| ser_output(b, o)));
    }
    m.extend_from_slice(leaf_hash);
    m.push(0x00); // key_version
    m.extend_from_slice(&codesep_pos.to_le_bytes());
    Ok(m)
}

/// `hash_TapSighash(message)`: what every signature in a P2MR leaf signs.
pub fn script_path_sighash(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    hash_type: u8,
    leaf_hash: &Hash,
    annex: Option<&[u8]>,
) -> Result<Hash, SighashError> {
    let m = script_path_message(tx, index, prevouts, hash_type, leaf_hash, annex, u32::MAX)?;
    Ok(tagged_hash("TapSighash", &[&m]))
}

/// Size of a witness stack once serialised (count prefix included).
pub fn witness_size(w: &[Vec<u8>]) -> usize {
    serialize_witness(w).len()
}
