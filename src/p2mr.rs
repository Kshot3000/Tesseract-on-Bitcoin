//! Pay-to-Merkle-Root (BIP 360): script trees, outputs, control blocks, and
//! spend verification with post-quantum leaf scripts.
//!
//! [`verify_input`] follows BIP 360's Script Validation rules for the
//! witness, the annex and the control block. For leaf version 0xc0 it runs
//! the leaf through [`crate::script::Template`]: the single-key templates
//! this crate understands (BIP 340 Schnorr, and the post-quantum checks in
//! [`crate::pq`]). It is not a tapscript interpreter: any other 0xc0 script
//! returns [`SpendError::UnsupportedScript`] rather than a verdict. Unknown
//! leaf versions succeed, as BIP 341 and 360 require.

use k256::schnorr::{Signature, VerifyingKey};

use crate::bech32;
use crate::hash::{tagged_hash, Hash};
use crate::script::{self, Template};
use crate::sighash::{script_path_sighash, valid_hash_type, SighashError};
use crate::tx::{write_var_bytes, Transaction, TxOut};

pub const LEAF_VERSION_TAPSCRIPT: u8 = 0xc0;
pub const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tree {
    Leaf { version: u8, script: Vec<u8> },
    Branch(Box<Tree>, Box<Tree>),
}

impl Tree {
    pub fn leaf(script: Vec<u8>) -> Self {
        Tree::Leaf {
            version: LEAF_VERSION_TAPSCRIPT,
            script,
        }
    }

    pub fn branch(a: Tree, b: Tree) -> Self {
        Tree::Branch(Box::new(a), Box::new(b))
    }

    /// A balanced tree over `leaves` (left-heavy when the count is odd).
    pub fn balanced(mut leaves: Vec<Tree>) -> Option<Self> {
        match leaves.len() {
            0 => None,
            1 => leaves.pop(),
            n => {
                let right = leaves.split_off(n.div_ceil(2));
                Some(Tree::branch(
                    Tree::balanced(leaves)?,
                    Tree::balanced(right)?,
                ))
            }
        }
    }

    pub fn hash(&self) -> Hash {
        match self {
            Tree::Leaf { version, script } => leaf_hash(*version, script),
            Tree::Branch(a, b) => branch_hash(&a.hash(), &b.hash()),
        }
    }

    /// Every leaf with its control block, left to right.
    pub fn control_blocks(&self) -> Vec<(u8, Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        self.walk(&mut Vec::new(), &mut out);
        out
    }

    fn walk(&self, path: &mut Vec<Hash>, out: &mut Vec<(u8, Vec<u8>, Vec<u8>)>) {
        match self {
            Tree::Leaf { version, script } => {
                let mut cb = vec![version | 1];
                for h in path.iter().rev() {
                    cb.extend_from_slice(h);
                }
                out.push((*version, script.clone(), cb));
            }
            Tree::Branch(a, b) => {
                path.push(b.hash());
                a.walk(path, out);
                path.pop();
                path.push(a.hash());
                b.walk(path, out);
                path.pop();
            }
        }
    }
}

pub fn leaf_hash(version: u8, script: &[u8]) -> Hash {
    let mut b = vec![version];
    write_var_bytes(&mut b, script);
    tagged_hash("TapLeaf", &[&b])
}

pub fn branch_hash(a: &Hash, b: &Hash) -> Hash {
    if a <= b {
        tagged_hash("TapBranch", &[a, b])
    } else {
        tagged_hash("TapBranch", &[b, a])
    }
}

/// `OP_2 <32-byte root>`: SegWit version 2.
pub fn script_pubkey(root: &Hash) -> Vec<u8> {
    let mut s = vec![0x52, 0x20];
    s.extend_from_slice(root);
    s
}

pub fn address(hrp: &str, root: &Hash) -> String {
    bech32::encode(hrp, 2, root)
}

/// The Merkle root a P2MR scriptPubKey commits to, if it is one.
pub fn program(spk: &[u8]) -> Option<Hash> {
    match spk {
        [0x52, 0x20, rest @ ..] if rest.len() == 32 => Some(rest.try_into().unwrap()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendError {
    NotP2mr,
    EmptyWitness,
    FewerThanTwoElements,
    AnnexWithTooFewElements,
    InvalidControlBlockSize,
    InvalidControlByte,
    WitnessProgramMismatch,
    MissingSignature,
    InvalidHashType,
    InvalidSignature,
    WrongStackSize,
    UnsupportedScript,
    Sighash(SighashError),
}

impl From<SighashError> for SpendError {
    fn from(e: SighashError) -> Self {
        match e {
            SighashError::InvalidHashType => SpendError::InvalidHashType,
            e => SpendError::Sighash(e),
        }
    }
}

/// What a successful verification ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verified {
    /// An unknown leaf version: succeeds unconditionally (soft-fork space).
    UnknownLeafVersion(u8),
    Template(Template),
}

/// Split a signature into (bare signature, hash type) by BIP 342's rule:
/// exactly `len` bytes means SIGHASH_DEFAULT; `len + 1` means the last byte
/// is the hash type, which may not be 0x00.
fn split_sig(sig: &[u8], len: usize) -> Result<(&[u8], u8), SpendError> {
    if sig.is_empty() {
        return Err(SpendError::MissingSignature);
    }
    if sig.len() == len {
        Ok((sig, 0))
    } else if sig.len() == len + 1 {
        let t = sig[len];
        if t == 0 || !valid_hash_type(t) {
            return Err(SpendError::InvalidHashType);
        }
        Ok((&sig[..len], t))
    } else {
        Err(SpendError::InvalidSignature)
    }
}

/// Verify input `index` of `tx`, spending `prevouts[index]`, a P2MR output.
pub fn verify_input(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<Verified, SpendError> {
    let spent = prevouts
        .get(index)
        .ok_or(SpendError::Sighash(SighashError::InputIndexOutOfRange))?;
    let root = program(&spent.script_pubkey).ok_or(SpendError::NotP2mr)?;
    let input = tx
        .inputs
        .get(index)
        .ok_or(SpendError::Sighash(SighashError::InputIndexOutOfRange))?;
    let mut stack: Vec<&[u8]> = input.witness.iter().map(|w| w.as_slice()).collect();
    if stack.is_empty() {
        return Err(SpendError::EmptyWitness);
    }
    if stack.len() < 2 {
        return Err(SpendError::FewerThanTwoElements);
    }
    let annex = if stack.last().unwrap().first() == Some(&0x50) {
        let a = stack.pop().unwrap();
        if stack.len() < 2 {
            return Err(SpendError::AnnexWithTooFewElements);
        }
        Some(a)
    } else {
        None
    };
    let control = stack.pop().unwrap();
    let leaf_script = stack.pop().unwrap();
    if control.is_empty() || (control.len() - 1) % 32 != 0 || (control.len() - 1) / 32 > MAX_DEPTH {
        return Err(SpendError::InvalidControlBlockSize);
    }
    if control[0] & 1 != 1 {
        return Err(SpendError::InvalidControlByte);
    }
    let version = control[0] & 0xfe;
    let lh = leaf_hash(version, leaf_script);
    let mut k = lh;
    for node in control[1..].chunks(32) {
        k = branch_hash(&k, node.try_into().unwrap());
    }
    if k != root {
        return Err(SpendError::WitnessProgramMismatch);
    }
    if version != LEAF_VERSION_TAPSCRIPT {
        return Ok(Verified::UnknownLeafVersion(version));
    }
    let template = script::parse(leaf_script).ok_or(SpendError::UnsupportedScript)?;
    if stack.len() != 1 {
        return Err(if stack.is_empty() {
            SpendError::MissingSignature
        } else {
            SpendError::WrongStackSize
        });
    }
    let sig = stack[0];
    match &template {
        Template::Schnorr(xonly) => {
            let (bare, ht) = split_sig(sig, 64)?;
            let sighash = script_path_sighash(tx, index, prevouts, ht, &lh, annex)?;
            let vk = VerifyingKey::from_bytes(xonly).map_err(|_| SpendError::InvalidSignature)?;
            let s = Signature::try_from(bare).map_err(|_| SpendError::InvalidSignature)?;
            vk.verify_raw(&sighash, &s)
                .map_err(|_| SpendError::InvalidSignature)?;
        }
        Template::PostQuantum(scheme, pk) => {
            let (bare, ht) = split_sig(sig, scheme.sig_len())?;
            let sighash = script_path_sighash(tx, index, prevouts, ht, &lh, annex)?;
            if !scheme.verify(pk, bare, &sighash) {
                return Err(SpendError::InvalidSignature);
            }
        }
    }
    Ok(Verified::Template(template))
}

/// The witness for a one-signature leaf spend: `[sig, script, control]`.
pub fn witness(sig: Vec<u8>, script: Vec<u8>, control: Vec<u8>) -> Vec<Vec<u8>> {
    vec![sig, script, control]
}
