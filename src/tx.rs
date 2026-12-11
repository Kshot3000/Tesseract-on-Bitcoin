//! Bitcoin transactions: strict parsing and serialisation (BIP 144 witness format).

use crate::hash::{sha256, Hash};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    NonCanonicalCompactSize,
    TooLarge,
    BadSegwitFlag,
    WitnessWithoutInputs,
    AllWitnessesEmpty,
    TrailingBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: Hash,
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
}

/// No element anywhere in a transaction may claim more than a block's worth of bytes.
const MAX_LEN: u64 = 4_000_000;

pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// CompactSize, refusing non-minimal encodings and lengths over `MAX_LEN`.
    pub fn compact(&mut self) -> Result<u64, DecodeError> {
        let first = self.u8()?;
        let (v, min) = match first {
            0xfd => (
                u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
                0xfd,
            ),
            0xfe => (self.u32()? as u64, 0x1_0000),
            0xff => (self.u64()?, 0x1_0000_0000),
            x => return Ok(x as u64),
        };
        if v < min {
            return Err(DecodeError::NonCanonicalCompactSize);
        }
        if v > MAX_LEN {
            return Err(DecodeError::TooLarge);
        }
        Ok(v)
    }
    pub fn var_bytes(&mut self) -> Result<Vec<u8>, DecodeError> {
        let n = self.compact()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    pub fn is_empty(&self) -> bool {
        self.pos == self.b.len()
    }
}

pub fn write_compact(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

pub fn write_var_bytes(out: &mut Vec<u8>, b: &[u8]) {
    write_compact(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// A witness stack as it is serialised: item count, then each item with its length.
pub fn serialize_witness(w: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact(&mut out, w.len() as u64);
    for item in w {
        write_var_bytes(&mut out, item);
    }
    out
}

impl Transaction {
    pub fn parse(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let version = r.u32()?;
        let mut n_in = r.compact()?;
        let mut segwit = false;
        if n_in == 0 {
            if r.u8()? != 1 {
                return Err(DecodeError::BadSegwitFlag);
            }
            segwit = true;
            n_in = r.compact()?;
            if n_in == 0 {
                return Err(DecodeError::WitnessWithoutInputs);
            }
        }
        let mut inputs = Vec::new();
        for _ in 0..n_in {
            let txid: Hash = r.take(32)?.try_into().unwrap();
            let vout = r.u32()?;
            let script_sig = r.var_bytes()?;
            let sequence = r.u32()?;
            inputs.push(TxIn {
                prevout: OutPoint { txid, vout },
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }
        let n_out = r.compact()?;
        let mut outputs = Vec::new();
        for _ in 0..n_out {
            let value = r.u64()?;
            let script_pubkey = r.var_bytes()?;
            outputs.push(TxOut {
                value,
                script_pubkey,
            });
        }
        if segwit {
            for i in inputs.iter_mut() {
                let n = r.compact()?;
                for _ in 0..n {
                    i.witness.push(r.var_bytes()?);
                }
            }
            if inputs.iter().all(|i| i.witness.is_empty()) {
                return Err(DecodeError::AllWitnessesEmpty);
            }
        }
        let lock_time = r.u32()?;
        if !r.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }

    fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Serialise; with `witness` false, the legacy (txid) form.
    pub fn serialize(&self, witness: bool) -> Vec<u8> {
        let wit = witness && self.has_witness();
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        if wit {
            out.extend_from_slice(&[0, 1]);
        }
        write_compact(&mut out, self.inputs.len() as u64);
        for i in &self.inputs {
            out.extend_from_slice(&i.prevout.txid);
            out.extend_from_slice(&i.prevout.vout.to_le_bytes());
            write_var_bytes(&mut out, &i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.extend_from_slice(&o.value.to_le_bytes());
            write_var_bytes(&mut out, &o.script_pubkey);
        }
        if wit {
            for i in &self.inputs {
                out.extend(serialize_witness(&i.witness));
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// BIP 141 weight: 3 × stripped size + total size.
    pub fn weight(&self) -> usize {
        3 * self.serialize(false).len() + self.serialize(true).len()
    }

    pub fn txid(&self) -> Hash {
        let mut h = sha256(&sha256(&self.serialize(false)));
        h.reverse();
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_is_canonical() {
        for n in [0u64, 252, 253, 0xffff, 0x10000, 4_000_000] {
            let mut b = Vec::new();
            write_compact(&mut b, n);
            assert_eq!(Reader::new(&b).compact().unwrap(), n);
        }
        assert_eq!(
            Reader::new(&[0xfd, 0xfc, 0x00]).compact(),
            Err(DecodeError::NonCanonicalCompactSize)
        );
        assert_eq!(
            Reader::new(&[0xfe, 0xff, 0xff, 0xff, 0x7f]).compact(),
            Err(DecodeError::TooLarge)
        );
        assert_eq!(
            Reader::new(&[0xfd, 0x01]).compact(),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn roundtrip_and_refusals() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [7; 32],
                    vout: 1,
                },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![vec![1, 2], vec![]],
            }],
            outputs: vec![TxOut {
                value: 5000,
                script_pubkey: vec![0x52, 0x20, 0x11],
            }],
            lock_time: 9,
        };
        let b = tx.serialize(true);
        assert_eq!(Transaction::parse(&b).unwrap(), tx);
        let mut extra = b.clone();
        extra.push(0);
        assert_eq!(Transaction::parse(&extra), Err(DecodeError::TrailingBytes));
        for cut in 0..b.len() {
            assert!(Transaction::parse(&b[..cut]).is_err(), "cut {cut}");
        }
        // Stripped form: same txid both ways, weight = 3 * stripped + full.
        let stripped = tx.serialize(false);
        assert_eq!(tx.weight(), 3 * stripped.len() + b.len());
        let mut no_wit = Transaction::parse(&stripped).unwrap();
        assert_eq!(no_wit.txid(), tx.txid());
        no_wit.inputs[0].witness = vec![];
        assert_eq!(no_wit.serialize(true), stripped);
    }
}
