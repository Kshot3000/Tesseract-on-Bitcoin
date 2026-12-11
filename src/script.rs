//! Leaf scripts: `<public key> OP_CHECKSIG` (BIP 340 Schnorr) and
//! `<public key> <post-quantum opcode>` (see [`crate::pq`]).
//!
//! Parsing is strict: one minimal push of exactly the scheme's key length,
//! then the opcode, then nothing. Anything else is not a template.

use crate::pq::Scheme;

pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Template {
    Schnorr([u8; 32]),
    PostQuantum(Scheme, Vec<u8>),
}

/// A minimal push of `data`.
pub fn push(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut s = Vec::with_capacity(n + 3);
    match n {
        0..=75 => s.push(n as u8),
        76..=255 => s.extend([OP_PUSHDATA1, n as u8]),
        256..=65535 => {
            s.push(OP_PUSHDATA2);
            s.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => panic!("push too large"),
    }
    s.extend_from_slice(data);
    s
}

pub fn schnorr_leaf(xonly: &[u8; 32]) -> Vec<u8> {
    let mut s = push(xonly);
    s.push(OP_CHECKSIG);
    s
}

pub fn pq_leaf(scheme: Scheme, pk: &[u8]) -> Vec<u8> {
    assert_eq!(pk.len(), scheme.pk_len(), "{} key length", scheme.name());
    let mut s = push(pk);
    s.push(scheme.opcode());
    s
}

/// Read one minimal push at the start of `s`: (data, rest).
fn read_push(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&op, rest) = s.split_first()?;
    let (n, rest) = match op {
        1..=75 => (op as usize, rest),
        OP_PUSHDATA1 => {
            let (&n, rest) = rest.split_first()?;
            if n < 76 {
                return None;
            }
            (n as usize, rest)
        }
        OP_PUSHDATA2 => {
            let n = u16::from_le_bytes(rest.get(..2)?.try_into().unwrap()) as usize;
            if n < 256 {
                return None;
            }
            (n, &rest[2..])
        }
        _ => return None,
    };
    Some((rest.get(..n)?, &rest[n..]))
}

pub fn parse(script: &[u8]) -> Option<Template> {
    let (data, rest) = read_push(script)?;
    let [op] = rest else {
        return None;
    };
    if *op == OP_CHECKSIG {
        return Some(Template::Schnorr(data.try_into().ok()?));
    }
    let scheme = Scheme::from_opcode(*op)?;
    (data.len() == scheme.pk_len()).then(|| Template::PostQuantum(scheme, data.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::ALL;

    #[test]
    fn templates_roundtrip() {
        assert_eq!(
            parse(&schnorr_leaf(&[3; 32])),
            Some(Template::Schnorr([3; 32]))
        );
        for s in ALL {
            let pk = vec![9u8; s.pk_len()];
            let leaf = pq_leaf(s, &pk);
            assert_eq!(
                parse(&leaf),
                Some(Template::PostQuantum(s, pk)),
                "{}",
                s.name()
            );
            assert!(parse(&leaf[..leaf.len() - 1]).is_none());
            let mut extra = leaf.clone();
            extra.push(0x75);
            assert!(parse(&extra).is_none());
        }
    }

    #[test]
    fn non_minimal_and_wrong_length_pushes_are_not_templates() {
        // 32 bytes via PUSHDATA1 is not minimal.
        let mut s = vec![OP_PUSHDATA1, 32];
        s.extend([1u8; 32]);
        s.push(OP_CHECKSIG);
        assert!(parse(&s).is_none());
        // A 33-byte key in front of OP_CHECKSIG, a 31-byte key in front of 0x7f.
        let mut s = push(&[2u8; 33]);
        s.push(OP_CHECKSIG);
        assert!(parse(&s).is_none());
        let mut s = push(&[2u8; 31]);
        s.push(0x7f);
        assert!(parse(&s).is_none());
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x4d, 0x01]).is_none());
    }

    #[test]
    fn leaf_sizes_match_the_model() {
        // model/blockspace.py: push opcode + key + 1 opcode byte.
        assert_eq!(schnorr_leaf(&[0; 32]).len(), 34);
        assert_eq!(pq_leaf(Scheme::SlhDsaShake128s, &[0; 32]).len(), 34);
        assert_eq!(pq_leaf(Scheme::MlDsa44, &[0; 1312]).len(), 1316);
        assert_eq!(pq_leaf(Scheme::Wots16, &[0; 32]).len(), 34);
        assert_eq!(pq_leaf(Scheme::Wots32, &[0; 64]).len(), 66);
    }
}
