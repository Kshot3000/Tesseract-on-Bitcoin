//! Segwit addresses: Bech32 (version 0) and Bech32m (version 1+), BIP 173/350.
//! P2MR outputs are version 2, so their addresses start `bc1z` / `tb1z`.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    MixedCase,
    NoSeparator,
    BadHrp,
    TooLong,
    BadCharacter,
    BadChecksum,
    BadVersion,
    BadProgramLength,
    BadPadding,
}

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ *v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.iter().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.iter().map(|c| c & 31));
    v
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv = (1u32 << to) - 1;
    for &v in data {
        if (v as u32) >> from != 0 {
            return None;
        }
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

/// Encode a witness program as a segwit address.
pub fn encode(hrp: &str, version: u8, program: &[u8]) -> String {
    assert!(version <= 16, "witness version");
    let mut data = vec![version];
    data.extend(convert_bits(program, 8, 5, true).unwrap());
    let constant = if version == 0 { 1 } else { BECH32M_CONST };
    let mut values = hrp_expand(hrp.as_bytes());
    values.extend(&data);
    values.extend([0u8; 6]);
    let pm = polymod(&values) ^ constant;
    let mut s = String::from(hrp);
    s.push('1');
    for d in data
        .iter()
        .copied()
        .chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8))
    {
        s.push(CHARSET[d as usize] as char);
    }
    s
}

/// Decode a segwit address, checking it against the expected human-readable part.
/// Returns (witness version, program).
pub fn decode(expected_hrp: &str, addr: &str) -> Result<(u8, Vec<u8>), AddressError> {
    if addr.len() > 90 {
        return Err(AddressError::TooLong);
    }
    let has_lower = addr.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(AddressError::MixedCase);
    }
    let lower = addr.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or(AddressError::NoSeparator)?;
    let (hrp, rest) = (&lower[..pos], &lower[pos + 1..]);
    if hrp.is_empty() || hrp != expected_hrp || hrp.bytes().any(|c| !(33..=126).contains(&c)) {
        return Err(AddressError::BadHrp);
    }
    if rest.len() < 6 {
        return Err(AddressError::BadChecksum);
    }
    let mut data = Vec::with_capacity(rest.len());
    for c in rest.bytes() {
        let v = CHARSET
            .iter()
            .position(|&x| x == c)
            .ok_or(AddressError::BadCharacter)?;
        data.push(v as u8);
    }
    let mut values = hrp_expand(hrp.as_bytes());
    values.extend(&data);
    let pm = polymod(&values);
    let payload = &data[..data.len() - 6];
    let version = *payload.first().ok_or(AddressError::BadProgramLength)?;
    if version > 16 {
        return Err(AddressError::BadVersion);
    }
    let constant = if version == 0 { 1 } else { BECH32M_CONST };
    if pm != constant {
        return Err(AddressError::BadChecksum);
    }
    let program = convert_bits(&payload[1..], 5, 8, false).ok_or(AddressError::BadPadding)?;
    if program.len() < 2
        || program.len() > 40
        || (version == 0 && program.len() != 20 && program.len() != 32)
    {
        return Err(AddressError::BadProgramLength);
    }
    Ok((version, program))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, unhex};

    /// BIP 350 "Test vectors for v0-v16 native segregated witness addresses".
    #[test]
    fn bip350_valid_addresses() {
        let cases = [
            ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
            ("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"),
            ("BC1SW50QGDZ25J", "6002751e"),
            ("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"),
            ("tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
            ("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
            ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        ];
        for (addr, spk) in cases {
            let hrp = &addr.to_ascii_lowercase()[..2];
            let (v, prog) = decode(hrp, addr).unwrap_or_else(|e| panic!("{addr}: {e:?}"));
            let spk = unhex(spk).unwrap();
            let op = if v == 0 { 0 } else { 0x50 + v };
            let mut want = vec![op, prog.len() as u8];
            want.extend(&prog);
            assert_eq!(hex(&want), hex(&spk), "{addr}");
            assert_eq!(encode(hrp, v, &prog), addr.to_ascii_lowercase());
        }
    }

    #[test]
    fn bip350_invalid_addresses() {
        let cases = [
            (
                "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
                "bc",
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
                "bc",
            ),
            (
                "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
                "tb",
            ),
            (
                "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
                "bc",
            ),
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", "bc"),
            (
                "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
                "tb",
            ),
            (
                "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
                "bc",
            ),
            (
                "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
                "bc",
            ),
            ("bc1pw5dgrnzv", "bc"),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
                "bc",
            ),
            ("BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", "bc"),
            (
                "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
                "tb",
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
                "bc",
            ),
            (
                "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
                "tb",
            ),
            ("bc1gmk9yu", "bc"),
        ];
        for (addr, hrp) in cases {
            assert!(decode(hrp, addr).is_err(), "{addr} should be rejected");
        }
    }
}
