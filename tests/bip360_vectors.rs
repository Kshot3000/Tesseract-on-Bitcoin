//! This crate against BIP 360's own test vectors (tests/vectors/bip360).

use serde_json::Value;
use tesseract_bitcoin::hash::{hex, unhex};
use tesseract_bitcoin::p2mr::{self, verify_input, SpendError, Tree, Verified};
use tesseract_bitcoin::pq::{Scheme, StatelessKey};
use tesseract_bitcoin::script::{self, Template};
use tesseract_bitcoin::sighash::script_path_message;
use tesseract_bitcoin::tx::{Transaction, TxOut};

fn load(name: &str) -> Value {
    use serde::Deserialize;
    let path = format!("{}/tests/vectors/bip360/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    // The spending vectors hold a depth-129 script tree: past serde_json's default limit.
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    Value::deserialize(&mut de).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

/// A vector's script tree: an object is a leaf, a two-element array a branch.
fn tree(v: &Value) -> Option<Tree> {
    match v {
        Value::Object(o) => Some(Tree::Leaf {
            version: o["leafVersion"].as_u64().unwrap() as u8,
            script: bytes(&o["script"]),
        }),
        Value::Array(a) if a.len() == 2 => Some(Tree::branch(tree(&a[0])?, tree(&a[1])?)),
        _ => None,
    }
}

/// Leaves with their ids, left to right, as the vectors number them.
fn leaves(v: &Value, out: &mut Vec<Value>) {
    match v {
        Value::Object(_) => out.push(v.clone()),
        Value::Array(a) => a.iter().for_each(|x| leaves(x, out)),
        _ => {}
    }
}

fn check_construction(file: &str) -> (usize, usize) {
    let d = load(file);
    let (mut ok, mut pq_keys) = (0, 0);
    for v in d["test_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let given = &v["given"];
        let exp = &v["expected"];
        if let Some(err) = exp.get("error") {
            // P2MR has no internal key and needs at least one leaf.
            let has_key = given.get("internalPubkey").is_some();
            let t = given.get("scriptTree").and_then(tree);
            assert!(has_key || t.is_none(), "{id}: expected error {err}");
            ok += 1;
            continue;
        }
        let t = tree(&given["scriptTree"]).unwrap_or_else(|| panic!("{id}: tree"));
        let root = t.hash();
        let inter = &v["intermediary"];
        assert_eq!(
            hex(&root),
            inter["merkleRoot"].as_str().unwrap(),
            "{id}: root"
        );
        let cbs = t.control_blocks();
        let want_lh: Vec<&str> = inter["leafHashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let got_lh: Vec<String> = cbs
            .iter()
            .map(|(ver, s, _)| hex(&p2mr::leaf_hash(*ver, s)))
            .collect();
        assert_eq!(got_lh, want_lh, "{id}: leaf hashes");
        assert_eq!(
            hex(&p2mr::script_pubkey(&root)),
            exp["scriptPubKey"].as_str().unwrap(),
            "{id}: spk"
        );
        assert_eq!(
            p2mr::address("bc", &root),
            exp["bip350Address"].as_str().unwrap(),
            "{id}: address"
        );
        let want_cb: Vec<&str> = exp["scriptPathControlBlocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let got_cb: Vec<String> = cbs.iter().map(|(_, _, c)| hex(c)).collect();
        assert_eq!(got_cb, want_cb, "{id}: control blocks");

        // Post-quantum leaves: `<32-byte key> 0x7f` with a 64-byte private key.
        let mut ls = Vec::new();
        leaves(&given["scriptTree"], &mut ls);
        for leaf in ls {
            let Some(sk) = leaf.get("priv_key") else {
                continue;
            };
            // Every such leaf ends `<32-byte key> 0x7f`; some have a timelock or
            // hashlock in front, which this crate's templates do not cover.
            let script = bytes(&leaf["script"]);
            let n = script.len();
            assert!(
                n >= 34 && script[n - 34] == 0x20 && script[n - 1] == 0x7f,
                "{id}: leaf {}",
                leaf["id"]
            );
            let pk = script[n - 33..n - 1].to_vec();
            if n == 34 {
                assert_eq!(
                    script::parse(&script),
                    Some(Template::PostQuantum(Scheme::SlhDsaShake128s, pk.clone())),
                    "{id}: template"
                );
            }
            let sk: [u8; 64] = bytes(sk).try_into().unwrap();
            let key = StatelessKey::shake_from_bytes(&sk).expect("SLH-DSA-SHAKE-128s private key");
            assert_eq!(
                key.public_key(),
                pk,
                "{id}: private key matches the leaf's public key"
            );
            let sig = key.sign(&root);
            assert!(
                Scheme::SlhDsaShake128s.verify(&pk, &sig, &root),
                "{id}: SLH-DSA sign/verify"
            );
            pq_keys += 1;
        }
        ok += 1;
    }
    (ok, pq_keys)
}

#[test]
fn construction_vectors() {
    let (n, _) = check_construction("p2mr_construction.json");
    assert!(n >= 8, "{n} vectors");
}

#[test]
fn post_quantum_construction_vectors_are_slh_dsa_keys() {
    let (n, keys) = check_construction("p2mr_pqc_construction.json");
    assert!(n >= 7, "{n} vectors");
    assert!(keys >= 10, "{keys} SLH-DSA keys checked");
}

fn prevouts(list: &Value) -> Vec<TxOut> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: u["amountSats"].as_u64().unwrap(),
            script_pubkey: bytes(&u["scriptPubKey"]),
        })
        .collect()
}

#[test]
fn spending_vectors_sighashes_and_signed_transactions() {
    let d = load("p2mr_spending.json");
    let (mut msgs, mut verified) = (0, 0);
    for group in d["scriptPathSpending"].as_array().unwrap() {
        let unsigned = Transaction::parse(&bytes(&group["given"]["rawUnsignedTx"])).unwrap();
        let prev = prevouts(&group["given"]["utxosSpent"]);
        let signed = Transaction::parse(&bytes(&group["auxiliary"]["fullySignedTx"])).unwrap();
        for inp in group["inputSpending"].as_array().unwrap() {
            let g = &inp["given"];
            let idx = g["txinIndex"].as_u64().unwrap() as usize;
            let inter = &inp["intermediary"];
            if let Some(ht) = g["hashType"].as_u64() {
                let annex = g["annex"].as_str().map(|a| unhex(a).unwrap());
                let lh: [u8; 32] = bytes(&inter["leafHash"]).try_into().unwrap();
                let m = script_path_message(
                    &unsigned,
                    idx,
                    &prev,
                    ht as u8,
                    &lh,
                    annex.as_deref(),
                    u32::MAX,
                )
                .unwrap();
                assert_eq!(
                    hex(&m),
                    inter["sigMsg"].as_str().unwrap(),
                    "input {idx}: sigMsg"
                );
                let sh = tesseract_bitcoin::hash::tagged_hash("TapSighash", &[&m]);
                assert_eq!(
                    hex(&sh),
                    inter["sigHash"].as_str().unwrap(),
                    "input {idx}: sigHash"
                );
                msgs += 1;
            }
            let want: Vec<&str> = inp["expected"]["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            let got: Vec<String> = signed.inputs[idx].witness.iter().map(|w| hex(w)).collect();
            assert_eq!(got, want, "input {idx}: witness");
            match verify_input(&signed, idx, &prev) {
                Ok(Verified::Template(Template::Schnorr(_)))
                | Ok(Verified::UnknownLeafVersion(_)) => verified += 1,
                other => panic!("input {idx}: {other:?}"),
            }
        }
    }
    assert_eq!(msgs, 10);
    assert_eq!(verified, 12);
}

#[test]
fn invalid_spending_vectors_fail_for_the_stated_reason() {
    let d = load("p2mr_spending.json");
    let mut n = 0;
    for v in d["invalidSpending"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let tx = Transaction::parse(&bytes(&v["given"]["rawTx"])).unwrap();
        let prev = prevouts(&Value::Array(vec![v["given"]["utxoSpent"].clone()]));
        let want = match v["expected"]["error"].as_str().unwrap() {
            "invalid signature" => SpendError::InvalidSignature,
            "witness program mismatch" => SpendError::WitnessProgramMismatch,
            "invalid control byte" => SpendError::InvalidControlByte,
            "fewer than two witness elements" => SpendError::FewerThanTwoElements,
            "annex with fewer than two remaining witness elements" => {
                SpendError::AnnexWithTooFewElements
            }
            "invalid control block size" => SpendError::InvalidControlBlockSize,
            "empty witness" => SpendError::EmptyWitness,
            "invalid hash type" => SpendError::InvalidHashType,
            "missing signature" => SpendError::MissingSignature,
            e => panic!("{id}: unmapped error {e}"),
        };
        assert_eq!(verify_input(&tx, 0, &prev), Err(want), "{id}");
        n += 1;
    }
    assert_eq!(n, 11);
}
