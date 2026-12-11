//! End-to-end post-quantum spends: build a P2MR output, sign a payment,
//! verify it, and check the bytes against the block-space model.

use k256::schnorr::SigningKey;
use tesseract_bitcoin::hash::framed;
use tesseract_bitcoin::leafbook::LeafBook;
use tesseract_bitcoin::p2mr::{self, verify_input, SpendError, Tree, Verified};
use tesseract_bitcoin::pq::{Scheme, StatelessKey};
use tesseract_bitcoin::script::{self, Template};
use tesseract_bitcoin::sighash::{SIGHASH_ALL, SIGHASH_SINGLE};
use tesseract_bitcoin::spend::{sign_input, Signer};
use tesseract_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut};
use tesseract_bitcoin::wots::WotsKey;

/// One input, two P2MR outputs: the paper's everyday payment.
fn payment() -> Transaction {
    let out = |tag: &str, value| TxOut {
        value,
        script_pubkey: p2mr::script_pubkey(&framed(tag, &[])),
    };
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: framed("test/prevout", &[]),
                vout: 1,
            },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![out("test/pay", 60_000), out("test/change", 39_000)],
        lock_time: 0,
    }
}

fn tmp_book(name: &str) -> LeafBook {
    let p = std::env::temp_dir().join(format!("tob-pqspend-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    LeafBook::open(&p).unwrap()
}

type MakeSigner = Box<dyn Fn(&mut LeafBook) -> Signer<'static>>;

/// Sign through a single-leaf tree with `scheme` and return (tx, coin).
fn signed(scheme: Scheme, hash_type: u8) -> (Transaction, TxOut) {
    let seed = framed("test/key", &[scheme.name().as_bytes()]);
    let (leaf, signer_key): (Vec<u8>, MakeSigner) = match scheme {
        Scheme::Wots16 => {
            let k: &'static WotsKey<16> = Box::leak(Box::new(WotsKey::from_secret(seed)));
            (
                script::pq_leaf(scheme, &k.public_key()),
                Box::new(move |b| Signer::Wots16(k, b.reserve(&k.key_id()).unwrap())),
            )
        }
        Scheme::Wots32 => {
            let k: &'static WotsKey<32> = Box::leak(Box::new(WotsKey::from_secret(seed)));
            (
                script::pq_leaf(scheme, &k.public_key()),
                Box::new(move |b| Signer::Wots32(k, b.reserve(&k.key_id()).unwrap())),
            )
        }
        _ => {
            let k: &'static StatelessKey =
                Box::leak(Box::new(StatelessKey::from_seed(scheme, &seed)));
            (
                script::pq_leaf(scheme, &k.public_key()),
                Box::new(move |_| Signer::Stateless(k)),
            )
        }
    };
    let tree = Tree::leaf(leaf);
    let coin = TxOut {
        value: 100_000,
        script_pubkey: p2mr::script_pubkey(&tree.hash()),
    };
    let mut tx = payment();
    let mut book = tmp_book(&format!("{}-{hash_type}", scheme.opcode()));
    sign_input(
        &mut tx,
        0,
        std::slice::from_ref(&coin),
        &tree,
        0,
        signer_key(&mut book),
        hash_type,
    )
    .unwrap();
    (tx, coin)
}

/// The spends table in results/blockspace.md: row name -> (witness bytes, tx weight).
fn model_rows() -> Vec<(String, usize, usize)> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/results/blockspace.md"
    ))
    .unwrap();
    let num = |c: &str| c.trim().replace(',', "").parse::<usize>().unwrap();
    text.split("## spends")
        .nth(1)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("| P2MR leaf"))
        .map(|l| {
            let c: Vec<&str> = l.trim_matches('|').split('|').collect();
            (c[0].trim().to_string(), num(c[1]), num(c[2]))
        })
        .collect()
}

#[test]
fn every_scheme_spends_and_matches_the_model_byte_for_byte() {
    let rows = model_rows();
    for (scheme, row) in [
        (Scheme::SlhDsaShake128s, "SLH-DSA-SHA2-128s"),
        (Scheme::SlhDsaSha2_128s, "SLH-DSA-SHA2-128s"),
        (Scheme::MlDsa44, "ML-DSA-44"),
        (Scheme::Wots16, "WOTS+ n=16"),
        (Scheme::Wots32, "WOTS+ n=32"),
    ] {
        let (tx, coin) = signed(scheme, 0);
        match verify_input(&tx, 0, std::slice::from_ref(&coin)) {
            Ok(Verified::Template(Template::PostQuantum(s, _))) => assert_eq!(s, scheme),
            other => panic!("{}: {other:?}", scheme.name()),
        }
        let wit = tesseract_bitcoin::tx::serialize_witness(&tx.inputs[0].witness).len();
        let (name, m_wit, m_weight) = rows
            .iter()
            .find(|r| r.0.contains(row))
            .unwrap_or_else(|| panic!("model row {row}"));
        assert_eq!(
            wit,
            *m_wit,
            "{}: witness bytes vs model row {name}",
            scheme.name()
        );
        assert_eq!(
            tx.weight(),
            *m_weight,
            "{}: tx weight vs model row {name}",
            scheme.name()
        );
    }
}

#[test]
fn schnorr_leaf_matches_bip360_and_the_model() {
    let sk = SigningKey::from_bytes(&framed("test/schnorr", &[])).unwrap();
    let xonly: [u8; 32] = sk.verifying_key().to_bytes().into();
    let tree = Tree::leaf(script::schnorr_leaf(&xonly));
    let coin = TxOut {
        value: 100_000,
        script_pubkey: p2mr::script_pubkey(&tree.hash()),
    };
    let mut tx = payment();
    sign_input(
        &mut tx,
        0,
        std::slice::from_ref(&coin),
        &tree,
        0,
        Signer::Schnorr(&sk),
        0,
    )
    .unwrap();
    assert!(verify_input(&tx, 0, &[coin]).is_ok());
    let wit = tesseract_bitcoin::tx::serialize_witness(&tx.inputs[0].witness).len();
    assert_eq!(wit, 103, "BIP 360's depth-zero CHECKSIG witness");
    let rows = model_rows();
    let r = rows.iter().find(|r| r.0.contains("Schnorr")).unwrap();
    assert_eq!((wit, tx.weight()), (r.1, r.2));
}

#[test]
fn hash_types_and_tampering() {
    for scheme in [Scheme::MlDsa44, Scheme::Wots16] {
        // An explicit hash type rides as one extra byte, as for Schnorr.
        let (tx, coin) = signed(scheme, SIGHASH_SINGLE);
        assert!(verify_input(&tx, 0, std::slice::from_ref(&coin)).is_ok());
        // Changing the hash-type byte changes the sighash: the signature fails.
        let mut t = tx.clone();
        *t.inputs[0].witness[0].last_mut().unwrap() = SIGHASH_ALL;
        assert_eq!(
            verify_input(&t, 0, std::slice::from_ref(&coin)),
            Err(SpendError::InvalidSignature)
        );
        // 0x00 may not be explicit; 0x80 is undefined.
        for bad in [0x00, 0x80] {
            let mut t = tx.clone();
            *t.inputs[0].witness[0].last_mut().unwrap() = bad;
            assert_eq!(
                verify_input(&t, 0, std::slice::from_ref(&coin)),
                Err(SpendError::InvalidHashType)
            );
        }
        // Paying someone else with the same signature fails.
        let mut t = tx.clone();
        t.outputs[0].value += 1;
        assert_eq!(
            verify_input(&t, 0, std::slice::from_ref(&coin)),
            Err(SpendError::InvalidSignature)
        );
        // An empty signature is a missing one.
        let mut t = tx.clone();
        t.inputs[0].witness[0].clear();
        assert_eq!(
            verify_input(&t, 0, std::slice::from_ref(&coin)),
            Err(SpendError::MissingSignature)
        );
    }
}

#[test]
fn a_pq_leaf_and_a_recovery_leaf_in_one_output() {
    // A post-quantum leaf next to a Schnorr leaf: either spends, at depth 1.
    let pq = StatelessKey::from_seed(Scheme::SlhDsaShake128s, &[3; 32]);
    let sk = SigningKey::from_bytes(&[4; 32]).unwrap();
    let xonly: [u8; 32] = sk.verifying_key().to_bytes().into();
    let tree = Tree::branch(
        Tree::leaf(script::pq_leaf(Scheme::SlhDsaShake128s, &pq.public_key())),
        Tree::leaf(script::schnorr_leaf(&xonly)),
    );
    let coin = TxOut {
        value: 100_000,
        script_pubkey: p2mr::script_pubkey(&tree.hash()),
    };
    for (leaf, signer) in [(0, Signer::Stateless(&pq)), (1, Signer::Schnorr(&sk))] {
        let mut tx = payment();
        sign_input(
            &mut tx,
            0,
            std::slice::from_ref(&coin),
            &tree,
            leaf,
            signer,
            0,
        )
        .unwrap();
        assert_eq!(
            tx.inputs[0].witness[2].len(),
            33,
            "control block at depth 1"
        );
        assert!(
            verify_input(&tx, 0, std::slice::from_ref(&coin)).is_ok(),
            "leaf {leaf}"
        );
        // The other leaf's control block does not fit this script.
        let other = tree.control_blocks()[1 - leaf].2.clone();
        let mut t = tx.clone();
        t.inputs[0].witness[2] = other;
        assert_eq!(
            verify_input(&t, 0, std::slice::from_ref(&coin)),
            Err(SpendError::WitnessProgramMismatch)
        );
    }
}

/// A small deterministic generator, so the mutation test is reproducible.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

#[test]
fn no_mutated_witness_is_accepted_and_none_panics() {
    let mut rng = Lcg(20261211);
    let mut rejected = 0;
    for scheme in [Scheme::Wots16, Scheme::MlDsa44, Scheme::SlhDsaShake128s] {
        let (tx, coin) = signed(scheme, 0);
        let iters = if scheme == Scheme::SlhDsaShake128s {
            60
        } else {
            400
        };
        for _ in 0..iters {
            let mut t = tx.clone();
            let w = &mut t.inputs[0].witness;
            match rng.next() % 5 {
                0 | 1 => {
                    // Flip one bit somewhere in the witness.
                    let item = (rng.next() as usize) % w.len();
                    if w[item].is_empty() {
                        continue;
                    }
                    let pos = (rng.next() as usize) % w[item].len();
                    w[item][pos] ^= 1 << (rng.next() % 8);
                }
                2 => {
                    // Truncate an item.
                    let item = (rng.next() as usize) % w.len();
                    let n = w[item].len();
                    w[item].truncate((rng.next() as usize) % n.max(1));
                }
                3 => {
                    // Drop or duplicate an item.
                    let item = (rng.next() as usize) % w.len();
                    if rng.next() % 2 == 0 {
                        w.remove(item);
                    } else {
                        let x = w[item].clone();
                        w.insert(item, x);
                    }
                }
                _ => {
                    // Append an annex-looking or random item.
                    let len = (rng.next() % 40) as usize;
                    let mut x: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                    if rng.next() % 2 == 0 {
                        x.insert(0, 0x50);
                    }
                    w.push(x);
                }
            }
            if t == tx {
                continue;
            }
            let r = verify_input(&t, 0, std::slice::from_ref(&coin));
            // An appended annex is the one change a signature does not cover
            // by position alone; it still changes the sighash, so it must fail.
            assert!(
                r.is_err(),
                "{}: mutated witness accepted: {r:?}",
                scheme.name()
            );
            rejected += 1;
        }
    }
    assert!(rejected > 700, "{rejected}");
}
