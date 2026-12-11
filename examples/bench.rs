//! Time key generation, signing and P2MR spend verification for each scheme.
//!
//!     cargo run --release --example bench -- [reps=50]
//!
//! Verification is the whole `p2mr::verify_input` (control block, sighash,
//! signature), the cost a node pays per input. Prints a Markdown table of
//! medians in microseconds, single thread. Exits 2 on bad arguments.

use std::time::Instant;

use k256::schnorr::SigningKey;
use tesseract_bitcoin::hash::framed;
use tesseract_bitcoin::leafbook::LeafBook;
use tesseract_bitcoin::p2mr::{self, verify_input, Tree};
use tesseract_bitcoin::pq::{Scheme, StatelessKey};
use tesseract_bitcoin::script;
use tesseract_bitcoin::spend::{sign_input, Signer};
use tesseract_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut};
use tesseract_bitcoin::wots::WotsKey;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time<T>(reps: usize, mut f: impl FnMut(usize) -> T) -> f64 {
    median(
        (0..reps)
            .map(|i| {
                let t = Instant::now();
                std::hint::black_box(f(i));
                t.elapsed().as_secs_f64() * 1e6
            })
            .collect(),
    )
}

fn payment() -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [1; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 90_000,
            script_pubkey: p2mr::script_pubkey(&[2; 32]),
        }],
        lock_time: 0,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let reps = match args.as_slice() {
        [] => 50,
        [r] => match r.parse::<usize>() {
            Ok(n) if (3..=1000).contains(&n) => n,
            _ => {
                eprintln!("bench: reps must be 3..1000\nusage: bench [reps=50]");
                std::process::exit(2)
            }
        },
        _ => {
            eprintln!("usage: bench [reps=50]");
            std::process::exit(2)
        }
    };
    let book_path = std::env::temp_dir().join(format!("tob-bench-{}", std::process::id()));
    let _ = std::fs::remove_file(&book_path);
    let mut book = LeafBook::open(&book_path).unwrap();

    println!("| Leaf | Signature (B) | Keygen (µs) | Sign (µs) | Verify spend (µs) |");
    println!("|---|---|---|---|---|");
    let schemes: [(&str, Option<Scheme>); 6] = [
        ("Schnorr (BIP 340)", None),
        ("SLH-DSA-SHAKE-128s", Some(Scheme::SlhDsaShake128s)),
        ("SLH-DSA-SHA2-128s", Some(Scheme::SlhDsaSha2_128s)),
        ("ML-DSA-44", Some(Scheme::MlDsa44)),
        ("WOTS+ n=16", Some(Scheme::Wots16)),
        ("WOTS+ n=32", Some(Scheme::Wots32)),
    ];
    for (name, scheme) in schemes {
        // SLH-DSA-s key generation and signing take tens to hundreds of ms: fewer reps.
        let slow = matches!(
            scheme,
            Some(Scheme::SlhDsaShake128s | Scheme::SlhDsaSha2_128s)
        );
        let r_slow = if slow { reps.clamp(3, 5) } else { reps };
        let seed = |i: usize| framed("bench/key", &[name.as_bytes(), &(i as u64).to_le_bytes()]);
        let keygen = match scheme {
            None => time(reps, |i| {
                SigningKey::from_bytes(&seed(i))
                    .unwrap()
                    .verifying_key()
                    .to_bytes()
            }),
            Some(Scheme::Wots16) => {
                time(reps, |i| WotsKey::<16>::from_secret(seed(i)).public_key())
            }
            Some(Scheme::Wots32) => {
                time(reps, |i| WotsKey::<32>::from_secret(seed(i)).public_key())
            }
            Some(s) => time(r_slow, |i| {
                StatelessKey::from_seed(s, &seed(i)).public_key()
            }),
        };
        // Sign one payment per rep (one-time keys: a fresh key each rep).
        let mut spends = Vec::new();
        let mut sign_us = Vec::new();
        for i in 0..r_slow {
            let (leaf, signer): (Vec<u8>, Signer) = match scheme {
                None => {
                    let k: &'static SigningKey =
                        Box::leak(Box::new(SigningKey::from_bytes(&seed(i)).unwrap()));
                    (
                        script::schnorr_leaf(&k.verifying_key().to_bytes().into()),
                        Signer::Schnorr(k),
                    )
                }
                Some(Scheme::Wots16) => {
                    let k: &'static WotsKey<16> =
                        Box::leak(Box::new(WotsKey::from_secret(seed(i))));
                    (
                        script::pq_leaf(Scheme::Wots16, &k.public_key()),
                        Signer::Wots16(k, book.reserve(&k.key_id()).unwrap()),
                    )
                }
                Some(Scheme::Wots32) => {
                    let k: &'static WotsKey<32> =
                        Box::leak(Box::new(WotsKey::from_secret(seed(i))));
                    (
                        script::pq_leaf(Scheme::Wots32, &k.public_key()),
                        Signer::Wots32(k, book.reserve(&k.key_id()).unwrap()),
                    )
                }
                Some(s) => {
                    let k: &'static StatelessKey =
                        Box::leak(Box::new(StatelessKey::from_seed(s, &seed(i))));
                    (script::pq_leaf(s, &k.public_key()), Signer::Stateless(k))
                }
            };
            let tree = Tree::leaf(leaf);
            let coin = TxOut {
                value: 100_000,
                script_pubkey: p2mr::script_pubkey(&tree.hash()),
            };
            let mut tx = payment();
            let t = Instant::now();
            sign_input(&mut tx, 0, std::slice::from_ref(&coin), &tree, 0, signer, 0).unwrap();
            sign_us.push(t.elapsed().as_secs_f64() * 1e6);
            spends.push((tx, coin));
        }
        let sig_len = spends[0].0.inputs[0].witness[0].len();
        let verify = time(reps, |i| {
            let (tx, coin) = &spends[i % spends.len()];
            verify_input(tx, 0, std::slice::from_ref(coin)).unwrap()
        });
        println!(
            "| {name} | {sig_len} | {keygen:.1} | {:.1} | {verify:.1} |",
            median(sign_us)
        );
    }
    let _ = std::fs::remove_file(&book_path);
}
