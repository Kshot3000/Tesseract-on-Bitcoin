//! A forged post-quantum spend, built from a fee bump.
//!
//! A victim's coin sits in a P2MR output whose leaf is a WOTS+ n=16 key. The
//! victim signs a payment, then fee-bumps it by signing a second transaction
//! with the same key: `--sigs` signatures in all. A wallet with a leaf book
//! refuses the second signature; this one does not. The attacker sees the
//! signatures in the mempool, writes a transaction paying itself, and varies
//! the lock time, its own output amount and, if those run out, which of
//! its own addresses it pays, until the sighash's digits all
//! sit at or above what the signatures revealed (white paper §6,
//! Proposition 1). It then completes the forged signature by hashing forward
//! and checks the forged spend with this crate's own verifier.
//!
//! No quantum computer, no network: everything is in memory, on made-up coins.
//!
//!     cargo run --release --example forge -- [sigs=2] [threads=all] [seed=1]
//!
//! Prints one line of `key=value` results; exits 2 on bad arguments.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tesseract_bitcoin::hash::{framed, sha256, Hash};
use tesseract_bitcoin::leafbook::{LeafBook, LeafBookError};
use tesseract_bitcoin::p2mr::{self, verify_input, Tree};
use tesseract_bitcoin::pq::Scheme;
use tesseract_bitcoin::script;
use tesseract_bitcoin::sighash::script_path_message;
use tesseract_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut};
use tesseract_bitcoin::wots::{self, WotsKey};

const N: usize = 16;
/// Lock times below this are block heights in the past: always valid.
const LOCKTIME_SPAN: u64 = 900_000;

fn usage(msg: &str) -> ! {
    eprintln!("forge: {msg}\nusage: forge [sigs=2] [threads=all] [seed=1]");
    std::process::exit(2)
}

fn arg(args: &[String], i: usize, default: u64, lo: u64, hi: u64, name: &str) -> u64 {
    match args.get(i) {
        None => default,
        Some(s) => match s.parse::<u64>() {
            Ok(v) if (lo..=hi).contains(&v) => v,
            Ok(_) => usage(&format!("{name} must be {lo}..{hi}")),
            Err(_) => usage(&format!("{name}: not a number: {s}")),
        },
    }
}

fn payment(prev: &OutPoint, value: u64, spk: Vec<u8>, lock_time: u32) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: prev.clone(),
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value,
            script_pubkey: spk,
        }],
        lock_time,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > 3 {
        usage("too many arguments");
    }
    let sigs = arg(&args, 0, 2, 2, 8, "sigs") as usize;
    let all = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1);
    let threads = arg(&args, 1, all, 1, 256, "threads");
    let seed = arg(&args, 2, 1, 0, u32::MAX as u64, "seed");

    // The victim's coin: one WOTS+ leaf.
    let victim = WotsKey::<N>::from_secret(framed("forge/victim", &[&seed.to_le_bytes()]));
    let pk = victim.public_key();
    let leaf = script::pq_leaf(Scheme::Wots16, &pk);
    let tree = Tree::leaf(leaf.clone());
    let (_, _, control) = tree.control_blocks().remove(0);
    let coin = TxOut {
        value: 100_000,
        script_pubkey: p2mr::script_pubkey(&tree.hash()),
    };
    let prev = OutPoint {
        txid: framed("forge/prevout", &[&seed.to_le_bytes()]),
        vout: 0,
    };
    let lh = p2mr::leaf_hash(p2mr::LEAF_VERSION_TAPSCRIPT, &leaf);
    let victim_spk = p2mr::script_pubkey(&framed("forge/victim-change", &[]));

    // A wallet with a leaf book signs once and refuses the bump.
    let book_path = std::env::temp_dir().join(format!("tob-forge-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_file(&book_path);
    let mut book = LeafBook::open(&book_path).expect("leaf book");
    let permit = book.reserve(&victim.key_id()).expect("first reservation");
    let refused = matches!(
        book.reserve(&victim.key_id()),
        Err(LeafBookError::AlreadyUsed)
    );
    let _ = permit; // never used: the wallet with a leaf book stops here
    let _ = std::fs::remove_file(&book_path);

    // A wallet without one signs the payment and each bump.
    let mut seen: Vec<(Vec<u32>, Vec<[u8; N]>)> = Vec::new();
    for b in 0..sigs {
        let tx = payment(&prev, 99_000 - 1_000 * b as u64, victim_spk.clone(), 0);
        let sh = tesseract_bitcoin::sighash::script_path_sighash(
            &tx,
            0,
            std::slice::from_ref(&coin),
            0,
            &lh,
            None,
        )
        .unwrap();
        let sig = victim.sign_unchecked(&sh);
        let mut signed = tx.clone();
        signed.inputs[0].witness = p2mr::witness(sig.clone(), leaf.clone(), control.clone());
        assert!(
            verify_input(&signed, 0, std::slice::from_ref(&coin)).is_ok(),
            "victim's own spend"
        );
        let (s, r) = (pk[..N].try_into().unwrap(), pk[N..].try_into().unwrap());
        let d = wots::digits(&wots::message_digest::<N>(&s, &r, &sh));
        seen.push((d, wots::chain_values::<N>(&sig).unwrap()));
    }
    // What the attacker learned: the lowest revealed position on each chain.
    let len = wots::len(N);
    let floor: Vec<(u32, [u8; N])> = (0..len)
        .map(|i| {
            let (d, v) = seen
                .iter()
                .map(|(d, v)| (d[i], v[i]))
                .min_by_key(|x| x.0)
                .unwrap();
            (d, v)
        })
        .collect();
    let lows: Vec<u32> = floor.iter().map(|x| x.0).collect();

    // Grind: the attacker pays itself, varying lock time, amount and address.
    let thief = |round: u64| {
        p2mr::script_pubkey(&framed("forge/thief", &[&(round / 80_000).to_le_bytes()]))
    };
    let seed16: [u8; N] = pk[..N].try_into().unwrap();
    let root16: [u8; N] = pk[N..].try_into().unwrap();
    let mut tag_mid = Sha256::new();
    let t = sha256(b"TapSighash");
    tag_mid.update(t);
    tag_mid.update(t);
    let mut msg_mid = Sha256::new();
    let tag = "tob/wots/msg";
    msg_mid.update((tag.len() as u32).to_le_bytes());
    msg_mid.update(tag.as_bytes());
    for part in [&seed16[..], &root16[..]] {
        msg_mid.update((part.len() as u64).to_le_bytes());
        msg_mid.update(part);
    }
    msg_mid.update(32u64.to_le_bytes());

    let found = AtomicBool::new(false);
    let attempts = AtomicU64::new(0);
    let winner = std::sync::Mutex::new(None::<(u64, u64, u32)>);
    let start = Instant::now();
    std::thread::scope(|sc| {
        for th in 0..threads {
            let (found, attempts, winner) = (&found, &attempts, &winner);
            let (prev, coin, thief, lh, lows) = (&prev, &coin, &thief, &lh, &lows);
            let (tag_mid, msg_mid) = (tag_mid.clone(), msg_mid.clone());
            sc.spawn(move || {
                let mut local = 0u64;
                // Thread `th` owns rounds th, th + threads, th + 2 * threads, ...
                let mut k = 0u64;
                'outer: while !found.load(Ordering::Relaxed) {
                    let round = th + threads * k;
                    let amount = 90_000 - round % 80_000;
                    k += 1;
                    let tx = payment(prev, amount, thief(round), 0);
                    let mut m = script_path_message(
                        &tx,
                        0,
                        std::slice::from_ref(coin),
                        0,
                        lh,
                        None,
                        u32::MAX,
                    )
                    .unwrap();
                    for lt in 0..LOCKTIME_SPAN as u32 {
                        m[6..10].copy_from_slice(&lt.to_le_bytes());
                        let mut h = tag_mid.clone();
                        h.update(&m);
                        let sh: Hash = h.finalize().into();
                        let mut h = msg_mid.clone();
                        h.update(sh);
                        let dg: Hash = h.finalize().into();
                        local += 1;
                        // Message digits first: most candidates fail here.
                        let mut ok = true;
                        let mut csum = 0u32;
                        for (j, byte) in dg[..N].iter().enumerate() {
                            let (hi, lo) = ((byte >> 4) as u32, (byte & 15) as u32);
                            if hi < lows[2 * j] || lo < lows[2 * j + 1] {
                                ok = false;
                                break;
                            }
                            csum += 30 - hi - lo;
                        }
                        if ok
                            && (csum >> 8) & 15 >= lows[2 * N]
                            && (csum >> 4) & 15 >= lows[2 * N + 1]
                            && csum & 15 >= lows[2 * N + 2]
                        {
                            found.store(true, Ordering::Relaxed);
                            *winner.lock().unwrap() = Some((round, amount, lt));
                            break 'outer;
                        }
                        if local % 65_536 == 0 && found.load(Ordering::Relaxed) {
                            break 'outer;
                        }
                    }
                }
                attempts.fetch_add(local, Ordering::Relaxed);
            });
        }
    });
    let secs = start.elapsed().as_secs_f64();
    let (round, amount, lt) = winner.into_inner().unwrap().expect("a forgery");

    // Complete the forged signature by hashing forward from the floors.
    let mut forged = payment(&prev, amount, thief(round), lt);
    let sh = tesseract_bitcoin::sighash::script_path_sighash(
        &forged,
        0,
        std::slice::from_ref(&coin),
        0,
        &lh,
        None,
    )
    .unwrap();
    let d = wots::digits(&wots::message_digest::<N>(&seed16, &root16, &sh));
    let mut sig = Vec::new();
    for i in 0..len {
        let (low, val) = floor[i];
        assert!(d[i] >= low, "grind result does not dominate");
        sig.extend(wots::chain(val, low, d[i] - low, &seed16, i));
    }
    forged.inputs[0].witness = p2mr::witness(sig, leaf, control);
    let verdict = verify_input(&forged, 0, &[coin]);
    let n = attempts.load(Ordering::Relaxed);
    println!(
        "sigs={sigs} seed={seed} threads={threads} attempts={n} log2_attempts={:.1} seconds={:.1} rate_per_s={:.0} \
         leafbook_refused_bump={refused} thief_amount={amount} lock_time={lt} forged_spend={}",
        (n as f64).log2(),
        secs,
        n as f64 / secs.max(1e-9),
        if verdict.is_ok() { "ACCEPTED" } else { "rejected" }
    );
    if verdict.is_err() {
        std::process::exit(1);
    }
}
