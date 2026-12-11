# Tesseract on Bitcoin

A post-quantum migration study for Bitcoin, built with the method of
[Tesseract](https://github.com/Kshot3000/Tesseract), our post-quantum consensus design for Cardano
and Midnight. Every elliptic-curve dependency in Bitcoin is listed with its replacement, every
number is printed by code in this repository, and every claim carries a label for how well it is
supported: Proven, Cited, Measured, Estimate, Conjectured or Gap.

**Status: research prototype, not audited.** Nothing here touches mainnet. Experiments use test
coins on regtest or signet only. No keys or seeds belong in this repository.

**Website:** an interactive tour of the findings lives in [`site/`](site/). Open
`site/index.html` in a browser; every number on it comes from `site/data.js`, which
`scripts/site_data.py` generates from the models and the measured runs.

## Read

- [`docs/whitepaper.md`](docs/whitepaper.md): draft 0.2 of the white paper.
- [`results/blockspace.md`](results/blockspace.md): block-space tables (bytes, weight, payments
  per block, verification time, migration time).
- [`results/wots_reuse.md`](results/wots_reuse.md): what a second signature from one WOTS+ key
  gives an attacker.
- [`results/forge.md`](results/forge.md): the fee-bump forgery, run end to end against the crate's
  own verifier.
- [`results/bench.md`](results/bench.md): key generation, signing and spend verification timings.

## Findings so far

| Finding | Label |
|---|---|
| Post-quantum spends fit ×1.9 to ×28.7 fewer payments per block than today, depending on the scheme | Estimate |
| A block full of post-quantum spends verifies faster than today's worst-case block | Measured inputs, Estimate totals |
| Re-signing with a one-time WOTS+ key (for example a replace-by-fee bump) lets anyone forge a third signature in about 2^29 attempts (median, n=16) | Measured |
| That forgery works end to end: a stolen spend passes the crate's P2MR verifier after seconds on four cores ([`results/forge.md`](results/forge.md)) | Measured |
| BIP 360's post-quantum test vectors use SLH-DSA-SHAKE-128s keys, not SHA2 | Measured |
| Moving every unspent output to P2MR takes 65 to 226 days of entire blocks | Estimate |
| xpub derivation, MuSig2/FROST, Lightning revocation, silent payments and BIP 324 have no post-quantum drop-in | Gap |

## The crate

`tesseract-bitcoin` is a Rust library for post-quantum P2MR spends (Rust 1.85 or later):

- **P2MR** (BIP 360): script trees, `bc1z` addresses (bech32m), control blocks and full spend
  verification. It passes all of BIP 360's reference vectors: construction, spending and the
  invalid cases.
- **Sighash** (BIP 341 script path), every hash type, with BIP 360's signature-message vectors.
- **Leaf schemes:** Schnorr, SLH-DSA-SHAKE-128s, SLH-DSA-SHA2-128s, ML-DSA-44 (FIPS 204 and 205
  via the `fips204` and `fips205` crates), and WOTS+ with n=16 and n=32.
- **Leaf book:** a one-time key signs only with a permit, and the permit exists only after the key
  is recorded as used in a synced journal on disk. A fee bump with the same key is refused.

The post-quantum opcodes (`0x7f`, `0xba` to `0xbd`) are this project's assignments for regtest
and our own signet. They are not part of Bitcoin.

```sh
cargo test --release                          # BIP 360 vectors, spends for every scheme, mutations
cargo run --release --example forge -- 2      # one fee bump, then a forged spend that verifies
cargo run --release --example bench           # timings for results/bench.md
```

## Reproduce the models

Python 3.10 or later, standard library only.

```sh
python3 model/blockspace.py              # block-space tables
python3 model/wots_reuse.py              # WOTS+ reuse experiment (about 10 s)
python3 scripts/check_paper.py           # paper == models, or exit 1
python3 -m unittest discover -s tests -v
```

`python3 scripts/check_paper.py --write` regenerates `results/` and the paper's tables after a model
change. Inline figures in the paper are never rewritten: change them by hand, and the check
confirms them.

## Layout

| Path | What |
|---|---|
| `model/blockspace.py` | Byte-exact weight model for P2MR spends, multisig, verification time, migration |
| `model/wots_reuse.py` | Exact forging work after k signatures from one WOTS+ key |
| `scripts/check_paper.py` | Fails CI if the paper or `results/` drift from the models |
| `tests/test_models.py` | Anchors the model to BIP 360/341/342 worked examples, checks the experiment against brute force, and checks that the checker catches edits |
| `src/` | The crate: `p2mr`, `sighash`, `script`, `pq`, `wots`, `leafbook`, `spend`, `tx`, `bech32` |
| `tests/bip360_vectors.rs`, `tests/vectors/bip360/` | BIP 360's reference vectors, copied unchanged |
| `tests/pq_spends.rs` | Real spends for every scheme, byte-for-byte against the model, plus mutation tests |
| `examples/forge.rs`, `examples/bench.rs` | The forgery and the timings |
| `scripts/site_data.py`, `site/` | The website and its generated data |

## Next

Our own signet with a post-quantum `OP_SUCCESSx` opcode (test coins only), a UTXO exposure scan,
the OP_CAT Winternitz demo on Bitcoin Inquisition signet, smaller hash-based parameter sets
(Kudinov and Nick, ePrint 2025/2203), and fuzzing. See section 10 of the paper.

## License

Apache-2.0, as Tesseract.
