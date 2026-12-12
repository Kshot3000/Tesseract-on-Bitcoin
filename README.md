# Tesseract on Bitcoin

A post-quantum migration study for Bitcoin, built with the method of
[Tesseract](https://github.com/Kshot3000/Tesseract), our post-quantum consensus design for Cardano
and Midnight. Every elliptic-curve dependency in Bitcoin is listed with its replacement, every
number is printed by code in this repository, and every claim carries a label for how well it is
supported: Proven, Cited, Measured, Estimate, Conjectured or Gap.

**Status: research prototype, not audited.** Nothing here touches mainnet. Experiments use test
coins on regtest or signet only. No keys or seeds belong in this repository.

## Read

- [`docs/whitepaper.md`](docs/whitepaper.md): draft 0.1 of the white paper.
- [`docs/crypto-review.md`](docs/crypto-review.md): slice-2 review of the WOTS+ leaf — the model now prices the implemented leaf exactly; the 128-bit digest and seed-binding findings stay open design decisions.
- [`results/blockspace.md`](results/blockspace.md): block-space tables (bytes, weight, payments
  per block, verification time, migration time).
- [`results/wots_reuse.md`](results/wots_reuse.md): what a second signature from one WOTS+ key
  gives an attacker.
- [`results/regtest_pq.md`](results/regtest_pq.md): a real WOTS+ spend on a real Bitcoin Core
  regtest node, measured against the model, forged spend included.
- [`results/regtest_anchor.md`](results/regtest_anchor.md): a wallet rolled back to a
  pre-signing snapshot cannot re-sign its leaf — the external monotonic anchor, on the node.
- [`results/patched_core.md`](results/patched_core.md): patched Core v32.1 with the WOTS+
  check in consensus — valid spend relays, forged spends die at the node (40/40).

## Findings so far

| Finding | Label |
|---|---|
| Post-quantum spends fit ×1.9 to ×28.7 fewer payments per block than today, depending on the scheme | Estimate |
| A block full of post-quantum spends verifies faster than today's worst-case block | Measured inputs, Estimate totals |
| Re-signing with a one-time WOTS+ key (for example a replace-by-fee bump) lets anyone forge a third signature in about 2^29 attempts (median, n=16) | Measured |
| Moving every unspent output to P2MR takes 65 to 226 days of entire blocks | Estimate |
| xpub derivation, MuSig2/FROST, Lightning revocation, silent payments and BIP 324 have no post-quantum drop-in | Gap |
| A real WOTS+ spend (Taproot NUMS leaf, BIP 342 sighash) mined on Core 32.1 regtest at 636 witness bytes / 1,186 WU; P2TR baseline matched the model exactly | Measured |
| A forged WOTS+ spend is rejected by our validator and accepted by stock Core consensus — the check needs a soft fork | Measured |
| A wallet restored from a pre-signing backup cannot re-sign an anchored leaf; eight clones racing one leaf release exactly one signature | Measured |
| Patched Core (regtest-only opcode): valid WOTS+ spend relays and confirms; forged/tampered/wrong-leaf/malformed/empty rejected by mempool and consensus | Measured |

## Reproduce

Python 3.10 or later, standard library only.

```sh
python3 model/blockspace.py              # block-space tables
python3 model/wots_reuse.py              # WOTS+ reuse experiment (about 10 s)
python3 scripts/check_paper.py           # paper == models, or exit 1
python3 -m unittest discover -s tests -v
```

The regtest experiment needs a running Bitcoin Core regtest node and is not
part of CI; see the header of `experiment/regtest_pq.py` for the exact command.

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
| `experiment/wots_btc.py` | WOTS+ over SHA-256, Taproot NUMS leaf, BIP 341/342 sighash, one-time signer, validator |
| `experiment/regtest_pq.py` | Real-node regtest run: baselines, valid PQ spend, reuse refusal, forged spend |
| `experiment/anchor_btc.py` | External monotonic anchor for used leaves: rollback-proof, fail-closed, one winner per leaf |
| `experiment/regtest_anchor.py` | Real-node rollback run: anchored spend, wallet restored from snapshot, re-signing refused |
| `tests/test_pq.py` | BIP 341 test-vector anchors, WOTS+ tamper/forgery, reuse refusal, validator |
| `tests/test_anchor.py` | Rollback, unavailable/wrong-key, crash-after-reserve, eight-clone race, unanchored control |
| `core-patch/` | 216-line Core v32.1 patch (OP_CHECKSIG_WOTS), build script, node test, C++/Python vectors |

## Next

P2MR and a stateless opcode in the patched node,
a Rust crate over the documented formats, a UTXO exposure scan, our own signet
(test coins only), and the
OP_CAT Winternitz demo on Bitcoin Inquisition signet. See section 11 of the paper.

## License

Apache-2.0, as Tesseract.
