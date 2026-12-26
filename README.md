# Tesseract on Bitcoin

A post-quantum layer 2 for Bitcoin, and a study of what it takes to make Bitcoin's own signatures
post-quantum. It is the Bitcoin side of [Tesseract](https://github.com/Kshot3000/Tesseract), our
post-quantum consensus design and layer 2 for Cardano and Midnight.

The layer 2 is a vault of bitcoin that no key can spend. Accounts pay each other with hash-based
signatures, 5,376 payments fit in one Bitcoin transaction, and a false batch is dropped by a proof
that Bitcoin checks itself. It has run from deposit to withdrawal on a patched Bitcoin Core node.

**Status: research prototype, not audited, regtest only.** It cannot run on Bitcoin today: it needs BIP 360
(P2MR) and BIP 347 (`OP_CAT`), which are proposed and not active. Never send real coins to it. No
keys or seeds belong in this repository.

Every number is printed by code in this repository, and every claim carries a label for how well it
is supported: Proven, Cited, Measured, Estimate, Conjectured or Gap.

## Read

- **White paper, draft 0.2:** [PDF](paper/tesseract-bitcoin-whitepaper-draft-0.2.pdf), the page in
  [`paper/`](paper/index.html), or the source in [`docs/whitepaper.md`](docs/whitepaper.md).
- [`docs/layer2.md`](docs/layer2.md): the layer 2's code, scripts and values, and how to run it.
- [`results/layer2.md`](results/layer2.md): the run on the node, 35 transactions and 37 refused attempts.
- [`results/p2mr_cat.md`](results/p2mr_cat.md): the two proposals in the patched node, before and
  after activation.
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
| A layer 2 with hash-based signatures only runs end to end on a node with BIP 360 and BIP 347: 35 transactions mined, 37 rule-breaking ones refused | Measured |
| A payment in a full batch takes 4.8 vB, 32 times less than an ordinary payment today | Measured size, Estimate ratio |
| Its safety with one honest watcher: argued, not fully proved, not reviewed | Conjectured |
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

Python 3.10 or later, standard library only. Building the paper's page also needs
`pip install markdown==3.11.5 latex2mathml==3.81.1`, and its PDF needs Node with Playwright.

```sh
python3 model/blockspace.py              # block-space tables
python3 model/wots_reuse.py              # WOTS+ reuse experiment (about 10 s)
python3 scripts/check_paper.py           # paper == models, or exit 1
python3 -m unittest discover -s tests -v
python3 scripts/build_paper.py           # paper/index.html
node scripts/render_paper.js             # the PDF
```

The regtest experiment needs a running Bitcoin Core regtest node and is not
part of CI; see the header of `experiment/regtest_pq.py` for the exact command.

`python3 scripts/check_paper.py --write` regenerates `results/` and the paper's tables after a model
change. Inline figures in the paper are never rewritten: change them by hand, and the check
confirms them.

## Layout

| Path | What |
|---|---|
| `l2/` | The layer 2: contract, ledger, wallet, watcher, and the run on a node ([guide](docs/layer2.md)) |
| `model/layer2.py` | The paper's layer 2 tables, from `results/layer2.json` |
| `tests/test_layer2.py` | The layer 2 on a simulator, fraud proofs against random records, and thefts that succeed once a check is removed |
| `paper/`, `scripts/build_paper.py`, `scripts/paper_figures.py` | The typeset paper and its figures |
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
| `core-patch/` | Two Core v32.1 patches (OP_CHECKSIG_WOTS; P2MR and OP_CAT), build script, node tests, C++/Python vectors |

## Next

An outside review, fraud rewards that cannot be copied, protection of the layer 2 wallet against old
backups, a study of congestion, and a public signet with both proposals. See section 18 of the paper.

## License

Apache-2.0, as Tesseract.
