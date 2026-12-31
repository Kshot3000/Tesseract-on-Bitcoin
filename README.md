# Tesseract on Bitcoin

A fork that makes Bitcoin itself quantum resistant: a proposal, with working code on private test nodes. It is
the Bitcoin side of [Tesseract](https://github.com/Kshot3000/Tesseract), our post-quantum consensus design and
layer 2 for Cardano and Midnight.

It is a soft fork in three stages, not a new coin:

1. **A new kind of address** (P2MR, BIP 360), spent with hash-based SHRINCS signatures (BIP 363).
2. **No new coins to old addresses.**
3. **Old signatures stop being enough.** An old coin moves only with a rescue: proof of a secret that a quantum computer
   cannot work out from the public key.

**New: [Tesseract PACT](pact/).** Coins whose public key is already public, such as those from 2009, had no way out of stage 3. Now they do: a page
that makes a dated proof of control today, with your own wallet and without moving a coin, and a rescue rule that accepts it
on our test nodes. No zero-knowledge proof is needed. [Exact rules](docs/pact.md).

**Status: research prototype, not audited, regtest only.** Bitcoin has not adopted this, and only its users can. BIP 360 and
BIP 363 are drafts. Never send real coins to anything here. The PACT page never touches coins or keys, and nothing
on Bitcoin accepts its proofs today. No keys or seeds belong in this repository.

Every number is printed by code in this repository, and every claim carries a label for how well it
is supported: Proven, Cited, Measured, Estimate, Conjectured or Gap.

## Read

- **White paper, draft 0.4, the fork:** [PDF](paper/tesseract-bitcoin-whitepaper-draft-0.4.pdf), the page in
  [`paper/`](paper/index.html), or the source in [`docs/whitepaper.md`](docs/whitepaper.md).
- [`docs/fork.md`](docs/fork.md): the exact rules, the code, and how to build and run it.
- [`docs/pact.md`](docs/pact.md) and [`results/pact.md`](results/pact.md): PACT rescues, the rules and the run on the nodes.
- [`results/fork.md`](results/fork.md): the run on the nodes, 14 transactions and 21 refused attacks.
- **Draft 0.2, the layer 2 and the study of block space:** [PDF](paper/tesseract-bitcoin-whitepaper-draft-0.2.pdf) or
  [`docs/layer2-whitepaper.md`](docs/layer2-whitepaper.md).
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
| Payments and rescues of old coins confirm on a node with the fork. 21 attacks are refused, some of them by a thief who has every old private key | Measured |
| An unmodified Bitcoin Core 32.1 node follows the forked chain through all three stages to the same coins | Measured |
| The node's SHRINCS check agrees with the BIP authors' code on 15 signatures and 391 changed copies | Measured |
| An everyday quantum-safe payment takes 290 vB, 1.9 times today's. With ML-DSA-44 it would be 7 times | Measured, Estimate for ML-DSA |
| Old coins with loose keys that are already public can be rescued if their owner made a PACT before the cutoff: P2PK, a reused address, Taproot and a multisig on the node | Measured |
| Without a PACT they cannot. Stage 3 freezes them | Gap |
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
| `fork/` | The fork: patch for Core 32.1, build script, node run, wallet tool, timing, and the BIP 363 authors' signer ([rules](docs/fork.md)) |
| `model/fork.py`, `tests/test_fork.py` | The fork paper's tables from `results/fork.json`, and tests of its tools and results |
| `pact/` | The page that makes, finishes and checks PACTs, in one file ([rules](docs/pact.md)) |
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

An outside review, a public discussion, the size of the list of seen keys on mainnet's history, and a signet with the three
stages. See section 14 of the paper.

## License

Apache-2.0, as Tesseract. `fork/reference/shrincs.py` is other people's work under CC0-1.0 or MIT, see the note beside it.
The patches to Bitcoin Core are MIT, as Core is.
