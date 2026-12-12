# Tesseract on Bitcoin: what it takes to make Bitcoin's signatures post-quantum

White paper, draft 0.1, 11 December 2026. Research prototype, not audited. Nothing here runs
on mainnet; any experiment uses test coins on regtest or signet only.

## Abstract

Bitcoin uses elliptic-curve cryptography (secp256k1) wherever a key authorises something: spending
an output, deriving a wallet's addresses, aggregating keys, running a Lightning channel, and
encrypting peer connections. Shor's algorithm breaks every one of these. Hashing (proof of work,
transaction and block identifiers, Merkle trees) is untouched. This paper takes the method of
[Tesseract](https://github.com/Kshot3000/Tesseract), our post-quantum design for Cardano and
Midnight consensus, and applies it to Bitcoin. We list every elliptic-curve dependency, name its
replacement, and label each claim by how well it is supported.

The output type is settled enough to build on. BIP 360's Pay-to-Merkle-Root (P2MR) removes
Taproot's key path, which leaves room for a post-quantum signature opcode. What no proposal yet
settles is the cost, and four results follow from the arithmetic and one experiment:

1. **Block space.** With every spend moved to a post-quantum signature, a block holds between
   ×1.9<!-- fig:wots16_ratio --> and ×28.7<!-- fig:slh128f_ratio --> fewer ordinary payments than today, depending on the scheme. Today a block holds
   6,493<!-- fig:today_tx_per_block --> one-input, two-output payments. With ML-DSA-44 it holds
   931<!-- fig:mldsa44_tx_per_block -->, and with SLH-DSA-128s 473<!-- fig:slh128s_tx_per_block -->
   (section 4).
2. **Verification CPU is not the bottleneck.** A block full of post-quantum spends takes less
   signature-checking time than a block full of today's spends, and at most about a seventeenth of
   the worst case today's rules allow (section 5). Post-quantum Bitcoin is limited by bandwidth and
   storage, not by validation.
3. **One-time keys and fee bumping do not mix.** Hash-based one-time signatures (WOTS+) are the
   smallest post-quantum option. But replace-by-fee re-signs a different transaction with the same
   key, and that hands the key away. After two signatures from one Tesseract-sized WOTS+ key, an
   attacker with an ordinary computer forges a third in a median of
   2^29.2<!-- fig:reuse_n16_k2_median --> hash attempts, and in the easiest tenth of cases in
   2^17.9<!-- fig:reuse_n16_k2_p10 --> (section 6, measured). A wallet must never sign twice with one
   leaf. We give the rule and its cost.
4. **Migration takes months of block space.** Moving all of today's roughly
   162<!-- fig:utxo_count_m --> million unspent outputs to post-quantum outputs takes
   65<!-- fig:migrate_best_days --> to 226<!-- fig:migrate_worst_days --> days of entire blocks,
   and 259<!-- fig:migrate_best_days_25 --> to 904<!-- fig:migrate_worst_days_25 --> days at a quarter
   of each block (section 7).

Key derivation from extended public keys, key aggregation (MuSig2, FROST), Lightning's revocation
and adaptor signatures, and silent payments have no drop-in post-quantum replacement yet. We mark
them as gaps (section 8).

## 1. How to read this paper

The labels are Tesseract's. Every claim carries one:

| Label | Meaning |
|---|---|
| **[Proven]** | Proved in this paper. The argument is written out here and is short enough to check by hand. It has not been peer reviewed. |
| **[Cited]** | Fixed by a standard or a BIP, or shown in a published paper. We give the reference. |
| **[Measured]** | Produced by code in this repository (or in Tesseract, where named), with the file that holds the raw result. |
| **[Estimate]** | Arithmetic from published figures. Not measured on a Bitcoin node. |
| **[Conjectured]** | We believe it and give an argument, but no complete proof exists. |
| **[Gap]** | A known missing piece. |

Every number in sections 4 to 7 is printed by `model/blockspace.py` or `model/wots_reuse.py`.
`scripts/check_paper.py` runs in CI and fails if a table or an inline figure here differs from what
the models print. Sizes are in bytes (B), transaction weight in weight units (WU), and virtual size
in vbytes (vB, a quarter of a weight unit).

## 2. Where Bitcoin depends on elliptic curves

| # | Dependency | What a quantum computer does to it | Replacement studied here | Label |
|---|---|---|---|---|
| 1 | Spending signatures (ECDSA, BIP 340 Schnorr) | Recovers the private key from a public key, then signs anything | A post-quantum signature checked in a P2MR leaf script (sections 3 to 6) | Replacement **[Cited]** (FIPS 204, 205), opcode **[Gap]** |
| 2 | Taproot's key path (BIP 341) | The output itself is a public key, so every Taproot output is exposed before it is spent | P2MR: same script trees, no key path (BIP 360) | **[Cited]** |
| 3 | Public keys already on chain: P2PK outputs, reused addresses, all Taproot outputs | Long-exposure theft at any time | Migration before the threat, then a rescue rule or a freeze (BIP 361) | **[Cited]**, policy open |
| 4 | Public keys in the mempool | Short-exposure theft during the minutes before confirmation | Only a post-quantum signature fixes it. P2MR alone does not (BIP 360 says so) | **[Cited]** |
| 5 | Extended public keys (BIP 32 xpubs) | An xpub gives up every child private key once its key is broken | Hardened-only derivation, address lists for watch-only wallets | **[Gap]** |
| 6 | Key aggregation: MuSig2, FROST | Aggregate keys are ordinary curve keys | k-of-n in a leaf script, one signature per signer (section 8.2) | **[Gap]** for aggregation |
| 7 | Lightning: per-commitment points, revocation keys, PTLC adaptor signatures | All derived from curve arithmetic | Hashlocks survive, the rest is open | **[Gap]** |
| 8 | Silent payments (BIP 352) | Built on Diffie–Hellman between sender and receiver keys | None known | **[Gap]** |
| 9 | Peer-to-peer encryption (BIP 324) | Ephemeral secp256k1 Diffie–Hellman: recorded traffic can be decrypted later | A post-quantum key exchange. Privacy only, no coins at risk | **[Gap]**, low stakes |
| 10 | Proof of work (SHA-256d), txids, Merkle trees, headers, SPV proofs | Grover's algorithm gives at most a quadratic speedup | Unchanged | **[Cited]** (Aggarwal et al. 2017) |

Rows 1 to 4 decide whether coins can be stolen. Rows 5 to 9 are what a wallet or a protocol built
on Bitcoin loses. Row 10 is why Bitcoin is a good candidate for a hash-based migration at all: it
already trusts hash functions for everything except keys.

## 3. The output type: P2MR

**[Cited]** BIP 360 (Draft, version 0.13.0) defines Pay-to-Merkle-Root, a SegWit version 2 output
whose 32-byte witness program is the Merkle root of a tapscript tree. Spending reveals one leaf
script and a control block of 1 + 32m bytes, where m is the leaf's depth. Unlike Taproot, there is
no internal key and no key path. BIP 360 adds no post-quantum signature. It says P2MR protects
against long-exposure attacks only, and that short-exposure protection "may require the
introduction of post-quantum signatures".

We take P2MR as the output and add one assumption: a soft fork that redefines one `OP_SUCCESSx`
opcode as a post-quantum signature check. The leaf script is `<public key> OP_CHECKSIG_PQ`.

**[Cited]** Two tapscript rules from BIP 342 shape that opcode:

- **The 520-byte limit.** No stack element may exceed 520 bytes, in the initial stack or in a
  push. Every post-quantum signature in section 4 is larger than that as one element -- WOTS+ n=16
  included, at 560 bytes -- and so are the ML-DSA and FN-DSA public keys. BIP 342 allows a new
  opcode derived from `OP_SUCCESSx` to lift the limit, because `OP_SUCCESSx` is checked before
  the size limits. A stateless opcode must lift it, or a new leaf version could. The WOTS+ leaf
  in section 9 instead splits its signature 272+288 bytes and leaves the limit untouched.
- **The sigops budget.** Each input gets a budget of 50 plus its witness size, and each signature
  check costs 50. Section 5 shows the budget is already safe for post-quantum checks.

## 4. Block space

The model counts bytes exactly as Bitcoin serialises them. It uses the BIP 141 weight rule
(non-witness bytes weigh 4, witness bytes 1) and the signature and key sizes fixed by the
standards. The anchors are the BIPs' own worked examples. A Taproot key-path input is
57.5<!-- fig:p2tr_keypath_input_vb --> vB. BIP 360's one-signature P2MR witness is
103<!-- fig:p2mr_schnorr_witness --> bytes, plus 32 per tree level, plus 2 from depth 8.
`tests/test_models.py` checks all of these. **[Estimate]** for everything below. Each scheme is
priced in its plainest form: the public key in the leaf script and the signature on the witness
stack.

### 4.1 One payment

The everyday payment has one input and two outputs:

<!-- table:spends -->
| Spend (1 input, 2 P2MR outputs) | Witness (B) | Tx weight (WU) | Tx size (vB) | Tx per block | Fewer than today |
|---|---|---|---|---|---|
| P2TR key path, Schnorr (today) | 66 | 616 | 154.00 | 6,493 | ×1.0 |
| P2MR leaf, Schnorr (BIP 340) | 103 | 653 | 163.25 | 6,125 | ×1.1 |
| P2MR leaf, FN-DSA-512 (Falcon) | 1,662 | 2,212 | 553.00 | 1,808 | ×3.6 |
| P2MR leaf, ML-DSA-44 | 3,745 | 4,295 | 1,073.75 | 931 | ×7.0 |
| P2MR leaf, SLH-DSA-SHA2-128s | 7,897 | 8,447 | 2,111.75 | 473 | ×13.7 |
| P2MR leaf, SLH-DSA-SHA2-128f | 17,129 | 17,679 | 4,419.75 | 226 | ×28.7 |
| P2MR leaf, WOTS+ n=16 (Tesseract parameters) | 604 | 1,154 | 288.50 | 3,466 | ×1.9 |
| P2MR leaf, WOTS+ n=32, w=16 | 2,227 | 2,777 | 694.25 | 1,440 | ×4.5 |
| P2MR leaf, WOTS via OP_CAT (conduition prototype) | 7,948 | 8,498 | 2,124.50 | 470 | ×13.8 |
<!-- /table -->

Sources: FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), the Falcon specification (FN-DSA, 752 B is the
largest signature), Tesseract `src/wots.rs` (WOTS+ n=16: 35 chains of 16 bytes). The OP_CAT row
is conduition's prototype on Bitcoin Inquisition regtest, a 7,948-byte witness. That prototype
works today with OP_CAT and no new signature opcode. It still checks a Schnorr signature inside the
script and needs P2MR or an unspendable key path.

What the table says:

- **Even a Schnorr P2MR leaf costs 37 bytes more than today's key path.** The script and control
  block are revealed on every spend. This is the price of removing the key path before any
  post-quantum signature exists.
- **Hash-based schemes have tiny public keys and large signatures. Lattice schemes have both
  medium-sized.** On a chain where the public key is revealed only at spend time, the total is
  what matters. FN-DSA-512 is the smallest stateless option at ×3.6<!-- fig:fndsa512_ratio -->.
  ML-DSA-44 costs ×7.0<!-- fig:mldsa44_ratio -->. SLH-DSA-128s, the scheme whose security rests on
  hash functions alone, costs ×13.7<!-- fig:slh128s_ratio -->. That is
  2,015<!-- fig:slh128s_input_vb --> vB for one input.
- **WOTS+ is the cheapest option by far** (×1.9<!-- fig:wots16_ratio -->), but it is one-time.
  Section 6 is about what that costs in practice.
- **Smaller hash-based signatures are coming.** Kudinov and Nick (ePrint 2025/2203) tune SPHINCS+
  for Bitcoin by capping the number of signatures per key. They report significant savings over
  SLH-DSA. We do not price those parameter sets until we have checked them against their scripts.
  **[Gap]**

### 4.2 Deeper trees

A P2MR output can hold many leaves: a post-quantum leaf, a timelocked recovery leaf, a few
one-time leaves for fee bumps. Each level of the tree adds 32 bytes to the spend:

<!-- table:depth -->
| Merkle depth m | Leaves | Control block (B) | Schnorr-leaf witness (B) | Extra vs depth 0 (B) |
|---|---|---|---|---|
| 0 | 1 | 1 | 103 | 0 |
| 1 | 2 | 33 | 135 | 32 |
| 2 | 4 | 65 | 167 | 64 |
| 3 | 8 | 97 | 199 | 96 |
| 4 | 16 | 129 | 231 | 128 |
| 7 | 128 | 225 | 327 | 224 |
| 8 | 256 | 257 | 361 | 258 |
| 10 | 1,024 | 321 | 425 | 322 |
| 16 | 65,536 | 513 | 617 | 514 |
<!-- /table -->

### 4.3 Multisignature

Without key aggregation, k-of-n means k full signatures and n full public keys in one leaf:

<!-- table:multisig -->
| Scheme | 2-of-3 leaf witness (B) | 2-of-3 input (vB) | 1-of-1 input (vB) |
|---|---|---|---|
| Schnorr (BIP 340) | 239 | 100.75 | 66.75 |
| FN-DSA-512 (Falcon) | 4,222 | 1,096.50 | 456.50 |
| ML-DSA-44 | 8,803 | 2,241.75 | 977.25 |
| SLH-DSA-SHA2-128s | 15,827 | 3,997.75 | 2,015.25 |
<!-- /table -->

Small public keys pay off here. In a 2-of-3, SLH-DSA's three 32-byte keys cost almost nothing
next to its signatures. ML-DSA pays for three 1,312-byte keys even though only two sign.

## 5. Verification time

Signature size and verification cost are separate questions. This table multiplies the number
of signatures in a block full of one kind of spend by single-thread verify times measured in
Tesseract on a 4-core Xeon VM (`bench/results/xeon-4core.json`). Ed25519 stands in for Schnorr:
it is the same kind of curve arithmetic but not Bitcoin's library, so read that row as an order of
magnitude.

<!-- table:cpu -->
| Block full of | Signatures per block | Verify (µs, one core) | Verify time per block (s, one core) |
|---|---|---|---|
| Schnorr (BIP 340) spends | 6,125 | 48.1 | 0.295 |
| FN-DSA-512 (Falcon) spends | 1,808 | 41.1 | 0.074 |
| ML-DSA-44 spends | 931 | 39.5 | 0.037 |
| SLH-DSA-SHA2-128s spends | 473 | 464.3 | 0.220 |
| SLH-DSA-SHA2-128f spends | 226 | 967.0 | 0.219 |
| Schnorr, worst case the BIP 342 budget allows | 80,000 | 48.1 | 3.848 |
<!-- /table -->

**[Measured]** verify times, **[Estimate]** per-block totals. A block of SLH-DSA-128s spends needs
about 0.22<!-- fig:slh128s_cpu_s --> s of one core. The worst block today's rules allow is
80,000<!-- fig:worst_sigops --> signature checks: BIP 342's budget allows one check per 50 witness
weight units, and BIP 141 caps legacy sigops at 80,000. That block takes about
3.85<!-- fig:worst_cpu_s --> s. Post-quantum signatures carry so many bytes per check that the
weight limit caps their verification cost well below today's worst case.

**Design rule 1 [Conjectured].** Charge a post-quantum check the standard 50 against the sigops
budget. Each signature brings hundreds to thousands of witness bytes, and so far more budget than
it spends. The danger would be a scheme that costs more CPU per witness byte than Schnorr does.
In the table, every measured post-quantum scheme costs less per byte.

## 6. One-time keys and fee bumping

WOTS+ signs a digest one base-16 digit at a time. For each digit d, the signature reveals the
value d steps along that digit's hash chain. Anyone can hash forward from there, but no one can
go back. A checksum of the digits makes "every digit at least as large as one signed digest" hold
for that digest alone. So one signature reveals nothing that signs another message.

**Proposition 1 [Proven].** After k signatures from one WOTS+ key, an attacker can sign any digest
whose every digit, checksum digits included, is at least the smallest digit those k signatures
revealed on the same chain.

*Proof.* On chain i the attacker holds the chain value at step min_j d_i^(j). Hashing forward
gives every later step, and a signature on a digest needs exactly the values at its digits. ∎

Bitcoin produces such second signatures in ordinary use:

- **Replace-by-fee.** A fee bump is a new transaction with a different fee, so it has a different
  sighash. If the bump is signed with the same one-time leaf, two signatures are now public.
- **Eviction and re-signing.** A transaction that falls out of mempools, or is pinned by a
  third party, gets re-signed with a new fee or new inputs.
- **Reorgs.** A transaction that a reorg makes invalid (for example, a parent was double-spent)
  gets re-signed against different coins.

The attacker does not need a quantum computer. They write a transaction paying themselves and vary
any free field (lock time, an output amount, a nonce output) until its sighash meets
Proposition 1's condition. Then they broadcast it with a higher fee than the victim's. We
computed exactly how many attempts that takes:

<!-- table:reuse -->
| WOTS+ key | Signatures made with it | Median forging work (log2 attempts) | Easiest 10% | Easiest of 400 |
|---|---|---|---|---|
| n=16 (35 chains) | 1 | 128.0 | 128.0 | 128.0 |
| n=16 (35 chains) | 2 | 29.2 | 17.9 | 12.5 |
| n=16 (35 chains) | 3 | 14.7 | 10.9 | 6.2 |
| n=16 (35 chains) | 4 | 10.1 | 7.7 | 4.7 |
| n=32 (67 chains) | 1 | 256.0 | 256.0 | 256.0 |
| n=32 (67 chains) | 2 | 60.4 | 36.2 | 29.5 |
| n=32 (67 chains) | 3 | 31.3 | 23.0 | 16.8 |
<!-- /table -->

**[Measured]** `model/wots_reuse.py`, raw output in `results/wots_reuse.md`. For each row, 400
random sets of signed digests are drawn with a fixed seed. For each set, the probability that a
random digest passes is computed exactly by a dynamic program over the checksum. A test checks it
against brute-force enumeration on a small key. One signature leaves only the signed digest itself,
so forging costs a full 2^128 (n=16) or 2^256 (n=32) second preimage, as it should. **Two**
signatures from a Tesseract-sized key (n=16) drop the median to 2^29.2<!-- fig:reuse_n16_k2_median -->
attempts: at roughly a microsecond per sighash, minutes on one laptop core **[Estimate]**. Even n=32 falls to 2^36.2<!-- fig:reuse_n32_k2_p10 -->
in the easiest tenth of cases.

**Design rule 2.** A wallet using one-time signatures must never sign twice with the same leaf,
whatever the reason. Three ways to meet that, cheapest first:

1. **Fee bumps by child-pays-for-parent only.** The original transaction is never re-signed. The
   wallet adds a child that pays the fee. This needs an output the wallet controls, such as a
   change output or an anchor.
2. **Several one-time leaves per output.** A depth-3 tree gives eight leaves, so up to seven
   bumps, for 96<!-- fig:fee_tree_depth3_bytes --> extra bytes on the spend. Each bump uses a
   fresh leaf. The wallet keeps a record of used leaves and refuses to reuse one, the same
   discipline as Tesseract's KES counter. (Tesseract found that restoring a node from an old disk
   image breaks that counter. The same failure applies here.)
3. **A stateless fallback leaf** (SLH-DSA or ML-DSA) for any re-signing. It is larger, but reuse
   is safe.

A wallet that cannot keep state reliably should not use one-time keys at all.

## 7. Migration

### 7.1 What is exposed

**[Cited, secondary]** Two recent estimates put the bitcoin whose public keys are already on chain
(P2PK outputs, reused addresses, Taproot outputs) at about 7.2 million BTC. Definitions differ
between trackers. Bitcoin Years (December 2026) counts 7.25 million: 1.91 million exposed by design (P2PK and
Taproot) and 5.33 million through reused or spent-from addresses. A Delving Bitcoin roadmap counts
7.16 million, 35.6% of supply, at block 975,019. We have not reproduced these numbers from the
chain. **[Gap]**: an exposure scan over a node's UTXO set, published with the code.

### 7.2 How long moving everything takes

Moving a coin from a legacy output to P2MR is an ordinary spend with today's signature. The large
post-quantum signature is paid later, when the new coin is spent. So migration time depends on
the legacy input type. Batching many inputs into one transaction spreads the output and framing
cost and leaves roughly the input alone. The table covers both extremes, for all
162<!-- fig:utxo_count_m --> million outputs (ByKaranteli, block 978,828, secondary source):

<!-- table:migration -->
| Every UTXO is a… | Move | Weight per UTXO (WU) | Days at 100% of blocks | Days at 25% of blocks | Days at 10% of blocks |
|---|---|---|---|---|---|
| P2TR key path | batched (input only) | 230 | 65 | 259 | 647 |
| P2TR key path | alone (1 in, 1 out) | 444 | 125 | 500 | 1,249 |
| P2WPKH | batched (input only) | 272 | 76 | 306 | 765 |
| P2WPKH | alone (1 in, 1 out) | 486 | 137 | 547 | 1,367 |
| P2PK | batched (input only) | 456 | 128 | 513 | 1,282 |
| P2PK | alone (1 in, 1 out) | 668 | 188 | 752 | 1,879 |
| P2PKH | batched (input only) | 592 | 166 | 666 | 1,665 |
| P2PKH | alone (1 in, 1 out) | 804 | 226 | 904 | 2,261 |
<!-- /table -->

**[Estimate].** Real migration would mix all these types and compete with ordinary payments. If
migration had a quarter of every block, moving everything would take 259<!-- fig:migrate_best_days_25 -->
to 904<!-- fig:migrate_worst_days_25 --> days. At a tenth of every block, it could take up to
6.2<!-- fig:migrate_worst_years_10 --> years.

### 7.3 Against BIP 361's schedule

**[Cited]** BIP 361 (Draft, Informational) proposes two phases after a post-quantum output type is
active:

- **Phase A**, 160,000 blocks (about 1,111<!-- fig:bip361_phase_a_days --> days) after activation,
  stops sends to quantum-vulnerable outputs.
- **Phase B**, two years later, restricts ECDSA and Schnorr spends to a quantum-safe rescue
  protocol.

Its authors note that no rescue is known for P2PK outputs, since nothing but the key itself proves
ownership, and support a separate "Hourglass" rule for those.

Our numbers say the Phase A window is long enough on block space alone, if migration gets a
quarter of every block or more. Whether coins actually move in time is a question of wallets and
people, not bytes. **[Gap]** Phase B's rescue protocol is not specified in BIP 361 yet, and it is
the part that decides whether late movers lose their coins.

### 7.4 Migration while a quantum computer exists

If migration happens only after a capable quantum computer exists, every migration spend reveals
its public key in the mempool, and the coin can be stolen before it confirms. P2MR does not help
with coins that are not in P2MR yet. The fix is a commit-then-reveal rule that binds the spend
before revealing the key. That is the job of BIP 361's Phase B rescue protocol. **[Gap]**

## 8. Wallets, multisig and Lightning

### 8.1 Key derivation

**[Gap]** BIP 32's hardened derivation is hashing (HMAC-SHA512) and can seed any post-quantum key
pair. Its non-hardened derivation is curve arithmetic: anyone holding an xpub can derive a child
public key. Watch-only wallets, payment servers and descriptor wallets depend on that, and no
standardised post-quantum scheme offers it. Kudinov and Nick discuss the limits of hash-based
schemes here (ePrint 2025/2203), and a later paper covers lattice schemes (ePrint 2026/1628).
Until something exists, a watch-only wallet needs a precomputed list of P2MR addresses from the
signing device.

Key generation cost matters for hardware wallets. Tesseract measured SLH-DSA-128s key generation
at 28 ms and signing at 213 ms on one Xeon core **[Measured, Tesseract]**. A microcontroller would
be one to two orders of magnitude slower. **[Estimate]**

### 8.2 Multisig and aggregation

Leaf-script multisig works today with any signature opcode (section 4.3). What is lost is
aggregation. MuSig2 and FROST make k-of-n look like one key and one signature, so the cost is
private and constant. No standardised post-quantum scheme aggregates. Tesseract met the same wall
in Cardano stake certificates and answered with Telescope/ALBA certificates, which prove a weighted
majority signed by sampling. A block-level proof that compresses many post-quantum signatures is
a research direction, not a design. **[Conjectured]**

### 8.3 Lightning

HTLC hashlocks and timelocks survive unchanged. Channel funding outputs can become 2-of-2 P2MR
leaves with stateless signatures (never one-time keys: channel updates re-sign constantly).
Per-commitment points, revocation keys and PTLC adaptor signatures are all curve arithmetic. They
need a redesign. **[Gap]**

## 9. A real node, a real signature, and the missing check

`experiment/` now builds the smallest honest end-to-end version and runs it
against Bitcoin Core 32.1 on regtest (`results/regtest_pq.md`, generated by
the run; test coins only). P2MR is not in released Core, so the output is the
closest thing a real node validates today: a Taproot output with BIP 341's
NUMS internal key and one leaf, `<pub_seed || wots_pk> OP_SUCCESS80`. The
signature is Tesseract's WOTS+ over SHA-256 (n=16, w=16, 35 chains, same
framing as `src/wots.rs`), signing the actual BIP 341/342 tapscript sighash
of the spending transaction -- the sighash code is anchored to BIP 341's
published test vectors -- split 272+288 bytes so each witness element
respects the 520-byte limit. Signing is write-ahead and one-time: the leaf is
claimed on disk before the signature exists, and a second signature is
refused, which is section 6's design rule made real.

**[Measured]** Baselines first: a P2TR key-path 1-input/2-output spend
measured 66 witness bytes and 616 WU, exactly the model; P2WPKH measured
107 and 657 against the model's 108 and 658 (a 71-byte DER signature where
the model assumes 72). The WOTS+ spend measured a 636-byte witness and
1,186 WU (297 vB). Against the model as first written (P2MR 585 bytes and
1,135 WU) all 51 extra bytes were accounted for: Taproot's 33-byte control
block against P2MR's 1 (+32), the 16-byte public seed a real leaf must carry
next to the 16-byte key the model priced (+16), and the extra length prefix
from splitting the signature (+3). The slice-2 crypto review
(`docs/crypto-review.md`) has since applied that correction: the model now
prices the implemented leaf at 604 P2MR witness bytes, so the measured 636
is the model plus Taproot's 32 control-block bytes exactly, pinned by a
test. That review also records what the format does not yet earn: the
deterministic 128-bit sighash compression is a birthday bound (about 2^64
classical) against an attacker who knows the public seed before signing and
can shape the transaction, with no per-signature randomizer of the kind
SLH-DSA uses; chain starts are not bound to the public seed, so one secret
must never be reused across seeds; and concrete multi-target bounds and
Kudinov-Nick pricing are still owed. **[Gap]**

**[Measured]** Core's mempool refused the OP_SUCCESS spend on policy
("OP_SUCCESSx reserved for soft-fork upgrades"); consensus accepted the block
containing it. Then the boundary, demonstrated rather than asserted: a
second leaf spent with an all-zero signature was rejected by our validator
and accepted by stock Core consensus anyway, because OP_SUCCESS succeeds
unconditionally until a soft fork redefines it. So the signature, sighash
binding, leaf format and one-time discipline are real and node-tested; the
consensus check does not exist in Bitcoin, and until it does, anyone who can
get such a transaction into a block can spend the output. This is a research
prototype in Python (standard library only, integrated with Core RPC); the
Rust crate below inherits documented formats, not guesses.

**The rollback half of one-time discipline, closed signer-side.** The
write-ahead local claim above is crash-safe but not rollback-safe: restoring
the wallet state from an older backup reopens a signed leaf, the failure
Tesseract found for its KES counter. `experiment/anchor_btc.py` ports
Tesseract's answer (its `src/anchor.rs`): the state that must never go
backwards lives outside the restorable image, bound to one enrolled wallet
identity, advanced write-ahead before a signature exists, fail-closed on
any doubt. One adaptation: hash-KES positions are ordered, so Tesseract's
anchor is a scalar high-water mark; Bitcoin leaves are unordered random
keys, so the monotonic state here is an append-only set of reserved leaf
identities, never pruned. **[Measured]** On the same regtest node
(`results/regtest_anchor.md`), a leaf spent through the anchored signer
(636 witness bytes, 1,186 WU, mined) could not be re-signed after the
wallet state was restored from a pre-signing snapshot: asked for a
different transaction on the same UTXO, higher fee, the anchor refused,
while a fresh leaf spent normally. Tests pin the rest of the contract:
unavailable anchor, wrong wallet identity, and local history the anchor
never saw all fail closed; a crash after reservation burns the leaf; eight
cloned signers racing one leaf release exactly one signature; and an
unanchored control does re-sign after rollback. **[Gap]** The file adapter
cannot prove its directory is truly outside the restorable image, and a
malicious holder of an exportable leaf secret can sign around any anchor
software consults. This protects the honest wallet from itself; consensus
still does not check the signature.

**The check itself, in a patched node.** `core-patch/` is a 216-line patch
against Bitcoin Core v32.1 that redefines `OP_SUCCESS80` in tapscript as
`OP_CHECKSIG_WOTS`, behind a regtest-only buried deployment
(`-testactivationheight=wots@H`; the flag is additionally gated to regtest
in `GetBlockScriptFlags`). Same leaf and 272+288-byte signature split as
above, SIGHASH_DEFAULT only, validation budget 50, empty signature pushes
false, malformed sizes fail the script. Testing found a second policy wall
the design had not priced: stock relay caps tapscript stack items at 80
bytes, so a real WOTS+ spend was `bad-witness-nonstandard` even with
consensus willing; while active, a leaf containing the opcode gets a
288-byte item limit. **[Measured]** Two isolated regtest nodes, 40/40
checks (`results/patched_core.md`): pre-activation, the forged all-zero
spend still mines, stock behaviour unchanged; active, the valid spend
(636 witness bytes, 1,186 WU) is allowed by the mempool, relayed and
confirmed, and the forged, tampered-amount, wrong-leaf, malformed-split
and empty spends are each rejected by both the mempool and a
`generateblock` consensus attempt, chain height unmoved. The C++ verifier
agrees with the Python reference on frozen vectors plus 500 deterministic
mutations (539 checks). **[Gap]** Core's own unit and fuzz suites were not
built in this container; annexes, code separators, other sighash types,
multi-input spends and P2MR are unexercised. This is a prototype soft fork
on regtest: Bitcoin is not quantum-resistant until its consensus adopts a
check like this.

## 10. Claims register

| # | Claim | Label | Where checked |
|---|---|---|---|
| B1 | The model reproduces BIP 360's witness sizes (103 + 32m, 105 + 32m from m = 8, the 32/34-byte saving) and the standard input sizes (57.5, 68, 148 vB) | **[Proven]** by test | `tests/test_models.py` |
| B2 | A block holds ×1.9 (WOTS+ n=16) to ×28.7 (SLH-DSA-128f) fewer one-in, two-out payments than today | **[Estimate]** | section 4.1, `model/blockspace.py` |
| B3 | A block full of post-quantum spends verifies faster than today's worst-case block | **[Measured]** inputs, **[Estimate]** totals | section 5 |
| B4 | After k signatures, any digest dominating the per-chain minima can be signed | **[Proven]** | section 6 |
| B5 | Two signatures from an n=16 WOTS+ key let anyone forge in a median of 2^29.2 attempts | **[Measured]** | `model/wots_reuse.py`, `results/wots_reuse.md` |
| B6 | Fee bumping by re-signing with a one-time key is unsafe; CPFP, leaf trees or a stateless fallback are safe | **[Proven]** from B4 for the unsafe part; **[Conjectured]** that the three options cover practice | section 6 |
| B7 | Moving every output takes 65 to 226 days of full blocks | **[Estimate]** from a secondary UTXO count | section 7.2 |
| B8 | A stateless post-quantum opcode in P2MR must lift BIP 342's 520-byte element limit; the WOTS+ leaf splits its signature instead | **[Cited]** BIP 342 | section 3 |
| B9 | xpub derivation, key aggregation, Lightning revocation, silent payments and BIP 324 have no post-quantum drop-in | **[Gap]** | section 8, table 2 |
| B10 | Proof of work, txids and Merkle proofs need no change | **[Cited]** | Aggarwal et al. 2017 |
| B11 | On a real Core 32.1 regtest node, P2TR measured exactly the model (66 B / 616 WU) and a WOTS+ leaf spend measured 636 B / 1,186 WU, exactly the corrected P2MR model (604 B, public seed and signature split included) plus the 32 extra Taproot control-block bytes | **[Measured]** | section 9, `results/regtest_pq.md` |
| B12 | A forged WOTS+ spend is rejected by our validator and accepted by stock Core consensus; the signature check needs a soft fork | **[Measured]** | section 9, `experiment/regtest_pq.py` |
| B13 | A wallet rolled back to a pre-signing snapshot cannot re-sign an anchored leaf (real regtest spend, then refusal); unavailable/wrong-key/unanchored-history fail closed and eight clones racing one leaf release one signature | **[Measured]** | section 9, `results/regtest_anchor.md`, `tests/test_anchor.py` |
| B14 | A production anchor adapter (separate machine, TPM/HSM, witness) and non-exportable leaf keys | **[Gap]** | section 9 |
| B15 | Patched Core v32.1 (regtest-only WOTS+ opcode): valid spend relays and confirms; forged, tampered, wrong-leaf, malformed and empty spends rejected by mempool and consensus; pre-activation stock behaviour unchanged (40/40 node checks, 539 C++/Python vector checks) | **[Measured]** | section 9, `core-patch/`, `results/patched_core.md` |
| B16 | The deterministic 128-bit sighash compression has no per-signature randomizer (birthday bound if the seed is known pre-signing), chain starts are not bound to the public seed, and concrete multi-target bounds are owed | **[Gap]** | `docs/crypto-review.md` |

## 11. What comes next

1. **A Rust crate** with the leaf formats, WOTS+ over SHA-256 (Tesseract `src/wots.rs` already has
   a SHA-256 instance), an SLH-DSA wrapper, used-leaf bookkeeping that refuses reuse, and fuzzing
   of every parser.
2. **An exposure scan** of a node's UTXO set, to replace the secondary figures in section 7.1.
3. **A signet with a post-quantum opcode**: the patched node exists (section 9, B15); next
   `OP_SUCCESSx` checks for SLH-DSA or ML-DSA in P2MR leaves,
   mined by us, test coins only. Every size in section 4 becomes a measured transaction.
4. **The OP_CAT WOTS demo** on Bitcoin Inquisition signet. It runs without a new opcode, and the
   reuse attack from section 6 can be shown against it with test coins.
5. **Pricing Kudinov–Nick parameter sets** once we have reproduced their scripts.

## References

- BIP 340, 341, 342 (Schnorr, Taproot, tapscript); BIP 141 (SegWit weight); BIP 324 (v2 transport);
  BIP 352 (silent payments): <https://github.com/bitcoin/bips>
- BIP 360, Pay-to-Merkle-Root, Draft v0.13.0: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
- BIP 361, Post Quantum Migration and Legacy Signature Sunset, Draft: <https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki>
- FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), NIST, 2024. The Falcon specification, for FN-DSA.
- M. Kudinov, J. Nick. Hash-based Signature Schemes for Bitcoin. ePrint 2025/2203: <https://eprint.iacr.org/2025/2203>
- Lattice-based Signature Schemes for Bitcoin. ePrint 2026/1628: <https://eprint.iacr.org/2026/1628>
- conduition. OP_CAT Enables Winternitz Signatures. bitcoindev mailing list, June 2025: <https://groups.google.com/g/bitcoindev/c/Zx_NMqZH65Y>
- D. Aggarwal, G. Brennen, T. Lee, M. Santha, M. Tomamichel. Quantum attacks on Bitcoin, and how to protect against them. arXiv:1710.10377: <https://arxiv.org/abs/1710.10377>
- Bitcoin Years, quantum exposure tracker: <https://bitcoinyears.com/quantum/>
- Making Bitcoin and elliptic-curve assets quantum-safe: a migration roadmap. Delving Bitcoin: <https://delvingbitcoin.org/t/making-bitcoin-and-elliptic-curve-assets-quantum-safe-a-comprehensive-migration-roadmap/3266>
- ByKaranteli, quantum exposure dashboard: <https://bykaranteli.com/quantum>
- Tesseract white paper and benchmarks: <https://github.com/Kshot3000/Tesseract>
