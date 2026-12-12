# Crypto review of the prototype WOTS+ leaf (issue #3, slice 2)

Scope: the choices `experiment/wots_btc.py` and the patched-Core verifier
(`core-patch/0001-wots-opcode.patch`) actually implement — n=16, w=16, 35
chains, a deterministic 16-byte compression of the 32-byte BIP 342 sighash,
length-prefixed domain framing, a per-leaf 16-byte public seed, and chain
starts derived from a 32-byte leaf secret. This is an internal review of a
regtest prototype, not an audit, and no finding here makes the format ready
for a real soft-fork proposal. Bitcoin is not quantum-resistant until its
consensus adopts a check like this. Test coins only.

Labels are the paper's: **[Proven]** short argument written out,
**[Cited]**, **[Measured]** in this repository, **[Estimate]**,
**[Conjectured]**, **[Gap]**.

## What changed in code this slice

- **The block-space model now prices the implemented leaf [Measured].**
  It previously charged a 16-byte public key and one 560-byte signature
  element. A real leaf carries a 16-byte public seed next to the 16-byte
  compressed key (+16 B), and the signature rides as 272+288 bytes so no
  element breaks BIP 342's 520-byte limit (+3 B of length prefix). The
  P2MR depth-0 witness is therefore 604 B, not 585 B; plus Taproot's 32
  extra control-block bytes it reproduces the measured regtest witness
  exactly (636 B, `results/regtest_pq.md`), pinned by a test with no
  unexplained remainder. The one-in/two-out payment is 1,154 WU and
  3,466 per block (×1.9 fewer than today, not ×1.8). The hypothetical
  n=32 row is priced the same way — 32-byte seed + 32-byte key, 67 chains
  split chain-aligned under 520 bytes — at 2,227 B witness / 1,440 per
  block; no n=32 signer or opcode exists here.
- **Key-material lengths are enforced.** `generate()` always made a
  32-byte secret and a 16-byte seed, but the constructor and helpers
  accepted anything, including an empty secret. Off-size secrets, seeds
  and sighashes now raise before deriving or signing anything. The wire
  format and the frozen C++/Python vectors are unchanged.

No consensus or signer format change was made this slice. The two format
findings below need a deliberate design decision (and new vectors), not a
silent edit.

## Finding 1 — the 128-bit digest is a collision bound, not 128-bit security in every game

`sighash_digest` is a deterministic, public-seed-bound compression of the
32-byte sighash to 16 bytes, with no per-signature randomizer.

- **After one signature, against a fixed leaf [Proven, paper §6]:** the
  checksum leaves only the signed digest itself signable from what was
  revealed, so a forger needs a different sighash with that exact
  128-bit digest — a generic second-preimage problem, about 2^128
  classical hash evaluations or about 2^64 idealized Grover queries
  **[Estimate]** (query counts, not wall-clock or cost; no concrete
  quantum resource estimate is claimed).
- **Before signing, if the attacker knows the public seed and can
  influence what gets signed [Estimate]:** finding *some* colliding
  pair of sighashes is a birthday problem, about 2^64 classical hash
  evaluations for an unconstrained pair. Real transactions constrain
  both sides — one the wallet will actually sign, one that spends the
  same leaf to the attacker — which can raise the cost, and a Taproot
  leaf's seed is normally hidden until the spend reveals it. A
  counterparty who was given the leaf script, or any flow that exposes
  it early and lets an outsider shape the transaction, removes that
  mitigation. 2^64 is not practical today, but it is not a 128-bit
  margin either, and the paper must not describe n=16 as "128-bit
  security" without naming the game.
- **Contrast [Cited, FIPS 205]:** SLH-DSA hashes the message with a
  per-signature randomizer `R` derived from secret key material, so an
  attacker cannot precompute collisions against the exact function the
  signer will use. This prototype has no equivalent. Adding one costs
  witness bytes and changes the opcode format; widening the digest
  costs chains. **Which, if either, is a design decision [Gap]** — it
  should be settled before anyone proposes this format beyond regtest.
- **Multi-target [Gap]:** the public seed separates one leaf's hash
  function from another's, and chain/step addresses separate positions
  inside a leaf, but this review does not derive a concrete bound for
  an attacker grinding against many leaves and many chains at once.
  Per-leaf seeds are the right shape; a number is still owed.

## Finding 2 — chain starts are not bound to the public seed

`_sk(secret, i)` derives chain `i`'s start from the secret and a fixed
address `(0, 0, 0, i)` only. The public seed enters the chain hash, the
public-key compression and the message digest — but not the chain starts.

**[Proven, by reading the derivation]** If the same secret were ever used
with two different public seeds, both leaves would share all 35 chain
starts. A signature reveals the chain value at its digit, so every
digit-0 chain in one leaf's signature hands over that chain's start for
the other leaf outright, and the one-time discipline the anchor enforces
per leaf would not see it, because the leaves have different identities.

This is not reachable through `OneTimeSigner.generate()`, which draws a
fresh secret and seed per leaf, and no code in this repository reuses a
secret across seeds. It is reachable through the constructor, and it is
exactly the shape a future deterministic wallet ("one wallet secret, a
fresh seed per leaf") would walk into. In Tesseract the address varies by
period/offset, so the fixed address here is an adaptation artifact, not
an inherited guarantee.

**Recommendation [Gap, design decision]:** bind chain-start derivation
to the public seed (or a leaf identifier) before any deterministic
derivation exists, accepting new test vectors and that old regtest leaves
do not carry over; until then the rule is one fresh secret per leaf,
never a shared secret with fresh seeds.

## What held up

- **Framing and domain separation [Proven, by inspection].** Every hash
  input is `u32le(len tag) || tag ||` then `u64le(len part) || part` per
  part, so part boundaries cannot be shifted to alias another input.
  Tags separate the four roles (`f`, `wots-pk`, `msg`, `wots-sk`); the
  chain hash also carries the public seed and the chain index and step,
  so a value from one chain or step is not a valid input at another
  position under the same tweak. Outputs are SHA-256 truncated to 16
  bytes throughout.
- **The sighash binding is Bitcoin's, not ours [Cited, BIP 341/342].**
  The 32-byte input to the compression is the tapscript sighash, which
  already commits to the transaction, prevouts, tapleaf hash and
  code-separator position; the prototype adds no home-made transaction
  serialization to the signed data. SIGHASH_DEFAULT only, in both the
  Python signer and the patched node.
- **Verifier parity [Measured, slice 1].** The C++ verifier and the
  Python reference agree on the frozen vectors and mutations in
  `core-patch/`; this slice changed no verification math. The C++
  `memcmp` on the public key is not constant-time and does not need to
  be: every verifier input is public.
- **Reuse is the dominant failure, at either size [Measured, paper §6].**
  n=32 widens the digest to 256 bits and roughly quadruples the witness
  (2,227 B vs 604 B in the model), but two signatures from one n=32 key
  still drop median forging work to about 2^60.4 attempts in
  `model/wots_reuse.py`. Size does not buy reuse safety; the anchor and
  fresh-leaf discipline do that work.

## Not reviewed / still owed

- **Kudinov–Nick parameter sets [Gap].** Not reproduced from their
  scripts in this slice, so no sizes from ePrint 2025/2203 are imported
  into the model or quoted here. Pricing them remains its own slice.
- **Concrete multi-target and quantum cost bounds [Gap]** (Finding 1).
- **Validation cost in the node [Gap].** Verification is at most 525
  chain-hash calls by the loose per-chain bound (35 chains × 15 steps),
  plus the digest and public-key hashes, charged 50 against the BIP 342
  budget like a Schnorr check. Nobody has measured patched-Core
  verification time or stressed the budget with many sigops; that is in
  the unexercised-edges list, not settled by counting hashes.
- **Independent review [Gap].** This review was written by the same team
  that built the prototype.
