# Tesseract for Bitcoin: a fork that makes Bitcoin quantum resistant

White paper, draft 0.4, 31 December 2026. Research prototype, not audited. The fork runs on private
test nodes with test coins only. It is a proposal. Bitcoin has not adopted it, and only its users can.

## Since draft 0.3

| What | In draft 0.3 | In draft 0.4 | Where |
|---|---|---|---|
| Coins on bare public keys, and reused loose keys | Frozen at stage 3 | Rescued, if the owner made a dated proof in time | [Section 6.4](#64-a-dated-proof-for-keys-that-were-never-secret) |
| Something an owner can do today | Nothing | Make that proof, with their own wallet | [Section 6.4](#64-a-dated-proof-for-keys-that-were-never-secret) |
| Age of a promise | Older than the first sight of its secret | 1,008 blocks older. The old rule had a hole | [Section 6.1](#61-promise-wait-open) |
| Bitcoin Core's own unit tests on our code | All 155 suites pass | All 156 suites pass | [Section 8](#8-what-ran) |
| Labelled claims | 20 | 23 | [Section 13](#13-claims-register) |
| Works on Bitcoin mainnet | No | No | [Section 10](#10-how-far-the-safety-goes) |

## Abstract

Every bitcoin is guarded by an elliptic curve key, and a large enough quantum computer can work out the private key
from the public one. This paper proposes a change to Bitcoin's own rules that ends that dependence. It is a soft
fork: it only makes rules stricter, so nodes that never upgrade can stay on the same chain. It is not a new coin and
not a layer 2. Every existing bitcoin stays a bitcoin.

The fork comes in three stages. First, a new kind of address, spent with a hash-based signature. Second, no new
coins to old kinds of address. Third, a curve signature stops being enough: an old coin moves only if its owner
also proves a secret that a quantum computer cannot work out.

For the signature we chose SHRINCS (BIP 363, a draft), which rests on SHA-256 alone. Bitcoin already rests on SHA-256
for its history and its mining. A key and its first signature take 596<!-- fig:f_keysig --> bytes, against
3,732<!-- fig:f_mldsa_keysig --> for ML-DSA-44. An everyday payment grows to 290<!-- fig:f_first_vb --> vB,
1.9<!-- fig:f_first_ratio --> times today's.

All three stages are built into Bitcoin Core 32.1. On private test nodes, payments and rescues of old coins confirmed,
and 21<!-- fig:f_refused --> attacks were refused by the mempool and again inside a block. An unmodified Bitcoin node followed the
upgraded chain through all three stages to the same block and the same set of coins.

**What stands between this and real bitcoin.** SHRINCS is a draft and its security proof is unfinished. Nobody
outside the project has reviewed our code. Old coins whose public key was never a secret need a proof that their owner dated before
quantum computers exist. Stage 3 freezes those that have none, rather than leave them to a thief. Whether to do that is for Bitcoin's users to decide.

## 1. How to read this paper

The labels are Tesseract's. Every claim carries one:

| Label | Meaning |
|---|---|
| **[Proven]** | Proved in this paper. The argument is written out here and is short enough to check by hand. It has not been peer reviewed. |
| **[Cited]** | Fixed by a standard or a BIP, or shown in a published paper. We give the reference. |
| **[Measured]** | Produced by code in this repository, with the file that holds the raw result. |
| **[Estimate]** | Arithmetic from published figures or from measured sizes. |
| **[Conjectured]** | We believe it and give an argument, but no complete proof exists. |
| **[Gap]** | A known missing piece. |

The numbers about the fork come from one run of `fork/regtest.py`, kept in `results/fork.json`, one of `fork/regtest_pact.py`,
kept in `results/pact.json`, and from `fork/bench.py`. `scripts/check_paper.py` runs in CI and fails if a table or a marked figure here differs from them.
Sizes are in bytes (B), transaction weight in weight units (WU), and virtual size in vbytes (vB, a quarter of a
weight unit). A block holds 4,000,000 WU. The exact rules are in [`docs/fork.md`](https://github.com/Kshot3000/Tesseract-on-Bitcoin/blob/main/docs/fork.md).

**Short answers.**

- *Is this a new coin?* No. It is an upgrade to Bitcoin. Your coins stay where they are.
- *Hard fork or soft fork?* Soft. Old nodes accept every block that the new rules allow.
- *Hashes or ML-DSA?* Hashes. Section 3 says why, and what that costs.
- *What happens to my old coins?* Move them to a new address before stage 3 and nothing else changes for you. After stage 3
  most can still be rescued. Section 6.3 lists those that cannot.
- *Can I use it today?* No. It runs on a private test network. Do not send real coins to it.

## 2. What has to change

Shor's algorithm turns a public key into its private key. Bitcoin shows public keys in three places, and each
needs its own answer.

| Where the key is shown | What an attacker can do | What answers it |
|---|---|---|
| In the coin itself: Taproot, P2PK, and any address that was used before | Take the coin at leisure | Stage 1 gives a safe place to go. Stage 2 stops new exposure. Stage 3 ends the theft |
| In a payment that waits for a block | Replace the payment before it confirms | Stage 1. The new signature gives nothing away |
| In old coins whose owner never moves them | Take the coin years later | Stage 3, with a rescue for owners who can prove more than the key |

**[Cited, secondary]** Two trackers put the bitcoin whose keys are already public at about 7.2 million (Bitcoin Years, December
2026, and a Delving Bitcoin roadmap). We have not reproduced that number.

Mining, transaction ids and Merkle trees use SHA-256 and no curve. Grover's algorithm gives at most a quadratic speedup
against them **[Cited]** (Aggarwal et al. 2017). They stay as they are.

<!-- figure:output -->

## 3. Why hashes, and not ML-DSA

<!-- table:fork_choice -->
| Signature | Rests on | Key (B) | Signature (B) | Payment (vB) | Against today | Payments per block | Needs memory |
|---|---|---|---|---|---|---|---|
| Schnorr, today | Elliptic curves | 32 | 64 | 154 | ×1.0 | 6,493 | No |
| **SHRINCS, everyday** | SHA-256 | 48 | 548 | 290 | ×1.9 | 3,457 | Yes |
| **SHRINCS, fallback** | SHA-256 | 48 | 5,777 | 1,604 | ×10.4 | 623 | No |
| FN-DSA-512 (Falcon) | NTRU lattices, SHAKE | 897 | 752 | 553 | ×3.6 | 1,808 | No |
| ML-DSA-44 | Module lattices, SHAKE | 1,312 | 2,420 | 1,074 | ×7.0 | 931 | No |
| SLH-DSA-SHA2-128s | SHA-256 | 32 | 7,856 | 2,112 | ×13.7 | 473 | No |
<!-- /table -->

Sizes of keys and signatures are **[Cited]** from BIP 363, the Falcon specification, FIPS 204 and FIPS 205. A payment here has one coin in and two out. The
two SHRINCS payments are **[Measured]** on the node, the others are **[Estimate]** from the same transaction format.

<!-- figure:sizes -->

**The assumption.** If SHA-256 broke, Bitcoin would already have failed, because its history and its mining rest on it. A hash-based
signature asks its users to believe nothing new. ML-DSA is a finished NIST standard with years of study behind it, but it
adds a second thing that could break. For money meant to lie untouched for decades, we prefer one assumption to two.

**The size.** Block space is what Bitcoin is short of. An everyday SHRINCS payment is 1.9<!-- fig:f_first_ratio --> times the size of
today's, and one with ML-DSA-44 is 7.0<!-- fig:mldsa44_ratio --> times. Key and signature together are 6.3<!-- fig:f_smaller --> times smaller.

**The price of that choice.** A SHRINCS key has two halves.

<!-- figure:key -->

The small signature needs a wallet that remembers how many it has made. If it uses the same position for two different payments, a thief may be
able to forge a third. The fallback needs no memory, so a wallet restored from its seed words can always pay. It costs
1,314<!-- fig:f_extra_vb --> vB more, once, to move to a fresh key. The rule for wallets is short: *when in doubt, use the fallback.*
ML-DSA has no such rule to break. That is the strongest argument against our choice, and wallet makers should weigh it.

**Maturity.** ML-DSA was standardised in 2024. BIP 363 got its number in December 2026, and its authors call the security proof work
in progress **[Cited]**. The fork puts the check behind one opcode, so a second scheme can be added beside it later, by another soft fork.

## 4. Stage 1: a new kind of address

The new address is Pay-to-Merkle-Root (BIP 360). It holds the hash of a tree of scripts, and no public key. One new
instruction works in those scripts. `OP_CHECKSHRINCS` takes a 48-byte key and a signature and answers true or false.

- **What is signed.** The whole transaction, in the way BIP 342 already defines for Taproot scripts. Change the amount or the
  receiver and the signature no longer fits.
- **Pieces.** Bitcoin limits an item in a script to 520 bytes. The signature arrives in pieces of 520 bytes, and the limit
  stays. Its own first byte fixes its length, so there is only one way to cut it, and nobody on the way can cut it differently.
- **Paying for the check.** Each byte of the signature uses up one unit of the script's validation budget. A script cannot bring
  one signature and have it checked many times.
- **Curves only as an extra.** In a new address a curve signature counts only beside a valid SHRINCS signature. Anyone who doubts a
  young scheme can demand both. Nobody can lock a coin in a new address with a curve key alone and believe it is safe.
- **Sharing control.** Two of three, or any other rule, is a script with several keys. Each signer adds a full signature: two of three
  took 471<!-- fig:f_multi_vb --> vB. Nothing here merges signatures, as MuSig2 does for curves **[Gap]**.

## 5. Stage 2: no new coins to old addresses

From this height a block is invalid if any transaction in it, the miner's reward included, pays an old kind of address. Still allowed are the new
address, data outputs, fee anchors, and address versions that have no meaning yet, so that later upgrades stay possible.

Old coins can still be spent as before, but only into new addresses. From here on the number of exposed coins can only
fall. BIP 361 calls this Phase A.

## 6. Stage 3: old signatures stop being enough

From this height an ECDSA or Schnorr signature on an old coin fails, unless the same transaction carries a **rescue**. BIP 361 plans
such a rescue for its Phase B and leaves the protocol open. It already names the idea we use: the real owner knows something that a quantum computer does not. Ours works like a sealed envelope.

### 6.1 Promise, wait, open

1. **Promise.** The owner puts a small coin in a new address. Its script holds the hash of a secret, and the owner's new
   SHRINCS key. From outside it looks like any other new address.
2. **Wait** 1,008 blocks, about a week.
3. **Open.** One transaction spends the promise together with the old coins. It shows the secret. The SHRINCS signature covers
   the whole transaction, so nobody can point it at another receiver.

<!-- figure:rescue -->

The node checks one more thing. The promise must be *1,008 blocks older than the block in which the chain first showed what the secret rests on*. For that
every node keeps a list of the public keys and scripts it has seen, with the height of the first time. A thief learns the secret when it is shown,
and by then the time to promise is over.

Draft 0.3 only asked for a promise that was *older*. That was not enough. A rescue shows its secret when it is sent, before it is mined. A quick thief could
promise the same secret and be mined first, wait a week, and take any coin the owner had left under it. The test of section 6.4 found this, and both runs now try it.

### 6.2 Which secrets count

| Secret | Works for | Why a quantum computer does not have it |
|---|---|---|
| The hash of a public key or script | Addresses that hide it behind a hash and were never spent from | The chain has never shown the key, so there is nothing to start from |
| The BIP 32 parent key above the last hardened step | Every address of an ordinary seed wallet, reused ones and Taproot too | Going up a hardened step means inverting HMAC-SHA512. That is not a curve problem |

The second kind uses a fact about wallets. Nearly all of them derive their keys from seed words, and the path contains steps that only go
down. A quantum computer that has broken a key at the bottom still cannot climb.

### 6.3 Which old coins can be rescued

| Old coin | After stage 3 |
|---|---|
| P2PKH, P2WPKH, never spent from | Yes, with either secret |
| P2SH, P2WSH, such as a multisig, never spent from | Yes. The script is the secret, as long as at least one of its keys was never shown |
| Reused address from a seed wallet | Yes, with the parent key |
| Taproot from a seed wallet | Yes, with the parent key |
| P2PK coins of the first years, with loose keys | Only with a dated proof, section 6.4 |
| Reused address with a loose key, not from a seed | Only with a dated proof, section 6.4 |
| Old scripts that need no signature | Not affected |

**[Gap]** Coins in the two rows marked *only* have to move before stage 3, or their owners have to make that proof before its cutoff. The others are frozen. We do not know how many
bitcoin that is. The alternative is not that their owners keep them, but that the first quantum computer takes them. Bitcoin's users may still prefer
that, or a slow release such as the "Hourglass" idea that BIP 361 mentions. Stage 3 has its own height, and stages 1 and 2 work without it.

### 6.4 A dated proof for keys that were never secret

A bare public key hides nothing, so the rescues above have nothing to start from. What a quantum computer cannot copy is the *date* of a signature. D. Robinson
proposed in May 2026 that owners sign a message now, keep the signature, and timestamp a hash of it. That is a PACT, a provable address-control
timestamp. No coin moves, and the hash shows nothing. The post leaves the rescue to a future zero-knowledge proof.

We found that the promise of section 6.1 makes that proof unnecessary. The secret is the random number in the signed message:

1. **Today.** The owner's wallet signs a message with the address and a random number. A hash of that signature goes into a Bitcoin block through OpenTimestamps.
2. **After stage 3.** The owner promises the random number, waits 1,008 blocks, and opens: number, signature, and the path of hashes to that block.
3. **The node** checks the signature, follows the path to the Merkle root in the block's header, and asks that the block lies before a cutoff height.

A thief with a quantum computer can sign the same message, but not in an old block. Copying the owner's opening does not help either, because the copy needs its own promise,
and that comes too late. What this gives up is privacy: the opening shows the old signature.

On the test nodes a coin on a bare 2009-style key, a reused address, a Taproot coin and a reused two-of-two address were rescued this way **[Measured]**. The first
took 492<!-- fig:f_pact_vb --> vB. The largest opening was 573<!-- fig:f_pact_annex --> bytes. 10<!-- fig:f_pact_refused --> attempts were refused, some by a thief
who has every old private key. The timestamps in that run come from a stand-in for an OpenTimestamps server.

The rules are in [`docs/pact.md`](https://github.com/Kshot3000/Tesseract-on-Bitcoin/blob/main/docs/pact.md), and a page that makes such proofs today is in [`pact/`](https://github.com/Kshot3000/Tesseract-on-Bitcoin/tree/main/pact). It never sees a key. Nothing on Bitcoin accepts
these proofs yet. Three limits matter most. The cutoff has to come before quantum computers do. The proof shows control of a key, so a former owner can make one too.
And an owner who never hears of it, or has lost the key, is not helped.

## 7. One soft fork in three stages

<!-- figure:stages -->

**Proposition 1.** *Every block that the new rules accept is accepted by the old rules.*

*Proof.* The fork changes four things. (1) A spend from a version 2 output, which the old rules always allow, must now satisfy the committed script. (2)
Inside such a script an opcode that always succeeded now checks a signature, and a curve signature alone fails. (3) Outputs of old kinds
are refused from stage 2. (4) A curve signature that was enough needs a rescue from stage 3. Each is one more condition on a block, and none removes an old
condition. A block that meets all the new conditions therefore meets the old ones. ∎

So a node that never upgrades stays on the chain, as long as most mining power enforces the new rules. It also explains why upgrading
matters: an old node would accept a theft that only the new rules forbid. As with every soft fork, a chain split is possible if miners and the
economy disagree.

**A hard fork buys little here.** It could lift the 520-byte limit or give signatures cheaper space. The price is that every node, wallet and exchange has
to upgrade on the same day, or it follows another coin. We did not need it.

**Timetable [Estimate].** We suggest stage 2 at 160,000 blocks after stage 1, about 1,111<!-- fig:bip361_phase_a_days --> days, and stage 3 two years later. Both intervals
are BIP 361's. In our code the heights can only be set on a private test network.

**Is that enough time to move?** Moving a coin to a new address uses today's small signature. The large one is paid
later, when the coin is spent again.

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

**[Estimate]** for 162<!-- fig:utxo_count_m --> million coins (a secondary count). If moving had a quarter of every block, everything would be moved after
259<!-- fig:migrate_best_days_25 --> to 904<!-- fig:migrate_worst_days_25 --> days, inside the time before stage 2. Whether people act in time is another question.

## 8. What ran

### 8.1 The signature check

We wrote the node's SHRINCS check from the text of BIP 363 alone. Then we compared it with the authors' own code **[Measured]**:

- it accepted all 15 signatures their code made: everyday ones at the start, middle and end of a key, balanced trees, and fallbacks;
- it gave the same answer on all 391 copies with one bit changed;
- it refused every copy with one byte of the signature or key changed, and every wrong length we tried.

The BIP does not come with test vectors of its own yet. This comparison takes their place, and is weaker than an independent review.

### 8.2 Payments and rescues on the node

`fork/regtest.py` starts an upgraded node and an unmodified one beside it. 14<!-- fig:f_steps --> transactions were relayed and mined, up to block
2,191<!-- fig:f_height -->. The ones a user would make:

<!-- table:fork_payments -->
| Transaction | Weight (WU) | Size (vB) |
|---|---|---|
| Everyday payment, first signature of a key | 1,157 | 290 |
| Everyday payment, second signature of that key | 1,173 | 294 |
| Payment with the fallback signature | 6,416 | 1,604 |
| Payment signed with both, curve and SHRINCS | 1,288 | 322 |
| Payment from a shared address, two of three sign | 1,883 | 471 |
| Moving an old coin to a new address (one output) | 485 | 122 |
| Rescue of one reused address (one output) | 1,389 | 348 |
| Rescue of one Taproot coin (one output) | 1,364 | 341 |
| Rescue of four old coins at once (one output) | 2,757 | 690 |
<!-- /table -->

The rescue of four coins took 690<!-- fig:f_rescue4_vb --> vB, one signature and one secret for all of them. It does not include the promise, which is an ordinary small payment.

### 8.3 What was tried against it

The mempool refused every one of these, and so did a block that contained it **[Measured]**:

<!-- table:fork_attacks -->
| Attempt | Why the node refused it |
|---|---|
| Signed with another SHRINCS key | Invalid SHRINCS signature |
| Payment sent to someone else after signing | Invalid SHRINCS signature |
| Signature copied to another coin of the same key | Invalid SHRINCS signature |
| One bit of the signature changed | Invalid SHRINCS signature |
| Signature cut into other pieces | Malformed SHRINCS signature or public key |
| A piece missing | Operation not valid with the current stack size |
| A piece too many | Stack size must be exactly one after execution |
| Undefined hash type | Invalid SHRINCS signature |
| No signature | The script ended with false |
| 2-of-3 with one signature | The script ended with false |
| Curve and SHRINCS, only the curve signs | The script ended with false |
| Curve and SHRINCS, only SHRINCS signs | Script failed an OP_CHECKSIGVERIFY operation |
| One signature checked twice for the price of one | Too much signature validation relative to witness weight |
| Curve key alone in a new address | P2MR spend signed with elliptic curves alone |
| Old coin to an old address | bad-txns-vout-quantum-vulnerable |
| Old coin with its curve signature alone | Elliptic curve signature without a quantum-safe rescue |
| Rescue one block too early | bad-txns-rescue-immature |
| Thief rewrites the rescue and signs with the old keys | Invalid SHRINCS signature |
| Thief opens the copied promise at once | bad-txns-rescue-immature |
| Reused address, thief's hash promise | bad-txns-rescue-seen |
| Thief opens that promise after the full wait | bad-txns-rescue-seen |
<!-- /table -->

In the four attempts of the thief, the thief already holds the private keys of the old coins, as if a quantum computer had delivered them.

### 8.4 The chain as a whole

| Check | Result |
|---|---|
| Unmodified Core 32.1 beside it, through all three stages | Same tip, same set of coins |
| Undo more than 2,000 blocks, back to stage 1, and replay them | Same tip, same set of coins |
| Restart | Same tip, same set of coins |
| A new upgraded node that checks every signature from block 1 | Same tip, same set of coins |
| A mining reward to an old address in stage 2 | Refused |
| Bitcoin Core's own unit test suites, with three new ones for the fork | 156 of 156 pass |
| 16 of the fork's rules removed, one at a time (draft 0.3) | A test fails every time |
| 13 rules about dated proofs and the age of promises removed, one at a time | A test fails every time |

Two of Core's suites switch on every script rule at once and expect ordinary old signatures to pass. Stage 3 refuses those by design. In these two suites
its rule stays off, and our own suite covers it.

## 9. Work for a node

<!-- table:fork_time -->
| Signature | One check (µs) | Checks in the worst block | That block (s, one core) | Bound |
|---|---|---|---|---|
| Schnorr, today | 34 | 80,000 | 2.75 | the most BIP 342's budget allows |
| SHRINCS, first signature of a key | 19 | 7,285 | 0.14 | one byte of block for each byte signed |
| SHRINCS, 41st signature of a key | 22 | 3,401 | 0.07 | the same |
| SHRINCS, fallback | 119 | 692 | 0.08 | the same |
<!-- /table -->

**[Measured]** for one check, on one core of a server processor with SHA-256 instructions; **[Estimate]** for the blocks. An everyday SHRINCS check took 19<!-- fig:f_first_us --> µs and a
Schnorr check 34<!-- fig:f_schnorr_us --> µs. A processor without those instructions will be slower at SHRINCS. The signatures are typical ones. An attacker can look for some
that take longer, but not by enough to reach today's worst block.

What grows is the chain. A block full of everyday payments holds 3,457<!-- fig:f_per_block --> of them instead of 6,493<!-- fig:today_tx_per_block -->. Without larger blocks
or a layer above, Bitcoin would carry about half of today's payments. That is the cost of this fork, and with any other scheme in section 3 it is higher.

**[Gap]** The list of seen keys is one more thing every node has to store. We have not measured it on mainnet's history. It has to be built from the first block, so
an upgrading node has to read the whole chain once.

## 10. How far the safety goes

**Claim [Conjectured].** *After stage 3, moving a coin against its owner's will takes a break of SHA-256 or HMAC-SHA512, a SHRINCS forgery, a wallet that used one position twice, a secret that leaked outside the
chain, or an owner's opened rescue kept out of blocks for a week.*

The argument: a coin in a new address needs a SHRINCS signature, and nothing else opens it. An old coin needs a rescue. A rescue needs a promise 1,008 blocks older than the
first sight of the secret, and whoever made that promise knew the secret, or the hash of it, before the chain showed it.

What it does not do:

- **SHRINCS is young.** Its proof is in progress, and nobody has audited our code **[Gap]**.
- **A leaked key weakens the first kind of secret.** If a wallet has given a public key or an xpub to a server, or signed a message with an unused address, the node cannot know. The
  parent key still works, because an xpub does not reveal it.
- **Showing a parent key opens every address under it.** All coins below it should move in the same transaction, or already be covered by older promises.
  The run shows both the danger and the way out.
- **A dated proof is only as good as its date.** Whoever can forge signatures before the cutoff can make one for any visible key.
- **Censorship.** If miners keep an opened rescue out for 1,008 blocks, a thief who saw it can make a promise too and compete.
- **A key shown as 32 bare bytes in a script** is not on the list of seen keys, because any 32 bytes look alike.
- **Miners' choice.** A promise and a rescue pay fees like any transaction. In a rush at stage 3 they will compete for space.
- **Lightning, silent payments, xpubs for watching, and merged signatures** still need replacements of their own **[Gap]**.
- **Adoption.** Code does not fork Bitcoin. Developers, miners, wallet makers and users would have to agree, and none has been asked.

## 11. Beside other proposals

| Proposal | What it gives | What we take, and what is ours |
|---|---|---|
| BIP 360, P2MR | The address without a key | Taken as it is |
| BIP 361, legacy signature sunset | A schedule in two phases | Taken for stages 2 and 3. It names the parent key idea. We fill in a protocol and run it |
| BIP 363, SHRINCS | The signature | Taken as it is. The opcode, the pieces and the rule about curves are ours |
| BIPs pull request 2381 | An opcode for ML-DSA | The other choice of section 3 |
| Lifeboat (Dryja) | A promise in the open, a rescue after about 6 blocks, strong against censorship. Nodes index every promise | The same two secrets. Our wait is far longer, and nodes index seen keys instead of promises |
| PACTs (Robinson), PQOP | A signature dated today, opened later, perhaps under a zero-knowledge proof | The idea and the draft message format. The rescue without a zero-knowledge proof, and the code for it, are ours |
| DropKick (conduition) | A promise anywhere in a block, one rescue for many coins, long waits. It counts on fees against censorship | The same order of steps and the same two secrets. Our promise is an ordinary coin in a new address, and its age is checked against the list of seen keys |

## 12. The Tesseract layer 2

Draft 0.2 of this paper described a layer 2: a vault of bitcoin that no key can spend, with 5,376 payments in one transaction. It still
exists, and it is now optional. The fork makes Bitcoin itself quantum resistant and costs block space. The layer 2 could win some of that space back. It needs
one more upgrade that this fork does not contain, `OP_CAT` (BIP 347).

Its text is in [`docs/layer2-whitepaper.md`](https://github.com/Kshot3000/Tesseract-on-Bitcoin/blob/main/docs/layer2-whitepaper.md), together with the earlier study of block
space, one-time keys and wallets.

## 13. Claims register

| # | Claim | Label | Where checked |
|---|---|---|---|
| F1 | Every block the fork accepts is valid under today's rules | **[Proven]** | section 7, Proposition 1 |
| F2 | An unmodified Core 32.1 node followed the chain through all three stages to the same coins | **[Measured]** | section 8.4, `results/fork.md` |
| F3 | The node's SHRINCS check agrees with the BIP authors' code on 15 signatures and 391 changed copies | **[Measured]** | section 8.1, `fork/make_vectors.py`, `shrincs_tests.cpp` in the patch |
| F4 | An everyday payment takes 290<!-- fig:f_first_vb --> vB, and one with the fallback 1,604<!-- fig:f_fallback_vb --> vB | **[Measured]** | section 8.2, `results/fork.md` |
| F5 | A block holds 3,457<!-- fig:f_per_block --> everyday payments, against 6,493<!-- fig:today_tx_per_block --> today and 931<!-- fig:mldsa44_tx_per_block --> with ML-DSA-44 | **[Estimate]** | section 3, `model/fork.py` |
| F6 | SHRINCS rests on SHA-256 alone and aims at NIST category 1 | **[Cited]** BIP 363 | section 3 |
| F7 | 21<!-- fig:f_refused --> attacks were refused by mempool and block | **[Measured]** | section 8.3, `results/fork.md` |
| F8 | Old coins of five kinds, a reused address and Taproot among them, were rescued on the node after stage 3 | **[Measured]** | section 8.2, `results/fork.md` |
| F9 | A thief who has every old private key could not take a coin under rescue, in the four ways we tried | **[Measured]** | section 8.3, `fork/regtest.py` |
| F10 | After stage 3 a coin moves against its owner's will only in the cases section 10 names | **[Conjectured]** | section 10 |
| F11 | Removing any one of 16 fork rules makes a test fail | **[Measured]** | section 8.4, `pqfork_tests.cpp` in the patch |
| F12 | Bitcoin Core's 156 unit test suites pass on the patched code, with stage 3 left off in two of them | **[Measured]** | section 8.4 |
| F13 | One everyday SHRINCS check took less time than one Schnorr check on our machine | **[Measured]** | section 9, `results/fork_bench.json` |
| F14 | A block full of SHRINCS checks takes less time than today's worst block | **[Estimate]** from F13 | section 9, `model/fork.py` |
| F15 | Moving every coin fits in the time before stage 2, if it gets a quarter of each block | **[Estimate]** from a secondary count | section 7, `model/blockspace.py` |
| F16 | P2PK coins with loose keys, and reused addresses without a seed, cannot be rescued unless their owner made a dated proof | **[Gap]** | section 6.3 |
| F17 | The list of seen keys has not been measured on mainnet's history | **[Gap]** | section 9 |
| F18 | Lightning, silent payments, xpubs and merged signatures have no replacement here | **[Gap]** | section 10 |
| F19 | A complete security proof of SHRINCS and of the rescue | **[Gap]** | section 10 |
| F20 | Any review of the fork by someone outside the project | **[Gap]** | section 10 |
| F21 | Coins of four kinds with public keys in plain sight were rescued on the node with dated proofs, without a zero-knowledge proof | **[Measured]** | section 6.4, `results/pact.md` |
| F22 | Without a dated proof from before the cutoff, a thief with every old private key cannot use this rescue | **[Conjectured]** | section 6.4, `docs/pact.md` |
| F23 | The page's timestamps have been tested with stand-in servers, not with the live ones | **[Gap]** | `docs/pact.md` |

## 14. What comes next

1. **A review by someone else**, of the verifier, the rescue rule and this paper.
2. **A public discussion.** A fork that nobody discussed is only code. The bitcoindev mailing list is the place.
3. **The list of seen keys on mainnet's history**: its size, and the time to build it.
4. **An exposure scan** that also counts the coins no rescue can reach.
5. **A signet** with the three stages, so that others can attack them with test coins.
6. **A wallet** that stores its count safely and falls back when in doubt.
7. **The vectors of BIP 363**, once its authors publish them.

## References

- BIP 360, Pay-to-Merkle-Root, Draft v0.13.0: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
- BIP 361, Post Quantum Migration and Legacy Signature Sunset, Draft: <https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki>
- BIP 363, SHRINCS, Draft v0.2.0, and its reference code: <https://github.com/SHRINCS/bips>. Its security analysis: <https://github.com/SHRINCS/Security-Analysis>
- An opcode for ML-DSA, BIPs pull request 2381: <https://github.com/bitcoin/bips/pull/2381>
- BIP 32 (key derivation); BIP 141 (weight); BIP 340, 341, 342 (Schnorr, Taproot, tapscript); BIP 347 (OP_CAT): <https://github.com/bitcoin/bips>
- M. Kudinov, J. Nick. Hash-based Signature Schemes for Bitcoin. ePrint 2025/2203: <https://eprint.iacr.org/2025/2203>
- FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), NIST, 2024. The Falcon specification, for FN-DSA.
- D. Robinson. PACTs: Protecting Your Bitcoin From a Quantum Sunset, May 2026: <https://www.paradigm.xyz/writing/pacts-protecting-your-bitcoin-from-a-quantum-sunset>
- A. R. Muhammad Umer. PACT/v1 commitment format, draft: <https://github.com/ahmedrazaumer1/pact-commit>. PQOP, Delving Bitcoin, December 2026: <https://delvingbitcoin.org/t/pqop-preserving-historical-bitcoin-ownership-through-confidential-pre-quantum-commitments/3306>
- OpenTimestamps: <https://opentimestamps.org/>. BIP 322, Generic Signed Message Format: <https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki>
- conduition. DropKick, a minimal commit and reveal rescue protocol, August 2026: <https://conduition.io/bitcoin/dropkick/>. We describe Lifeboat, by T. Dryja, as that page does.
- T. Dryja. Post-Quantum commit / reveal Fawkescoin variant as a soft fork. bitcoindev mailing list: <https://groups.google.com/g/bitcoindev/c/LpWOcXMcvk8/m/YEiH-kTHAwAJ>
- D. Aggarwal, G. Brennen, T. Lee, M. Santha, M. Tomamichel. Quantum attacks on Bitcoin, and how to protect against them. arXiv:1710.10377: <https://arxiv.org/abs/1710.10377>
- Bitcoin Years, quantum exposure tracker: <https://bitcoinyears.com/quantum/>
- Making Bitcoin and elliptic-curve assets quantum-safe: a migration roadmap. Delving Bitcoin: <https://delvingbitcoin.org/t/making-bitcoin-and-elliptic-curve-assets-quantum-safe-a-comprehensive-migration-roadmap/3266>
- ByKaranteli, quantum exposure dashboard: <https://bykaranteli.com/quantum>
- Tesseract, the consensus design and the layer 2 for Cardano and Midnight: <https://github.com/Kshot3000/Tesseract>
