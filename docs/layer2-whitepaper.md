# Tesseract for Bitcoin: a post-quantum layer 2 with no key to steal

White paper, draft 0.2, 26 December 2026. Research prototype, not audited. It runs on a patched
regtest node with test coins only, and it cannot run on Bitcoin today.

> This is the text of draft 0.2, kept for the layer 2 and the study of block space. The current paper is
> [`whitepaper.md`](whitepaper.md), draft 0.3, about a fork of Bitcoin. The typeset version of this text, with its figures,
> is `paper/tesseract-bitcoin-whitepaper-draft-0.2.pdf`.

## Since draft 0.1

| What | In draft 0.1 | In draft 0.2 | Where |
|---|---|---|---|
| Layer 2 for Bitcoin | None | Runs end to end on a patched node | [Section 4](#4-the-layer-2-on-one-page) |
| Payments in one Bitcoin transaction | One | 5,376 | [Section 8](#8-what-ran) |
| Block space for a payment | 288.5 vB, WOTS+ | 4.8 vB | [Section 8.1](#81-block-space-for-a-payment) |
| Keys that can spend the shared funds | Not applicable | 0 | [Section 5.1](#51-reading-its-own-transaction) |
| P2MR and OP_CAT in the test node | None | Both, off by default | [Section 16](#16-a-real-node-a-real-signature-and-the-missing-check) |
| Labelled claims | 16 | 30 | [Section 17](#17-claims-register) |
| Works on Bitcoin mainnet | No | No | [Section 9.3](#93-what-it-does-not-do) |

## Abstract

Bitcoin uses elliptic-curve signatures wherever a key authorises something, and Shor's algorithm
breaks all of them. Post-quantum signatures exist, but they are large: with every spend moved to one,
a block holds between ×1.9<!-- fig:wots16_ratio --> and ×28.7<!-- fig:slh128f_ratio --> fewer payments
than today. [Tesseract](https://github.com/Kshot3000/Tesseract) already has a post-quantum layer 2 for
Cardano and Midnight. This paper builds its counterpart for Bitcoin, and it has to be a different
machine, because Bitcoin scripts have no memory and cannot see the transaction they are in.

The result is a vault of bitcoin that no key can spend. A script holds it, and the script lets coins
out only by the rules of a ledger. Accounts pay each other with hash-based one-time signatures. An
operator, or anybody else, posts payments to Bitcoin in batches of up to 5,376. The payments are on
Bitcoin in full, so anyone can rebuild every balance from the blocks alone. A batch counts after a
waiting time, unless somebody shows that it is wrong. For a false balance Bitcoin re-runs twelve
payments and drops the batch. For a payment whose owner never signed, anyone can demand the signature, and
if none is shown the batch is dropped too.

We ran the whole life of this ledger on a patched Bitcoin Core node:
35<!-- fig:l2_steps --> transactions were relayed and mined, and 37<!-- fig:l2_refused --> attempts
to break the rules were refused by the mempool and again inside a block. A payment in a full batch takes
4.8<!-- fig:l2_vb_each --> vB, which is 32<!-- fig:l2_vs_today --> times less than an ordinary payment
today and 224<!-- fig:l2_vs_mldsa --> times less than one signed with ML-DSA-44.

**What stands between this and real bitcoin.** The vault needs two changes to Bitcoin that are
proposed and not adopted: BIP 360, an output type without a public key, and BIP 347, the opcode
`OP_CAT`. Neither has an activation date. On Bitcoin today anyone could take coins sent to such a vault.
It needs no new signature opcode. Within the design, safety rests on SHA-256, on Bitcoin itself, and on one honest person watching
in time. Nobody outside the project has reviewed it.

The second half of the paper is draft 0.1's study of what a post-quantum Bitcoin costs without a
layer 2: block space, verification time, one-time keys and fee bumping, migration, and the parts of
Bitcoin that still have no answer.

## 1. How to read this paper

The labels are Tesseract's. Every claim carries one:

| Label | Meaning |
|---|---|
| **[Proven]** | Proved in this paper. The argument is written out here and is short enough to check by hand. It has not been peer reviewed. |
| **[Cited]** | Fixed by a standard or a BIP, or shown in a published paper. We give the reference. |
| **[Measured]** | Produced by code in this repository (or in Tesseract, where named), with the file that holds the raw result. |
| **[Estimate]** | Arithmetic from published figures or from measured sizes. Not measured on a Bitcoin node. |
| **[Conjectured]** | We believe it and give an argument, but no complete proof exists. |
| **[Gap]** | A known missing piece. |

Sections 4 to 10 are the layer 2. Sections 11 to 16 are the study of Bitcoin itself. Sections 2 and
3 serve both.

The numbers about the layer 2 come from one run of `l2/regtest.py` on a patched node, kept in
`results/layer2.json`. The numbers in sections 11 to 14 are printed by `model/blockspace.py` and
`model/wots_reuse.py`. `scripts/check_paper.py` runs in CI and fails if a generated table or a marked figure here
differs from them. Sizes are in bytes (B), transaction weight in weight units (WU), and virtual size
in vbytes (vB, a quarter of a weight unit). One bitcoin is 100,000,000 sats.

**Short answers.**

- *Does it work on Bitcoin now?* No. It works on a test node with two proposed upgrades switched on.
- *Is it quantum resistant?* By design, yes, in every step that moves money: only hashes are trusted.
  There is an argument for that in section 9 and no complete proof.
- *Who do I have to trust?* Nobody with your money. You need one honest person, possibly yourself,
  who checks each batch in time.
- *Can the operator run off or lock me out?* It cannot take coins, and anyone may post a batch, so an
  exit does not need the operator.

## 2. Where Bitcoin depends on elliptic curves

| # | Dependency | What a quantum computer does to it | Replacement studied here | Label |
|---|---|---|---|---|
| 1 | Spending signatures (ECDSA, BIP 340 Schnorr) | Recovers the private key from a public key, then signs anything | A post-quantum signature checked in a P2MR leaf script (sections 3 and 11 to 13) | Replacement **[Cited]** (FIPS 204, 205), opcode **[Gap]** |
| 2 | Taproot's key path (BIP 341) | The output itself is a public key, so every Taproot output is exposed before it is spent | P2MR: same script trees, no key path (BIP 360) | **[Cited]** |
| 3 | Public keys already on chain: P2PK outputs, reused addresses, all Taproot outputs | Long-exposure theft at any time | Migration before the threat, then a rescue rule or a freeze (BIP 361) | **[Cited]**, policy open |
| 4 | Public keys in the mempool | Short-exposure theft during the minutes before confirmation | Only a post-quantum signature fixes it. P2MR alone does not (BIP 360 says so) | **[Cited]** |
| 5 | Extended public keys (BIP 32 xpubs) | An xpub gives up every child private key once its key is broken | Hardened-only derivation, address lists for watch-only wallets | **[Gap]** |
| 6 | Key aggregation: MuSig2, FROST | Aggregate keys are ordinary curve keys | k-of-n in a leaf script, one signature per signer (section 15.2) | **[Gap]** for aggregation |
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

The layer 2 in sections 4 to 10 needs P2MR and `OP_CAT` and nothing else. The study in sections 11 to
16 is about ordinary spends. It takes P2MR as the output and adds one assumption: a soft fork that redefines one `OP_SUCCESSx`
opcode as a post-quantum signature check. The leaf script is `<public key> OP_CHECKSIG_PQ`.

**[Cited]** Two tapscript rules from BIP 342 shape that opcode:

- **The 520-byte limit.** No stack element may exceed 520 bytes, in the initial stack or in a
  push. Every post-quantum signature in section 11 is larger than that as one element (WOTS+ n=16
  included, at 560 bytes), and so are the ML-DSA and FN-DSA public keys. BIP 342 allows a new
  opcode derived from `OP_SUCCESSx` to lift the limit, because `OP_SUCCESSx` is checked before
  the size limits. A stateless opcode must lift it, or a new leaf version could. The WOTS+ leaf
  in section 16 instead splits its signature 272+288 bytes and leaves the limit untouched.
- **The sigops budget.** Each input gets a budget of 50 plus its witness size, and each signature
  check costs 50. Section 12 shows the budget is already safe for post-quantum checks.

## 4. The layer 2 on one page

A **layer 2** keeps many small payments off the chain and settles them on it. This one is an
*optimistic rollup*: payments are posted in batches, and a batch counts unless someone shows within a
set time that it is wrong. `docs/layer2.md` describes the code, and `l2/` holds it.

| Who | What they do | What they can do wrong |
|---|---|---|
| **User** | Deposits bitcoin, signs payments, withdraws to a Bitcoin address fixed at the start | Sign two different payments with one key (section 7) |
| **Operator** | Collects signed payments and posts them in batches, with a bond | Delay or ignore a user. It cannot move coins |
| **Watcher** | Rebuilds the ledger from Bitcoin's blocks and challenges what is wrong. Anyone can be one | Not watch |

Four rules carry the design:

1. **No key opens the vault.** The coins sit in one output that only the contract's scripts can
   spend. There is no operator key, no multisignature and no emergency key. That also means nobody can fix a
   bug later.
2. **Everything is on Bitcoin.** The script hashes every payment and every state itself, so
   a batch cannot be posted without its data.
3. **Anyone can take every role.** Posting a batch, challenging one, making it final, paying
   out a withdrawal: each is a transaction anybody can send. Some need a bond.
4. **Only hashes are trusted.** Payments, coins and the contract use SHA-256 and nothing else.

**[Cited]** It needs two proposals. BIP 360 gives an output without a public key (section 3). BIP 347
brings back `OP_CAT`, an opcode from Bitcoin's first release that joins two pieces of data and was
switched off in 2010. Neither is active and neither has a date. With them, no signature opcode for any
post-quantum scheme is needed: joining and hashing are enough to check a hash-based signature
inside a script, as conduition showed for single coins in 2025.

## 5. How a Bitcoin script keeps a ledger

A contract on Cardano sees the transaction that calls it and carries data from one output to the
next. A Bitcoin script does neither. It gets some items, runs, and says yes or no. This section
builds the two missing abilities out of hashing.

### 5.1 Reading its own transaction

**[Cited]** The idea is Poelstra's "CAT and Schnorr tricks" (2021). `OP_CHECKSIG` compares a
signature with the transaction being spent. If the script builds the signature itself, out of a
description of the transaction, then the check passes only if the description is true.

Whoever sends the transaction hands the script a full description of it: inputs, amounts, outputs.
The script joins the pieces, hashes them the way BIP 341 does, and gets a message digest $m'$. It then
forms the one signature that fits, using the number 1 as the private key. The public key for the
number 1 is the curve's base point $G$, and everybody knows it.

**Proposition 1 [Proven].** Let the script force the signature to be $(G, e'+1)$ with
$e' = H(G, G, m')$, checked against the public key $G$. If the check passes, then $m'$ is the digest
$m$ of the real transaction, unless two different inputs to SHA-256 with the same hash (modulo
the group order) have been found.

*Proof.* BIP 340 accepts $(G, s)$ for the key $G$ and message $m$ exactly when $sG = G + eG$ with
$e = H(G, G, m)$, so when $s = e + 1$ modulo the order. The script fixed $s = e' + 1$. So $e = e'$, and
equal hashes mean equal messages unless a collision was found. ∎

Nothing in this is secret, so a quantum computer that computes private keys has nothing to
compute. The check does not say *who* may spend. It only stops the spender from lying to
the script about the transaction. What the transaction must look like is then ordinary script. In this contract
every transaction has exactly two inputs, every output is P2MR, and the first output is the vault.

One detail costs a little work: scripts have no arithmetic on 32-byte numbers, so $e' + 1$ is only
easy when the last byte of $e'$ is between 1 and 126. The sender varies the lock time, a field with
no other use here, until it is. That takes about four tries, a moment on any computer.

### 5.2 Carrying state from one output to the next

A P2MR output is the root of a tree of scripts and nothing more (section 3). So a script can compute
one by hashing, which it cannot do for a Taproot output, because that also needs curve arithmetic. The vault
uses this to write its memory into its own address:

The left branch holds the contract's scripts and never changes. The right branch is a script that can
never run, `OP_RETURN` followed by the hash of the state. A script that spends the vault opens the
old state, checks that it matches the output being spent, applies one rule, and forces the first
output to be the same code with the new state. The state is twelve fields (273 bytes in
all): the final balances, the newest balances, the batches still waiting, deposits, and totals paid.

BIP 360 sorts the two sides of a branch before hashing. If a new state happened to sort the other
way, the output would be impossible to spend, forever. The contract rules that out: the code side is
chosen once so that its hash starts with a zero byte, and every new state must not.

### 5.3 Telling the real vault from a copy

Anyone can pay a few sats to an address that contains this code and any state they like. That copy
would say whatever its author wants. So before it does anything, every script checks where its
output came from:

- the vault remembers the coin that its very first transaction spent, which is its identity;
- its script is shown the transaction that made this output, and the one before that;
- either the parent spent that first coin itself, or the grandparent already carried the
  same code.

**Proposition 2 [Proven].** An output that passes this check descends from the ledger's first
transaction through steps that the contract allowed, unless a SHA-256 collision was found.

*Proof.* A coin can be spent once, so exactly one transaction spent the first coin, and the first
case holds only for its output. In the second case the grandparent's output had this code, so only this code could spend
it. That spend ran the same check on the parent's own past, forced its first output to the state it
allowed, and carried the identity along. Going back one step at a time ends at the first
transaction, because each step is an earlier one. ∎

The first transaction itself is made by a person. Anyone who joins checks it once: it must be an
empty ledger with the published code.

## 6. Batches, proofs and exits

### 6.1 What a batch holds

A payment is a 12-byte **record**: from, to, amount, four bytes each. Records come in groups of
twelve, and after each group stands the 32-byte state that it leads to. Accounts are leaves in a tree
of 1,048,576 places, and each leaf commits to the account's key, its address on Bitcoin, the number of
its next key, its balance, and what it has withdrawn in total.

A full batch has 448 groups, 5,376 records. The script that accepts it hashes every record and every
state, so there is no way to post a batch and hide what is in it. Signatures are left out. The
operator checks and keeps them, and section 6.3 says what happens if it does not.

A record that breaks a rule, such as paying more than the sender has, is not a fault. It counts for
nothing. This keeps one meaning for every possible record, which matters for the next part.

### 6.2 False balances: Bitcoin runs it again

If a state in a batch does not follow from the one before, a watcher sends a **fraud proof**: the
twelve records of that group, the accounts they touch, and the paths in the tree. The script applies
the records one by one and compares. If the result differs from what the batch says, the batch and
every later one is dropped. One transaction is enough, 22,513<!-- fig:l2_fraud_vb --> vB when all
twelve records are payments, and it runs a script of 67,256<!-- fig:l2_fraud_script --> bytes.

**[Measured]** The proof must work against every false batch and against no true one. A test draws
1,500 random situations covering every kind of record, valid and not, and the script and a plain Python version of the rules
agree on each. Another takes 500 random records and tells the script eight different stories
about each one. It accepts a story only when it leads to the one right result.

### 6.3 Unsigned payments: show me the signature

A batch can add up and still be theft, if the operator writes a payment that its owner never
signed. So anyone may **demand** the signature of any record in a waiting batch:

1. The demand names the record and locks 200,000 sats.
2. Whoever has the signature shows it. The script checks it in full, against the key in the sender's account
   and the position of this payment, and they collect the 200,000 sats. So a needless
   demand costs the person who made it.
3. If nobody does within the answer time, anyone can drop the batch.

A batch cannot become final while a demand is open. Each record has its own place for a demand, so many
can be open at the same time and nobody can use one demand to block another. An earlier version of
this contract allowed one at a time. An attacker could have kept that place occupied while a false
batch became final. We found that while reviewing the code, before this draft.

Publishing signatures only on demand is where the space comes from. A signature with its path is
about 2,500 bytes, and a record is 12.

### 6.4 Bonds

Whoever posts a batch locks a bond, 0.05 bitcoin by default. When the batch is final the bond goes
back to its author. If the batch is dropped, half goes to whoever sends the transaction that
collects it, and half goes to the miner as a fee. Paying out all of it would let a cheat prove their
own fraud and lose nothing. Paying half means every false batch costs its author at least half.

Batches that were built on a false one fall with it. Their authors did nothing wrong, and they get
the bond back once a later batch of the same number is final.

The bond also serves as a clock. Bitcoin can require that a coin is a certain number of blocks old
before it is spent (BIP 68), so a batch is made final by spending its bond after 144 blocks, about a day.
The script checks that this is the very bond the batch created and not an older coin that looks the same.

### 6.5 Getting in and out

**In.** A deposit is one transaction that adds coins to the vault and opens an account. It
fixes the account's key and the Bitcoin address that withdrawals will pay. The next batch picks it up. Deposits need
no operator.

**Out.** A withdrawal is a payment to account 0. When its batch is final, anyone can send the
transaction that pays it, to the address fixed at the start and nowhere else. The vault remembers
the total that each account was paid, so nothing is paid twice.

**When the operator is gone.** A user can post a batch themselves, with their own withdrawal in it.
In the run of section 8, one did. They need a bond, about a day of patience, and block space:
a batch, a finalising transaction and a payout, about 8,600 vB in all.

## 7. Keys

An account's key is a tree of 1,024 one-time keys, and each payment uses the next one. A one-time key
is Winternitz's scheme over SHA-256: 67 chains of 15 hashes, 32 bytes each. A signature reveals one point
on each chain. The ledger, not the user, says which key is next, so an old signature cannot be used
again: each signature covers the ledger's identity, the record and the key's number.

**[Proven]** *Signing two different payments with the same one-time key gives the key
away.* After two signatures, an ordinary computer can forge a third (section 13, Proposition 3). The wallet in `l2/keys.py`
writes down what it is about to sign, on disk, before the signature exists, and refuses any other
message for that key. This has consequences a user will notice:

- A signed payment that is stuck cannot be replaced by a different one. It can only be sent again
  as it was.
- Restoring a wallet from an old backup is dangerous, because it forgets signatures. Section 16
  describes an anchor that stops that for single coins. The layer 2 wallet does not have it yet. **[Gap]**
- An account can send 1,024 times. The wallet keeps the last key for leaving, since an account with no keys left
  can never move its money.

Bitcoin coins that pay fees use the same kind of key, one per address. Checking such a
signature inside a script takes 5,869 bytes of script, which is why small transactions here are large. A post-quantum
signature opcode would shrink them. The layer 2 does not wait for one.

## 8. What ran

**[Measured]** `l2/regtest.py` starts a patched Bitcoin Core 32.1 node on regtest, a private test
chain, and plays the life of a ledger with twelve users. Every transaction below went through the
node's mempool and into a block. A second program that reads nothing but blocks rebuilt the ledger
and agreed at every step. Waiting times were cut to 10 and 4 blocks.

<!-- table:l2_steps -->
| Transaction | Who can send it | Weight (WU) | Size (vB) |
|---|---|---|---|
| Create the vault | Anyone, once | 17,829 | 4,458 |
| Deposit and open an account | The user | 13,042 | 3,261 |
| Post a full batch: 5,376 payments | The operator, or anyone | 102,909 | 25,728 |
| Post the smallest batch: up to 48 payments | Anyone | 13,862 | 3,466 |
| Make a batch final | Anyone | 6,137 | 1,535 |
| Pay out a withdrawal | Anyone, to the user's address | 14,552 | 3,638 |
| Demand a signature | Anyone in doubt | 15,035 | 3,759 |
| Show the signature | Whoever has it | 19,054 | 4,764 |
| Drop a batch after no answer | Anyone | 6,783 | 1,696 |
| Prove a false balance, 12 payments run again | Anyone | 90,051 | 22,513 |
| Collect half the bond | Anyone | 4,816 | 1,204 |
| Refund the bond of an innocent batch | Anyone, to its author | 4,817 | 1,205 |
<!-- /table -->

At the end the vault held 56,766,433<!-- fig:l2_vault --> sats and owed its users
56,765,433<!-- fig:l2_owed -->. The other 1,000 are what it was opened with.

### 8.1 Block space for a payment

A full batch is one transaction of 25,728<!-- fig:l2_batch_vb --> vB with 5,376 payments, so
4.8<!-- fig:l2_vb_each --> vB each. The table sets it beside payments made directly on Bitcoin. The first row is
**[Measured]**, the rest **[Estimate]** from section 11.

<!-- table:l2_space -->
| How the payment is made | vB per payment | Payments in the space of that one batch | Space against the layer 2 |
|---|---|---|---|
| Layer 2, full batch, measured | 4.79 | 5,376 | ×1 |
| P2TR key path, Schnorr (today) | 154.00 | 167 | ×32 |
| P2MR leaf, WOTS+ n=16 (Tesseract parameters) | 288.50 | 89 | ×60 |
| P2MR leaf, FN-DSA-512 (Falcon) | 553.00 | 46 | ×116 |
| P2MR leaf, ML-DSA-44 | 1,073.75 | 23 | ×224 |
| P2MR leaf, SLH-DSA-SHA2-128s | 2,111.75 | 12 | ×441 |
<!-- /table -->

The comparison leaves out what surrounds the payments: deposits, withdrawals, making a batch final, and the rare
disputes. A user who deposits, pays once and leaves would do better without a layer 2. It pays off
with many payments for each deposit.

**How many per second? [Estimate]** A block has room for 38<!-- fig:l2_batches_block --> full
batches, or 204,288<!-- fig:l2_pay_block --> payments, about 340<!-- fig:l2_pay_s --> a second. That
is arithmetic, not a measurement. Every batch spends the output of the one before, and Bitcoin Core
relays at most 101,000 vB of unconfirmed transactions that hang together. So without help from a
miner it is 3<!-- fig:l2_relay_batches --> batches a block, 16,128<!-- fig:l2_relay_pay --> payments,
about 27<!-- fig:l2_relay_s --> a second for one vault. Several vaults can run side by side.

### 8.2 What was tried against it

**[Measured]** Each of these 37<!-- fig:l2_refused --> transactions was built to be right in every way except the
rule it breaks. Each was refused by the mempool, and again when a miner was asked to put it in a block
directly:

<!-- table:l2_refused -->
| Tried | Tried |
|---|---|
| Rewrite the vault's state (one try for each of its 11 fields) | Take 100,000 sats out of the vault |
| Take 1 sat out of the vault | Deposit less than the account is credited |
| Take the bond of a waiting batch | Take back a bond before the batch is final |
| Free a bond with another ledger | Spend the vault with a copy of the ledger |
| Finalise with an old lookalike of the bond | Post a batch without a bond |
| Answer with one chain value changed | Answer with the sender's signature on another payment |
| Answer with somebody else's key | Demand the same signature again |
| Prove a true batch false | Finalise before the window ends |
| Finalise early and name a shorter wait | Claim one sat more than was withdrawn |
| Claim to another address | Claim the same withdrawal twice |
| Prove fraud by starting from another state | Finalise while a demand is open |
| Call time on a demand too early | The same, naming a shorter wait |
| Keep the whole bond of a dropped batch | Take back its bond before that number is final |
| Send its bond to somebody else |  |
<!-- /table -->

A refusal only means something if it happens for the right reason. So the tests also run the other
way round. They take one check out of the contract, thirteen checks in turn, and confirm that the matching theft then
succeeds. Two more tests change transactions in flight: every output of every ledger
transaction, and 600 random bits of what is handed to the scripts. Nothing that matters could be
changed.

### 8.3 Script sizes

<!-- table:l2_scripts -->
| Script | Bytes |
|---|---|
| Post a batch, up to 5,376 records | 12,077 |
| Post a batch, up to 768 records | 3,315 |
| Post a batch, up to 48 records | 2,075 |
| Deposit | 1,927 |
| Make a batch final | 1,396 |
| Prove a false batch | 67,256 |
| Demand a signature | 2,779 |
| Show the signature | 9,769 |
| Drop a batch after no answer | 1,565 |
| Pay out a withdrawal | 2,510 |
| Change nothing (lets a bond look at the vault) | 842 |
| Bonds and stakes | 1,060 |
| An ordinary coin behind a one-time key | 5,869 |
<!-- /table -->

Only the script that is used appears on the chain. All of them stay within Bitcoin's present limits
for a script: 1,000 items on the stack, 520 bytes in an item, 400,000 WU for a relayed transaction.

## 9. How far the safety goes

### 9.1 What a quantum computer can reach

| Where a key or a hash is used | What protects it | Quantum computer |
|---|---|---|
| Spending the vault | The contract's scripts. No key exists | Nothing to compute |
| Payments between accounts | Winternitz one-time signatures, SHA-256 | Has to invert or collide SHA-256 |
| Coins that pay fees and bonds | The same signatures, checked in a P2MR script | The same |
| The script's view of its transaction | A signature by the public private key 1 | Nothing to compute (Proposition 1) |
| Balances, batches, state | SHA-256 Merkle trees | Has to find a collision |
| Bitcoin's blocks and mining | SHA-256 proof of work | Grover's algorithm helps a miner at most by a square root |
| Bitcoin's peer-to-peer encryption | Elliptic curves (BIP 324) | Can read it. No coins depend on it |

Finding a preimage of SHA-256 takes a quantum computer about $2^{128}$ steps. Finding a collision
takes about $2^{128}$ on ordinary machines. A quantum algorithm lowers that to about $2^{85}$ steps on
paper, but needs an enormous quantum memory, and Bernstein argued in 2009 that it does not beat ordinary machines at the same
cost. **[Cited]**

Depositing is the one moment that touches the old world. A coin locked by an elliptic-curve key must first move to a P2MR output, and that
move is signed with the old key. Section 14 is about that.

### 9.2 The claim

**[Conjectured]** *A user's coins can leave the vault only if the user signed for it, provided that*

1. *Bitcoin enforces BIP 360 and BIP 347, and its blocks cannot be rewritten deeper than the waiting time;*
2. *SHA-256 is collision resistant, and its chains are one-way;*
3. *the user never signed two different payments with one key;*
4. *someone honest reads every batch and gets one transaction into a block within the window of 144
   blocks, and one more for a demand that goes unanswered.*

The argument has three steps. By Propositions 1 and 2, every state of the vault follows from the one before by
a rule of the contract. Money leaves only through a final state. And a batch that becomes final went through its
window without a fraud proof or an unanswered demand, so with one honest watcher every state in it
follows from its records, and every record that anyone doubted was signed. To rely on that, the watcher must demand every signature it has not
seen, or users must check their own accounts: a payment nobody signed always takes money from someone, and that person can
see it. What is missing is a full proof, a formal
check of the scripts, and a review by anyone outside this project.

### 9.3 What it does not do

- **It does not work on Bitcoin today.** Before BIP 360 and BIP 347 are active, an output like
  this one can be taken by anyone with the help of a miner. We tested that too: on a node without the new rules,
  a block with a garbage spend was accepted (`results/p2mr_cat.md`). Do not send real coins to it.
- **It does not make Bitcoin itself post-quantum.** Coins outside the vault keep their elliptic-curve
  keys until their owners move them.
- **The watcher is a real assumption.** If nobody looks for a day, a false batch can become final and
  take everything in the vault. The bond makes that costly to try. It does not cover the loss.
- **Censorship is a risk.** A challenge has to get into a block before the window closes. The vault is one output,
  so transactions queue for it, and an attacker who outbids the watcher for 144 blocks wins. Large
  dependent transactions can also be used to hold one back (pinning). We have not simulated either. **[Gap]**
- **Rewards can be copied.** A fraud proof is public while it waits, so anyone, miners first, can
  send it under their own name. The batch still falls. The finder may not be paid. The
  Cardano version has a notice that prevents this, and this one does not yet. **[Gap]**
- **A posted batch can be overtaken.** Two people who post at once compete for the same output, and one of them has to
  build theirs again. Someone willing to lock bonds and pay fees can slow others down that way.
- **It is small.** Numbers in scripts stop at 2,147,483,647, so one vault holds at most 21.47 bitcoin.
- **Joining costs a deposit.** An account opens with a deposit on Bitcoin,
  3,261<!-- fig:l2_deposit_vb --> vB. Nobody can be paid who has not joined.
- **It is not private.** Every payment is on Bitcoin for all to read.
- **Fees inside bonds are fixed.** Each bond sets aside 50,000 sats for the transaction that returns it. If fees rise far above that,
  somebody has to add a child transaction that pays more.
- **It is not reviewed, and not a service.** One program played every part in the run.

## 10. Beside the other designs

### 10.1 The layer 2 on Cardano and Midnight

Both follow the same plan: batches, fraud proofs, signatures on demand, bonds. The chains
underneath differ, and so do the results.

| | On Bitcoin (this paper) | On Cardano and Midnight |
|---|---|---|
| Where it ran | A patched private test node | The public test networks, Preprod and Preview |
| Works on the chain as it is | No, needs BIP 360 and BIP 347 | Yes |
| Payments in one transaction | 5,376 | 820 |
| Account signatures | One-time hash-based keys, 1,024 payments an account | ML-DSA-44, no limit |
| Classical signatures in the path | None | Cardano's own, on every transaction |
| Trusted group | None | None for payments. Two of three attestors for Midnight |
| Who may post a batch | Anyone with a bond | The sequencer, or anyone after it goes silent |
| Reward for a fraud proof | Can be copied | Protected by a notice |
| Other chains | None | Midnight, both ways |

The Cardano column is from Tesseract's white paper, draft 0.12, section 12.

### 10.2 Other work on Bitcoin

- **Signature opcodes in P2MR.** The larger effort is to give Bitcoin a post-quantum signature check.
  It serves every user and every wallet, and this design would use one gladly. Section 11 prices the options.
- **QSB** (Levy, StarkWare, 2026) makes a quantum-safe spend under today's rules, with no upgrade at all.
  Its authors call it a last resort: each spend costs about 75 to 150 dollars of GPU time. **[Cited]**
- **BIP 443 (`OP_CHECKCONTRACTVERIFY`)** and the MATT proposals carry state in an output with a
  dedicated opcode. Our state is kept in a similar way, with hashing alone, which only became possible with P2MR.
- **BitVM** runs disputes on Bitcoin today, with a group that signs transactions in advance. Its safety
  needs one honest member of that group and elliptic-curve signatures.
- **OP_CAT for Winternitz signatures** is Rubin's idea (2021), and conduition built a working
  spend (2025). Section 5.1 is Poelstra's. We combined known parts. We are not aware of a rollup built from exactly
  these, and we have not done a full search.

## 11. Block space

The model counts bytes exactly as Bitcoin serialises them. It uses the BIP 141 weight rule
(non-witness bytes weigh 4, witness bytes 1) and the signature and key sizes fixed by the
standards. The anchors are the BIPs' own worked examples. A Taproot key-path input is
57.5<!-- fig:p2tr_keypath_input_vb --> vB. BIP 360's one-signature P2MR witness is
103<!-- fig:p2mr_schnorr_witness --> bytes, plus 32 per tree level, plus 2 from depth 8.
`tests/test_models.py` checks all of these. **[Estimate]** for everything below. Each scheme is
priced in its plainest form: the public key in the leaf script and the signature on the witness
stack.

### 11.1 One payment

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
  Section 13 is about what that costs in practice.
- **Smaller hash-based signatures are coming.** Kudinov and Nick (ePrint 2025/2203) tune SPHINCS+
  for Bitcoin by capping the number of signatures per key. They report significant savings over
  SLH-DSA. We do not price those parameter sets until we have checked them against their scripts.
  **[Gap]**

### 11.2 Deeper trees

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

### 11.3 Multisignature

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

## 12. Verification time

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

## 13. One-time keys and fee bumping

WOTS+ signs a digest one base-16 digit at a time. For each digit d, the signature reveals the
value d steps along that digit's hash chain. Anyone can hash forward from there, but no one can
go back. A checksum of the digits makes "every digit at least as large as one signed digest" hold
for that digest alone. So one signature reveals nothing that signs another message.

**Proposition 3 [Proven].** After k signatures from one WOTS+ key, an attacker can sign any digest
whose every digit, checksum digits included, is at least the smallest digit those k signatures
revealed on the same chain.

*Proof.* On chain i the attacker holds the chain value at step $\min_j d_i^{(j)}$. Hashing forward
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
Proposition 3's condition. Then they broadcast it with a higher fee than the victim's. We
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

## 14. Migration

### 14.1 What is exposed

**[Cited, secondary]** Two recent estimates put the bitcoin whose public keys are already on chain
(P2PK outputs, reused addresses, Taproot outputs) at about 7.2 million BTC. Definitions differ
between trackers. Bitcoin Years (December 2026) counts 7.25 million: 1.91 million exposed by design (P2PK and
Taproot) and 5.33 million through reused or spent-from addresses. A Delving Bitcoin roadmap counts
7.16 million, 35.6% of supply, at block 975,019. We have not reproduced these numbers from the
chain. **[Gap]**: an exposure scan over a node's UTXO set, published with the code.

### 14.2 How long moving everything takes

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

### 14.3 Against BIP 361's schedule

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

### 14.4 Migration while a quantum computer exists

If migration happens only after a capable quantum computer exists, every migration spend reveals
its public key in the mempool, and the coin can be stolen before it confirms. P2MR does not help
with coins that are not in P2MR yet. The fix is a commit-then-reveal rule that binds the spend
before revealing the key. That is the job of BIP 361's Phase B rescue protocol. **[Gap]**

## 15. Wallets, multisig and Lightning

### 15.1 Key derivation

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

### 15.2 Multisig and aggregation

Leaf-script multisig works today with any signature opcode (section 11.3). What is lost is
aggregation. MuSig2 and FROST make k-of-n look like one key and one signature, so the cost is
private and constant. No standardised post-quantum scheme aggregates. Tesseract met the same wall
in Cardano stake certificates and answered with Telescope/ALBA certificates, which prove a weighted
majority signed by sampling. A block-level proof that compresses many post-quantum signatures is
a research direction, not a design. **[Conjectured]**

### 15.3 Lightning

HTLC hashlocks and timelocks survive unchanged. Channel funding outputs can become 2-of-2 P2MR
leaves with stateless signatures (never one-time keys: channel updates re-sign constantly).
Per-commitment points, revocation keys and PTLC adaptor signatures are all curve arithmetic. They
need a redesign. **[Gap]**

## 16. A real node, a real signature, and the missing check

`experiment/` now builds the smallest honest end-to-end version and runs it
against Bitcoin Core 32.1 on regtest (`results/regtest_pq.md`, generated by
the run; test coins only). P2MR is not in released Core, so for this first test the output is the
closest thing a real node validates today: a Taproot output with BIP 341's
NUMS internal key and one leaf, `<pub_seed || wots_pk> OP_SUCCESS80`. The
signature is Tesseract's WOTS+ over SHA-256 (n=16, w=16, 35 chains, same
framing as `src/wots.rs`), signing the actual BIP 341/342 tapscript sighash
of the spending transaction (the sighash code is anchored to BIP 341's
published test vectors), split 272+288 bytes so each witness element
respects the 520-byte limit. Signing is write-ahead and one-time: the leaf is
claimed on disk before the signature exists, and a second signature is
refused, which is section 13's design rule made real.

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

**P2MR and OP_CAT.** A second patch, `core-patch/0002-p2mr-cat.patch`, adds BIP 360's output and BIP 347's
opcode to the same node, each behind its own switch, regtest only. It is what the layer 2 runs on.
**[Measured]** Three nodes, with neither rule, with P2MR alone and with both, were each offered 13 spends in the
mempool and in a block: 39 of 39 came out as expected (`results/p2mr_cat.md`). With neither rule
active, every one of the 13 was accepted in a block, the garbage ones too, as Bitcoin does for any output type it does not
know. Core's own script and transaction tests still pass on the patched code (63 cases).

## 17. Claims register

| # | Claim | Label | Where checked |
|---|---|---|---|
| B1 | The model reproduces BIP 360's witness sizes (103 + 32m, 105 + 32m from m = 8, the 32/34-byte saving) and the standard input sizes (57.5, 68, 148 vB) | **[Proven]** by test | `tests/test_models.py` |
| B2 | A block holds ×1.9 (WOTS+ n=16) to ×28.7 (SLH-DSA-128f) fewer one-in, two-out payments than today | **[Estimate]** | section 11.1, `model/blockspace.py` |
| B3 | A block full of post-quantum spends verifies faster than today's worst-case block | **[Measured]** inputs, **[Estimate]** totals | section 12 |
| B4 | After k signatures, any digest dominating the per-chain minima can be signed | **[Proven]** | section 13 |
| B5 | Two signatures from an n=16 WOTS+ key let anyone forge in a median of 2^29.2 attempts | **[Measured]** | `model/wots_reuse.py`, `results/wots_reuse.md` |
| B6 | Fee bumping by re-signing with a one-time key is unsafe; CPFP, leaf trees or a stateless fallback are safe | **[Proven]** from B4 for the unsafe part; **[Conjectured]** that the three options cover practice | section 13 |
| B7 | Moving every output takes 65 to 226 days of full blocks | **[Estimate]** from a secondary UTXO count | section 14.2 |
| B8 | A stateless post-quantum opcode in P2MR must lift BIP 342's 520-byte element limit; the WOTS+ leaf splits its signature instead | **[Cited]** BIP 342 | section 3 |
| B9 | xpub derivation, key aggregation, Lightning revocation, silent payments and BIP 324 have no post-quantum drop-in | **[Gap]** | sections 2 and 15 |
| B10 | Proof of work, txids and Merkle proofs need no change | **[Cited]** | Aggarwal et al. 2017 |
| B11 | On a real Core 32.1 regtest node, P2TR measured exactly the model (66 B / 616 WU) and a WOTS+ leaf spend measured 636 B / 1,186 WU, exactly the corrected P2MR model (604 B, public seed and signature split included) plus the 32 extra Taproot control-block bytes | **[Measured]** | section 16, `results/regtest_pq.md` |
| B12 | A forged WOTS+ spend is rejected by our validator and accepted by stock Core consensus; the signature check needs a soft fork | **[Measured]** | section 16, `experiment/regtest_pq.py` |
| B13 | A wallet rolled back to a pre-signing snapshot cannot re-sign an anchored leaf (real regtest spend, then refusal); unavailable/wrong-key/unanchored-history fail closed and eight clones racing one leaf release one signature | **[Measured]** | section 16, `results/regtest_anchor.md`, `tests/test_anchor.py` |
| B14 | A production anchor adapter (separate machine, TPM/HSM, witness) and non-exportable leaf keys | **[Gap]** | section 16 |
| B15 | Patched Core v32.1 (regtest-only WOTS+ opcode): valid spend relays and confirms; forged, tampered, wrong-leaf, malformed and empty spends rejected by mempool and consensus; pre-activation stock behaviour unchanged (40/40 node checks, 539 C++/Python vector checks) | **[Measured]** | section 16, `core-patch/`, `results/patched_core.md` |
| B16 | The deterministic 128-bit sighash compression has no per-signature randomizer (birthday bound if the seed is known pre-signing), chain starts are not bound to the public seed, and concrete multi-target bounds are owed | **[Gap]** | `docs/crypto-review.md` |
| B17 | A script that forces the signature $(G, e'+1)$ accepts only the transaction it described; no secret is involved | **[Proven]** | section 5.1, Proposition 1 |
| B18 | An output that passes the lineage check descends from the ledger's first transaction | **[Proven]** | section 5.3, Proposition 2 |
| B19 | The layer 2 runs from deposit to withdrawal on a patched node: 35<!-- fig:l2_steps --> transactions relayed and mined, and a program that reads only blocks agreed at every step | **[Measured]** | section 8, `results/layer2.md` |
| B20 | 37<!-- fig:l2_refused --> rule-breaking transactions were refused by mempool and block; with any of 13 checks removed, the matching theft succeeds | **[Measured]** | section 8.2, `tests/test_layer2.py` |
| B21 | The fraud script and the rules in Python agree on 1,500 random records, and of eight stories told about each of 500 more it accepts only the true result | **[Measured]** | section 6.2, `tests/test_layer2.py` |
| B22 | A batch of 5,376 payments is one transaction of 25,728<!-- fig:l2_batch_vb --> vB | **[Measured]** | section 8.1, `results/layer2.md` |
| B23 | A payment in a full batch takes 32<!-- fig:l2_vs_today --> times less block space than today's ordinary payment | **[Estimate]** from B22 and the model | section 8.1 |
| B24 | One vault could carry about 27<!-- fig:l2_relay_s --> payments a second under today's relay rules, and 340<!-- fig:l2_pay_s --> if it filled every block | **[Estimate]** | section 8.1 |
| B25 | A user can post a batch and withdraw without the operator | **[Measured]** | section 6.5, `results/layer2.md` |
| B26 | Coins leave the vault only if their owner signed, under the four conditions of section 9.2 | **[Conjectured]** | section 9.2 |
| B27 | The design needs BIP 360 and BIP 347. Neither is active on Bitcoin | **[Cited]** | sections 3 and 4 |
| B28 | The patched node follows both proposals in 39 of 39 cases, and without them anyone can take a P2MR coin with a miner's help | **[Measured]** | section 16, `results/p2mr_cat.md` |
| B29 | Resistance to censorship, congestion and pinning around the challenge window | **[Gap]** | section 9.3 |
| B30 | A reward nobody can copy, protection of the layer 2 wallet against old backups, a complete proof, and any outside review | **[Gap]** | sections 7 and 9 |

## 18. What comes next

1. **A review by someone else.** The contract, the patch and this paper have had one reader too few.
2. **Rewards that cannot be copied**, with a notice as in the Cardano version.
3. **An anchor for the layer 2 wallet**, so that an old backup cannot sign twice.
4. **A congestion study**: how many blocks an attacker has to buy to keep a challenge out, and what window
   and bond follow from that.
5. **A public test.** Bitcoin Inquisition's signet runs `OP_CAT` but not P2MR. A signet of our own with both,
   mined by us with test coins, would let others attack this.
6. **A post-quantum signature opcode in P2MR leaves**, SLH-DSA or ML-DSA, so that the sizes in section 11
   become measured transactions.
7. **An exposure scan** of a node's UTXO set, to replace the secondary figures in section 14.1.
8. **Pricing Kudinov–Nick parameter sets** once we have reproduced their scripts.

## References

- BIP 340, 341, 342 (Schnorr, Taproot, tapscript); BIP 141 (SegWit weight); BIP 324 (v2 transport);
  BIP 352 (silent payments): <https://github.com/bitcoin/bips>
- BIP 360, Pay-to-Merkle-Root, Draft v0.13.0: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
- BIP 361, Post Quantum Migration and Legacy Signature Sunset, Draft: <https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki>
- BIP 347, OP_CAT in Tapscript: <https://github.com/bitcoin/bips/blob/master/bip-0347.mediawiki>. BIP 68, relative lock times.
- A. Poelstra. CAT and Schnorr Tricks I and II, 2021: <https://blog.blockstream.com/cat-and-schnorr-tricks-i/>, <https://www.wpsoftware.net/andrew/blog/cat-and-schnorr-tricks-ii.html>
- J. Rubin. OP_CAT Makes Bitcoin Quantum Secure, 2021: <https://mirror.b10c.me/lists/bitcoindev/CAD5xwhgzR8e5r1e4H-5EH2mSsE1V39dd06+TgYniFnXFSBqLxw@mail.gmail.com>
- A. Levy. Quantum-Safe Bitcoin Transactions (QSB), StarkWare, 2026: <https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions>. Costs as reported by The Block: <https://www.theblock.co/post/396987/starkware-quantum-safe-bitcoin>
- BIP 443, OP_CHECKCONTRACTVERIFY, Draft: <https://github.com/bitcoin/bips/blob/master/bip-0443.mediawiki>
- Bridging Bitcoin to Second Layers via BitVM2. USENIX Security 2026, ePrint 2025/1158: <https://eprint.iacr.org/2025/1158>
- D. J. Bernstein. Cost analysis of hash collisions: Will quantum computers make SHARCS obsolete? 2009: <https://cr.yp.to/hash/collisioncost-20090823.pdf>. Restated in 2017: <https://blog.cr.yp.to/20171017-collisions.html>
- FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), NIST, 2024. The Falcon specification, for FN-DSA.
- M. Kudinov, J. Nick. Hash-based Signature Schemes for Bitcoin. ePrint 2025/2203: <https://eprint.iacr.org/2025/2203>
- Lattice-based Signature Schemes for Bitcoin. ePrint 2026/1628: <https://eprint.iacr.org/2026/1628>
- conduition. OP_CAT Enables Winternitz Signatures. bitcoindev mailing list, June 2025: <https://groups.google.com/g/bitcoindev/c/Zx_NMqZH65Y>
- D. Aggarwal, G. Brennen, T. Lee, M. Santha, M. Tomamichel. Quantum attacks on Bitcoin, and how to protect against them. arXiv:1710.10377: <https://arxiv.org/abs/1710.10377>
- Bitcoin Years, quantum exposure tracker: <https://bitcoinyears.com/quantum/>
- Making Bitcoin and elliptic-curve assets quantum-safe: a migration roadmap. Delving Bitcoin: <https://delvingbitcoin.org/t/making-bitcoin-and-elliptic-curve-assets-quantum-safe-a-comprehensive-migration-roadmap/3266>
- ByKaranteli, quantum exposure dashboard: <https://bykaranteli.com/quantum>
- Tesseract white paper and benchmarks: <https://github.com/Kshot3000/Tesseract>
