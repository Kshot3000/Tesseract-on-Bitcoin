# PACT rescue: exact rules

A way to save old coins whose public key is already on the chain, including bare public keys from 2009. The owner makes
a dated proof of control today. If Bitcoin ever freezes old signatures, that proof opens the coin.

**Status: research prototype, not audited. The rule runs on regtest only, and Bitcoin has not adopted it.** The page in
[`pact/`](../pact) makes real proofs with real timestamps. Nothing on Bitcoin accepts them today, and it may never.

## Where it comes from

PACTs, provable address-control timestamps, are [Dan Robinson's idea](https://www.paradigm.xyz/writing/pacts-protecting-your-bitcoin-from-a-quantum-sunset)
(May 2026). The post leaves the rescue to a future zero-knowledge proof, so that the opening stays hidden. The message and
the commitment here are the draft [PACT/v1 format](https://github.com/ahmedrazaumer1/pact-commit/blob/main/SPEC.md) by Ahmed Raza
Muhammad Umer, unchanged. [PQOP](https://delvingbitcoin.org/t/pqop-preserving-historical-bitcoin-ownership-through-confidential-pre-quantum-commitments/3306)
(December 2026) proposes something close to it.

What is ours is a rescue rule **without a zero-knowledge proof**, and code that runs it. The opening is shown in the
clear. That is safe because this fork already asks for a promise first: whoever copies the opening has to promise it too,
and is 1,008 blocks late. The price is privacy. The opening shows the old signature and when it was dated.

## Today: the commitment

```
message    = {"network":…,"purpose":"Bitcoin quantum-sunset proof of address control","salt":…,"scriptPubKey":…,"version":"PACT/v1"}
proof      = signature over the message by the key of scriptPubKey
commitment = SHA256("PACT/v1 commitment" || salt || SHA256(proof))
```

The salt is 32 random bytes. The commitment goes to OpenTimestamps. The owner keeps salt, proof and timestamp.
On regtest the network is called `bitcoin-regtest`, which the draft does not have.

## After stage 3: the rescue

It is a rescue as in [`fork.md`](fork.md), with a third type of secret, and an annex on the promise's input.

**Secret type 3.** `0x03 || salt`. The hint is ignored. The annex is

```
0x50 "PACT" 0x01 || kind (1 byte) || script || proof || height (4 bytes, little endian) || path
```

`script` and `proof` have a compact size in front, and the path is what is left. At most 6,000 bytes. The SHRINCS signature covers
the annex, as BIP 341 has it. The rescue is valid (else `bad-txns-rescue-pact`) if:

1. `height` is below the cutoff, a height that the fork sets. Without a cutoff no PACT opens.
2. The path leads from the commitment to the Merkle root in the header of the block at `height`. Its steps are those of an
   OpenTimestamps proof: append (`0xf0`), prepend (`0xf1`) and SHA-256 (`0x08`), at most 512 steps, and no result above 4,096
   bytes. Other hash functions do not count.
3. The proof is valid for the script and the message. Kind 0 is `signmessage` with any first byte from BIP 137, for the
   single-key scripts of that key: P2PK, P2PKH, P2WPKH and P2SH-P2WPKH. Kind 1 is BIP 322 *simple*, kind 2 BIP 322 *full*, for any script with at most 20
   signature checks.
4. The promise is 1,008 blocks old, and the chain did not see the salt until the promise was 1,008 blocks old.

It then covers every input that spends exactly `script`. Those inputs still need their ordinary signature.

Nodes need no more than block headers for this, so a pruned node can check it. They record each salt when it is first shown, as
they do with keys.

## Why a thief gets nothing

A quantum computer gives the thief the old private key, so it can sign anything, today's message included.

- **A new PACT** has a block after the cutoff. Dating it earlier means finding a path from it to an old Merkle root, a preimage of SHA-256.
- **The owner's opening**, copied from the mempool, needs a promise of its own that is 1,008 blocks older than the first sight of the salt.
- **The owner's transaction** cannot be changed, because the promise's SHRINCS signature covers all of it.

This argument is **[Conjectured]**: nobody outside the project has reviewed it.

## What it does not do

- **The cutoff has to come before quantum computers do.** Someone who can already forge signatures before it can make a PACT for any visible key.
- **Control is not ownership.** Anyone who has the key before the cutoff can make a PACT: a thief, a former owner, a custodian. Two PACTs for one address are
  both valid, and the first rescue wins.
- **The file is a secret.** Whoever has it and the old private key can make the rescue.
- **One salt, one rescue.** Coins that stay behind on the same address need a spare promise at least 1,008 blocks older than the first rescue, or a second PACT.
- **Censorship.** If miners keep an opened rescue out for 1,008 blocks, a thief who saw it can compete.
- **BIP 322 vectors.** The node agrees with the BIP's vectors, proofs of funds left out, except two: it accepts an old P2SH script whose `OP_IF` takes any true value.
- **Some wallets cannot sign it.** The message has 245 characters or more, and a [Coldcard takes 240](https://coldcard.com/docs/message-signing/).

## The page

[`pact/index.html`](../pact/index.html) is one file without outside parts, built from `pact/src` by `pact/build.mjs`. It never asks for a
key: it checks a signature that the owner's wallet made. Its content security policy lets it reach the OpenTimestamps servers
and nothing else, and it sends them only the commitment. It works for single-key addresses.

It writes a recovery file, JSON with these fields: `format` (`PACT/v1 recovery`), `network`, `scriptPubKey`, `salt`, `message`,
`proofKind` (`signmessage`, `bip322-simple` or `bip322-full`), `proof`, `commitment`, and `ots`, the timestamp in Base64. `fork/pact.py` reads the same file.

The page was tested with stand-ins for the timestamp servers. On 31 December 2026 a browser on tesseract.kshot.tech sent a random hash to the live ones:
three of the four took it (`ots.btc.catallaxy.com` did not answer the browser), and two calendars returned finished timestamps for old hashes. While a hash waits for its block, their
answer cannot be read by a browser, so the page cannot tell "not yet" from "no answer".

## Files

| Path | What |
|---|---|
| `src/consensus/pact.h`, `.cpp` in the patch | The opening: format, path, signatures |
| `src/consensus/pqfork.cpp` in the patch | The promise, the record of salts, the cutoff |
| `fork/pact.py` | Commitments, test signatures, OpenTimestamps files, annexes |
| `fork/regtest_pact.py` | Rescues and thefts on three nodes. Writes `results/pact.json` and `.md` |
| `fork/make_pact_vectors.py` | Makes `tests/vectors/pact/openings.json`, which node, tools and page all have to agree on |
| `pact/` | The page, and its tests |

```sh
python3 fork/regtest_pact.py --bin /path/to/fork/src/build/bin --stock /path/to/stock/src/build/bin --out results/pact   # about 20 seconds
cd pact && npm ci && npm test && npm run build
node test/page.mjs                                # the page in a browser, needs Playwright
```
