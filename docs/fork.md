# The fork: exact rules

A soft fork of Bitcoin in three stages that ends its dependence on elliptic curves. The reasons are in the
[white paper](whitepaper.md); this page is for someone who wants to check or rebuild the code.

**Status: research prototype, regtest only, not audited, not adopted by Bitcoin.** The heights can only be
set on regtest. Test coins only.

## Stage 1: P2MR and OP_CHECKSHRINCS

From height `pq`:

1. A witness version 2 output with a 32-byte program is P2MR, as in BIP 360 (draft 0.13.0). The witness is
   `[items…] <script> <control> [annex]`. The control block is one byte and up to 128 hashes of 32 bytes. Bit 0
   of the first byte must be 1. The Merkle root of the script's leaf must equal the program.
2. In a P2MR leaf of version `0xc0`, opcode `0xbb` (`OP_SUCCESS187`) is `OP_CHECKSHRINCS`. In Taproot it stays
   `OP_SUCCESS187`.
3. `OP_CHECKSHRINCS`: `[chunk_n … chunk_1] pubkey -- bool`
   - The key must have 48 bytes, or the script fails.
   - An empty `chunk_1` means no signature. It is removed and false is pushed.
   - Otherwise the chunks joined, `chunk_1` first, are `hash_type || signature`. Every chunk except the last has
     520 bytes. The first byte of the signature fixes the length. Any other cut fails the script.
   - The validation budget of BIP 342 goes down by the length of `hash_type || signature`. Below zero, the script fails.
   - The message is BIP 342's signature message for that hash type. The signature is checked as BIP 363 says
     (draft 0.2.0), with an empty context. An invalid signature fails the script. A valid one pushes true.
4. If an elliptic curve signature passed in a P2MR leaf and no SHRINCS signature did, the script fails.

## Stage 2: no new exposure

From height `pqonly`, every output of every transaction, the coinbase included, must be one of: P2MR; provably
unspendable (`OP_RETURN`); the P2A anchor; or a witness program of version 3 to 16. Otherwise the block is
invalid (`bad-txns-vout-quantum-vulnerable`).

## Stage 3: a curve signature needs a rescue

From height `ecsunset`, an ECDSA or Schnorr signature that is valid outside P2MR fails the script, unless a
rescue in the same transaction covers it.

**Form.** A rescue is an input that spends a P2MR coin through a leaf of exactly these 86 bytes:

```
OP_DROP OP_SHA256 <32-byte commitment> OP_EQUALVERIFY <48-byte key> OP_CHECKSHRINCS
witness: [chunk_n … chunk_1] <secret> <hint> <leaf> <control>
```

The hash type must be `0x00` or `0x01`, so the SHRINCS signature covers all inputs and outputs. That coin is
the *promise*.

**Age.** The promise must have at least 1,008 confirmations, counting the block it is spent in
(`bad-txns-rescue-immature`).

**Secret type 1.** `0x01 || SHA256(x) || …`, up to 16 hashes. Each covers the inputs that reveal `x` as the public key
of a P2PKH, P2WPKH or P2SH-P2WPKH address, or as the script of a P2SH, P2WSH or P2SH-P2WSH address.

**Secret type 2.** `0x02 || private key || chain code`, a BIP 32 extended private key. The hint lists paths below it:

```
entry = hardened index (4 bytes) || count (1 byte) || count × unhardened index (4 bytes each) || taproot
taproot = 0x00 | 0x01 (key path without scripts) | 0x02 || 32-byte Merkle root
```

It covers every signature by a key on one of those paths. Only the key just above the *last* hardened step
works. So each address has exactly one such secret, and once it is public no second one can be made up.

**Secret type 3.** `0x03 || salt`, the salt of a PACT: a signature that was timestamped before a cutoff height. The input's annex
opens it. It covers coins whose public key was never a secret. The rules are in [`pact.md`](pact.md).

**Freshness.** The promise must be at least 1,008 blocks older than the block in which the chain first showed what the secret
rests on (`bad-txns-rescue-seen`). Until 31 December 2026 it only had to be older. That left a hole: a rescue shows its secret when it is
sent, so a thief could promise the same secret and be mined first, then take coins that the owner had left behind. `fork/regtest_pact.py` found it.

- for a key hash, the public key, in any encoding, in any input or output;
- for a script hash, the script, or the last one of its public keys;
- for an extended key, that extended key in an earlier rescue;
- for a PACT, its salt in an earlier rescue.

**Records.** Nodes keep these first-seen heights in the coin database, as entries with output index `0xffffffff`,
which no real coin can have. They are undone and replayed with the blocks. They are only kept when `ecsunset` is set,
from the first block on.

## What is not covered

- P2PK coins and reused addresses whose key does not come from BIP 32, unless their owner made a PACT in time: frozen at stage 3.
- Taproot script paths and P2MR: P2MR needs no rescue. A Taproot script path is meant to work with secret type 2, and
  that case has no test yet.
- A public key pushed as 32 bare bytes is not recorded, because it cannot be told from a hash.
- A hint is not covered by the signature. Someone relaying the transaction can spoil it, not profit from it.

## Files

| Path | What |
|---|---|
| `fork/0001-tesseract-fork.patch` | The fork, against Bitcoin Core 32.1, with three unit test suites |
| `fork/build.sh` | Downloads, patches and builds it. `stock` as third argument builds the unmodified node |
| `fork/regtest.py` | Payments, attacks, rescues and chain checks on three nodes. Writes `results/fork.json` and `.md` |
| `fork/regtest_pact.py`, `fork/pact.py` | The same for PACTs, see [`pact.md`](pact.md) |
| `fork/wallet.py` | SHRINCS keys, scripts, BIP 32 paths and rescues for the test |
| `fork/reference/` | The BIP 363 authors' code, unchanged, for signing |
| `fork/make_vectors.py` | Makes `tests/vectors/shrincs/bip363.json` with it |
| `fork/bench.py` | Times the node's signature check. Writes `results/fork_bench.json` |
| `model/fork.py` | The paper's tables from those results |

In the patch, start with `src/consensus/pqfork.h` and `.cpp` (stages 2 and 3), `src/crypto/shrincs.cpp` (the verifier) and
the changes to `src/script/interpreter.cpp`.

## Run it

```sh
TESTS=1 fork/build.sh /path/to/fork 4            # a long build, once
fork/build.sh /path/to/stock 4 stock
/path/to/fork/src/build/bin/test_bitcoin         # Core's own tests, ours included
python3 fork/regtest.py --bin /path/to/fork/src/build/bin \
  --stock /path/to/stock/src/build/bin --out results/fork    # about 20 seconds
```

To play with it by hand: `bitcoind -regtest -testactivationheight=pq@130 -testactivationheight=pqonly@150
-testactivationheight=ecsunset@170`. Add `-testactivationheight=pactcutoff@140` for PACTs.
