# Rescue with a PACT, on patched Bitcoin Core nodes

Written by `fork/regtest_pact.py`. Regtest, test coins only.

- Node: Satoshi:32.1.0 with `fork/0001-tesseract-fork.patch`.
- A PACT must be timestamped before block 140. Here that was block 114. Stage 1 from block 130, stage 2 from 150, stage 3 from 170.
- Every old coin in this run has a public key that the chain already shows. The thief has every old private key.
- The timestamps are made by a stand-in for an OpenTimestamps calendar, in the same file format.
- 5 transactions relayed and mined. 10 attempts refused, each by the mempool and in a block.
- The run ended at block 2,189.

| Transaction | Block | Weight (WU) | vB |
|---|---|---|---|
| seven promises in one transaction | 170 | 1,587 | 397 |
| thief copies the salt into a promise of its own | 1,178 | 555 | 139 |
| rescue of a 2009 coin with a PACT | 1,179 | 1,965 | 492 |
| rescue of a reused address, a Taproot coin and a reused multisig, three PACTs at once | 1,180 | 5,413 | 1,354 |
| owner's spare promise saves the 2009 coin left behind | 2,189 | 2,110 | 528 |

## Size of an opening

| Old address | Bytes in the witness |
|---|---|
| P2PK, a coin from 2009 | 453 |
| P2WPKH, reused | 450 |
| P2TR | 421 |
| P2WSH 2-of-2, reused | 573 |

## Refused

| Attempt | Mempool | In a block |
|---|---|---|
| a 2009 coin with its curve signature alone | Elliptic curve signature without a quantum-safe rescue | Elliptic curve signature without a quantum-safe rescue |
| rescue one block too early | bad-txns-rescue-immature | bad-txns-rescue-immature |
| no opening | bad-txns-rescue-pact | bad-txns-rescue-pact |
| opening that names another block | bad-txns-rescue-pact | bad-txns-rescue-pact |
| signature changed after the timestamp | bad-txns-rescue-pact | bad-txns-rescue-pact |
| the opening of one address for another address | Elliptic curve signature without a quantum-safe rescue | Elliptic curve signature without a quantum-safe rescue |
| PACT that was timestamped after the cutoff | bad-txns-rescue-pact | bad-txns-rescue-pact |
| thief rewrites the rescue and signs with the old key | Invalid SHRINCS signature | Invalid SHRINCS signature |
| thief opens the copied promise at once | bad-txns-rescue-immature | bad-txns-rescue-immature |
| thief opens the copied promise after the full wait | bad-txns-rescue-seen | bad-txns-rescue-seen |

## Checks on the chain

- Block 114 timestamps four PACTs with one 32-byte hash, and shows none of the addresses.
- An unmodified Core 32.1 node has the same tip and the same coins.
- Undoing 2,045 blocks and replaying them gives the same coins.
- A restart keeps the tip and the coins.
- A new upgraded node that checks every signature from the first block agrees.
- Verifychain at the deepest level passes.
