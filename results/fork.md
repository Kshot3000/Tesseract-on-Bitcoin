# The fork on patched Bitcoin Core nodes

Written by `fork/regtest.py`. Regtest, test coins only.

- Node: Satoshi:32.1.0 with `fork/0001-tesseract-fork.patch`.
- Stage 1 from block 130, stage 2 from 150, stage 3 from 170. A promise must be 1,008 blocks old.
- 14 transactions relayed and mined. 21 attempts refused, each by the mempool and in a block.
- The run ended at block 2,191.

| Transaction | Block | Weight (WU) | vB |
|---|---|---|---|
| everyday payment, first signature | 130 | 1,157 | 290 |
| everyday payment, second signature of the key | 131 | 1,173 | 294 |
| signature that names hash type ALL | 132 | 1,189 | 298 |
| fallback payment, no memory needed | 133 | 6,416 | 1,604 |
| 2-of-3 | 134 | 1,883 | 471 |
| curve and SHRINCS together | 135 | 1,288 | 322 |
| old coin moved to a new address in time | 150 | 485 | 122 |
| five promises in one transaction | 170 | 1,243 | 311 |
| thief copies the secret into a promise of its own | 1,178 | 555 | 139 |
| rescue of P2PKH, P2SH-P2WPKH, P2WPKH and P2WSH 2-of-2 | 1,179 | 2,757 | 690 |
| thief sees the parent key in the mempool and gets its own promise mined first | 1,180 | 555 | 139 |
| rescue of a reused address with the seed's parent key | 1,181 | 1,389 | 348 |
| rescue of a Taproot coin with the seed's parent key | 1,182 | 1,364 | 341 |
| owner's older promise still saves the coin left behind | 2,191 | 1,421 | 356 |

## Refused

| Attempt | Mempool | In a block |
|---|---|---|
| signed with another SHRINCS key | Invalid SHRINCS signature | Invalid SHRINCS signature |
| payment sent to someone else after signing | Invalid SHRINCS signature | Invalid SHRINCS signature |
| signature copied to another coin of the same key | Invalid SHRINCS signature | Invalid SHRINCS signature |
| one bit of the signature changed | Invalid SHRINCS signature | Invalid SHRINCS signature |
| signature cut into other pieces | Malformed SHRINCS signature or public key | Malformed SHRINCS signature or public key |
| a piece missing | Operation not valid with the current stack size | Operation not valid with the current stack size |
| a piece too many | Stack size must be exactly one after execution | Stack size must be exactly one after execution |
| undefined hash type | Invalid SHRINCS signature | Invalid SHRINCS signature |
| no signature | Script evaluated without error but finished with a false/empty top stack element | Script evaluated without error but finished with a false/empty top stack element |
| 2-of-3 with one signature | Script evaluated without error but finished with a false/empty top stack element | Script evaluated without error but finished with a false/empty top stack element |
| curve and SHRINCS, only the curve signs | Script evaluated without error but finished with a false/empty top stack element | Script evaluated without error but finished with a false/empty top stack element |
| curve and SHRINCS, only SHRINCS signs | Script failed an OP_CHECKSIGVERIFY operation | Script failed an OP_CHECKSIGVERIFY operation |
| one signature checked twice for the price of one | Too much signature validation relative to witness weight | Too much signature validation relative to witness weight |
| curve key alone in a new address | P2MR spend signed with elliptic curves alone | P2MR spend signed with elliptic curves alone |
| old coin to an old address | bad-txns-vout-quantum-vulnerable | bad-txns-vout-quantum-vulnerable |
| old coin with its curve signature alone | Elliptic curve signature without a quantum-safe rescue | Elliptic curve signature without a quantum-safe rescue |
| rescue one block too early | bad-txns-rescue-immature | bad-txns-rescue-immature |
| thief rewrites the rescue and signs with the old keys | Invalid SHRINCS signature | Invalid SHRINCS signature |
| thief opens the copied promise at once | bad-txns-rescue-immature | bad-txns-rescue-immature |
| reused address, thief's hash promise | bad-txns-rescue-seen | bad-txns-rescue-seen |
| thief opens that promise after the full wait | bad-txns-rescue-seen | bad-txns-rescue-seen |

## Checks on the chain

- A mining reward to an old address is refused.
- An unmodified Core 32.1 node has the same tip and the same coins.
- Undoing 2,047 blocks and replaying them gives the same coins.
- A restart keeps the tip and the coins.
- A new upgraded node that checks every signature from the first block agrees.
- Verifychain at the deepest level passes.
