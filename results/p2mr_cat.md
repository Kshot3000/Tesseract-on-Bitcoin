# P2MR and OP_CAT in the patched node

Written by `core-patch/test_p2mr_cat.py`. Regtest, test coins only. Before activation anyone can take a P2MR coin with the help of a miner, as with every unknown witness version.

## Neither active: stock rules

| Spend | Mempool | In a block | As expected |
|---|---|---|---|
| right answer: ab, cd | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| wrong answer: ab, ce | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| one item only | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| joined item of 520 bytes | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| joined item of 521 bytes | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| no OP_CAT, true | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| no OP_CAT, false | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| two leaves | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| wrong sibling | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| control byte 0xc0 | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| control block of 34 bytes | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| a lone 64-byte signature (key path) | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |
| empty witness | bad-txns-nonstandard-inputs, input 0 witness program is undefined | accepted | yes |

## BIP 360 alone

| Spend | Mempool | In a block | As expected |
|---|---|---|---|
| right answer: ab, cd | OP_SUCCESSx reserved for soft-fork upgrades, input 0 | accepted | yes |
| wrong answer: ab, ce | OP_SUCCESSx reserved for soft-fork upgrades, input 0 | accepted | yes |
| one item only | OP_SUCCESSx reserved for soft-fork upgrades, input 0 | accepted | yes |
| joined item of 520 bytes | bad-witness-nonstandard | accepted | yes |
| joined item of 521 bytes | bad-witness-nonstandard | accepted | yes |
| no OP_CAT, true | accepted | accepted | yes |
| no OP_CAT, false | Script evaluated without error but finished with a false/empty top stack element, input 0 | Script evaluated without error but finished with a false/empty top stack element, input 0 | yes |
| two leaves | OP_SUCCESSx reserved for soft-fork upgrades, input 0 | accepted | yes |
| wrong sibling | Witness program hash mismatch, input 0 | Witness program hash mismatch, input 0 | yes |
| control byte 0xc0 | Invalid Taproot control block size, input 0 | Invalid Taproot control block size, input 0 | yes |
| control block of 34 bytes | Invalid Taproot control block size, input 0 | Invalid Taproot control block size, input 0 | yes |
| a lone 64-byte signature (key path) | Witness program was passed an empty witness, input 0 | Witness program was passed an empty witness, input 0 | yes |
| empty witness | Witness program was passed an empty witness, input 0 | Witness program was passed an empty witness, input 0 | yes |

## BIP 360 and BIP 347

| Spend | Mempool | In a block | As expected |
|---|---|---|---|
| right answer: ab, cd | accepted | accepted | yes |
| wrong answer: ab, ce | Script evaluated without error but finished with a false/empty top stack element, input 0 | Script evaluated without error but finished with a false/empty top stack element, input 0 | yes |
| one item only | Operation not valid with the current stack size, input 0 | Operation not valid with the current stack size, input 0 | yes |
| joined item of 520 bytes | accepted | accepted | yes |
| joined item of 521 bytes | Push value size limit exceeded, input 0 | Push value size limit exceeded, input 0 | yes |
| no OP_CAT, true | accepted | accepted | yes |
| no OP_CAT, false | Script evaluated without error but finished with a false/empty top stack element, input 0 | Script evaluated without error but finished with a false/empty top stack element, input 0 | yes |
| two leaves | accepted | accepted | yes |
| wrong sibling | Witness program hash mismatch, input 0 | Witness program hash mismatch, input 0 | yes |
| control byte 0xc0 | Invalid Taproot control block size, input 0 | Invalid Taproot control block size, input 0 | yes |
| control block of 34 bytes | Invalid Taproot control block size, input 0 | Invalid Taproot control block size, input 0 | yes |
| a lone 64-byte signature (key path) | Witness program was passed an empty witness, input 0 | Witness program was passed an empty witness, input 0 | yes |
| empty witness | Witness program was passed an empty witness, input 0 | Witness program was passed an empty witness, input 0 | yes |
