# Layer 2 on a patched Bitcoin Core node

Written by `l2/regtest.py`. Regtest, test coins only.

- Node: Satoshi:32.1.0, with `core-patch/0001` and `0002`; BIP 360 and BIP 347 active from block 110.
- Window 10 blocks, answer 4 blocks (shortened for the run).
- 35 transactions relayed and mined. 37 attempts to break the rules refused, each by the mempool and again inside a block (`generateblock`).
- At the end the vault held 56,766,433 sats and owed 56,765,433. The other 1,000 opened it.

| Transaction | Weight (WU) | vB | Fee (sats) | Txid |
|---|---|---|---|---|
| Create the vault | 17,829 | 4,458 | 30,000 | `8ed775df27479d10ede7ed92dbba26eef94e374f055dd52f02e5859ce9331e7d` |
| Deposit, account 1 | 12,875 | 3,219 | 30,000 | `70e63081117029d93fed2cb40097f6b96fc9b06c5f2bb5ccb5cbf3523c08b5c6` |
| Deposit, account 2 | 13,043 | 3,261 | 30,000 | `1a4cb2f4805c5afe5fa900943254367f51f29a1cbedc2bd92b8dc0888c0bd8a9` |
| Deposit, account 3 | 13,055 | 3,264 | 30,000 | `4d0849c50a1248182110935c7511fccdf27e97ce702e59b82f39fdf1287e25df` |
| Deposit, account 4 | 13,040 | 3,260 | 30,000 | `e1a11457b9c9132e80b2882d3cedcc92146fbe6d8cb4d655d971246fc9b730ef` |
| Deposit, account 5 | 13,040 | 3,260 | 30,000 | `f223127ed004aa5dfeae22bb997de8168323c211d3fd171e02bc28308285f1a5` |
| Deposit, account 6 | 13,040 | 3,260 | 30,000 | `763da1c587eab9e75408fb0e22bd1ec5bd0f74ef95e89c5e1dd66a86f551f2b9` |
| Deposit, account 7 | 13,048 | 3,262 | 30,000 | `554a79965f125ddd0b5c4fb60ed644a7a951ff58db2f794493ce636992c52be6` |
| Deposit, account 8 | 13,057 | 3,265 | 30,000 | `13ea588f6d2441bcc049357fe17ac2efd2dcad0d16a1c4179b7341595e81c6e7` |
| Deposit, account 9 | 13,030 | 3,258 | 30,000 | `39b1d87942bbb067244ce8df8ed98ee17ac5375da017aa38de7b9961d6c1a362` |
| Deposit, account 10 | 13,040 | 3,260 | 30,000 | `80471d4ad8cb92be08d5601897716447489a59b5f29080da01d977b00ac02461` |
| Deposit, account 11 | 13,040 | 3,260 | 30,000 | `4b315faf46d64b3267fd8d7a88d2a3fc20188441c836d755c75f005a953bbfed` |
| Deposit, account 12 | 13,042 | 3,261 | 30,000 | `5f426dc7d9504bd45e6e6d24cbb2720ed689dc59fb077abb4a0c3dd5da25cb80` |
| Batch: open 12 accounts | 13,848 | 3,462 | 60,000 | `3891920d8d955201bb8db975019c256ca461c1cc2cab817363342eed10256148` |
| Batch: 5,376 payments | 102,909 | 25,728 | 60,000 | `262cdd86b96efe7476448308d9a7c66d25e4f90be03c7b6059d7ab9fbed383f6` |
| Demand a signature | 15,035 | 3,759 | 30,000 | `ce1f0abc9bc6aad7f83ea19abe0e2f3c3da76ab5b52d97dc6d29d32d95be4bba` |
| Answer with the signature | 19,054 | 4,764 | 30,000 | `f03c9ee116e71ce6e936bd93c9ea3aa7a2e6475743673b9d7d05cb60d82127c7` |
| Finalise a batch | 6,093 | 1,524 | 50,000 | `aa352a97f0d4df79ea523107932b9e15fcca7c3d50f044372ba90b231928ea9d` |
| Finalise a batch | 6,051 | 1,513 | 50,000 | `a63b4ab194de113f05480dc5a0c656a6a0e987749b8a356f56264b0c82e6f369` |
| Batch: a withdrawal | 13,853 | 3,464 | 60,000 | `6eec69614fa2e7681d4b7a16001cf5ceab33c621d9ecf00ffd331c45fa26b3d1` |
| Finalise a batch | 6,094 | 1,524 | 50,000 | `582417f43b2db991ba3b1e9ef485514f69d659d0df7e3c1e5c0fd1566fff70f7` |
| Pay the withdrawal | 14,552 | 3,638 | 30,000 | `867b2e1832842b679d531f06a193dde9876f4be95123a46115309433f2b0a994` |
| False batch: account 1 gives itself 9,000,000 sats | 13,892 | 3,473 | 60,000 | `3ad1916567ed50ed22db0bb70c6c947e85ee7574923c2dd2c6a665c79c1ccb62` |
| Honest batch built on the false one | 13,939 | 3,485 | 60,000 | `057ca7e027bb9e74c6eb556389b14c81f34268b250c32f5814cefbdb8b32abd3` |
| Prove the fraud | 90,051 | 22,513 | 2,550,000 | `782fb27abf8aa55e634f3c8fafcae52d0039bd8cf3a386be8c10b174b67ee276` |
| Batch: unsigned payment from account 5 | 13,904 | 3,476 | 60,000 | `f19a4b48dbe04f38976014ac694a5bf1860dafd44cb25f269fe2e2607fbba463` |
| Demand a signature | 14,998 | 3,750 | 30,000 | `78aeb10430d9558dbf4b0547ae2417c307b2700f36607d7cc485d47dcd2eb3db` |
| No answer: drop the batch | 6,783 | 1,696 | 30,000 | `3b0b922a678b434c01868c9c4df667db141879025310d4ac076c357eed3ea545` |
| Collect half its bond | 4,816 | 1,204 | 2,550,000 | `9df39fc1328e0967045d33394e184b11a7a0703c588427d629e050aa78d7b39f` |
| Batch posted by a user, with their own withdrawal | 13,862 | 3,466 | 60,000 | `a4d39e23abdf39dc8a52db1826b0833e2e23c8d6415e3b8edd9363d0c4e9a474` |
| Finalise a batch | 6,094 | 1,524 | 50,000 | `39bff33812a5a500af39784a50d26cedb0ee81618c63221c9171516d4f31a576` |
| Pay it | 14,554 | 3,639 | 30,000 | `7dacb4f3037d8aea22a34eba2063bcedba929c07d8d8688dd8888849615a9136` |
| Batch: nothing in it | 13,902 | 3,476 | 60,000 | `0ae21e5110f0360ae61374bcabfe0a61e8f884097aea35ec70c5fc5aa7590c76` |
| Finalise a batch | 6,137 | 1,535 | 50,000 | `bf49d4907d9fcacdb77a4dcb7301b1b1114d865553c7f50d4525fc3629b7a29d` |
| Its author gets the bond back | 4,817 | 1,205 | 50,000 | `7addb962c3ff99749de5276895db2d1981e4051add2244604ee0983291c66719` |

## Refused

| Attempt | Mempool | In a block |
|---|---|---|
| take 100,000 sats out of the vault | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| take 1 sat out of the vault | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: gid | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: fs | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: fn | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: ts | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: tn | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: pend | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: dep | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: dc | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: paid | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: sl | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| rewrite the state: cl | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| deposit less than the account is credited | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| take the bond of a waiting batch | Script failed an OP_EQUALVERIFY operation, input 1 | Script failed an OP_EQUALVERIFY operation, input 1 |
| take back a bond before the batch is final | Script failed an OP_VERIFY operation, input 1 | Script failed an OP_VERIFY operation, input 1 |
| free a bond with another ledger | Script failed an OP_EQUALVERIFY operation, input 1 | Script failed an OP_EQUALVERIFY operation, input 1 |
| spend the vault with a copy of the ledger | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| finalise with an old lookalike of the bond | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| post a batch without a bond | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| answer with one chain value changed | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| answer with the sender's signature on another payment | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| answer with somebody else's key | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| demand the same signature again | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| prove a true batch false | Script failed an OP_VERIFY operation, input 0 | Script failed an OP_VERIFY operation, input 0 |
| finalise before the window ends | non-BIP68-final | TestBlockValidity failed: bad-txns-nonfinal, contains a non-BIP68-final transaction |
| finalise early and name a shorter wait | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| claim one sat more than was withdrawn | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| claim to another address | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| claim the same withdrawal twice | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| prove fraud by starting from another state | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| finalise while a demand is open | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| call time on a demand too early | non-BIP68-final | TestBlockValidity failed: bad-txns-nonfinal, contains a non-BIP68-final transaction |
| the same, naming a shorter wait | Script failed an OP_EQUALVERIFY operation, input 0 | Script failed an OP_EQUALVERIFY operation, input 0 |
| keep the whole bond of a dropped batch | Script failed an OP_EQUALVERIFY operation, input 1 | Script failed an OP_EQUALVERIFY operation, input 1 |
| take back its bond before that number is final | Script failed an OP_VERIFY operation, input 1 | Script failed an OP_VERIFY operation, input 1 |
| send its bond to somebody else | Script failed an OP_EQUALVERIFY operation, input 1 | Script failed an OP_EQUALVERIFY operation, input 1 |

## Script sizes

| Leaf | Bytes |
|---|---|
| commit4 | 2,075 |
| commit64 | 3,315 |
| commit448 | 12,077 |
| deposit | 1,927 |
| finalize | 1,396 |
| fraud | 67,256 |
| demand | 2,779 |
| answer | 9,769 |
| timeout | 1,565 |
| claim | 2,510 |
| touch | 842 |
| escrow | 1,060 |
| wallet | 5,869 |
