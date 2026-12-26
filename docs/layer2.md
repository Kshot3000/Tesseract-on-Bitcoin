# The layer 2 on Bitcoin

What the code in `l2/` does and how to run it. The reasons and the results are in the
[layer 2 paper](layer2-whitepaper.md), sections 4 to 10.

**Regtest and test coins only.** The vault needs BIP 360 (P2MR) and BIP 347 (`OP_CAT`). Neither is
active on Bitcoin. Until both are, anyone can take a coin sent to an output like this one with the help of a miner.

## Run it

```sh
python3 -m unittest tests.test_layer2 -v          # simulator, about a minute, no node
core-patch/build.sh /path/to/work 4               # patched Bitcoin Core 32.1
python3 l2/regtest.py --bin /path/to/work/src/build/bin --out results/layer2
```

The last command starts its own node in a temporary folder, runs the whole story on it and writes
`results/layer2.json` and `results/layer2.md`. `--small` posts 48 payments instead of 5,376. After a new run, `python3
scripts/check_paper.py --write` brings the paper's tables up to date.

## Files

| File | What |
|---|---|
| `l2/contract.py` | The scripts: eleven for the vault, one for bonds, one for ordinary coins |
| `l2/script.py` | Assembler that tracks the stack by name, and an interpreter for tests |
| `l2/tx.py` | Transactions, P2MR trees, the BIP 341/342 signature message, BIP 340 checking |
| `l2/keys.py` | One-time keys, accounts of 1,024 keys, wallet, and the journal that refuses a second signature |
| `l2/state.py` | The rules in plain Python, and `View`, which rebuilds the ledger from Bitcoin transactions |
| `l2/build.py` | Builds every transaction, and the operator that packs payments into batches |
| `l2/chain.py` | The same interface for a simulator and for the patched node, and the watcher |
| `l2/scenario.py` | The story: deposits, payments, a withdrawal, two thefts, a missing operator, 37 refused attempts |
| `l2/regtest.py` | Runs the story on the node and writes the results |

The contract trusts `build.py`, `state.py` and the operator with nothing. They only have to be right for the
sender's own good.

## The state

The vault is output 0 of the newest ledger transaction. Its address is

    TapBranch(root of the scripts, TapLeaf(OP_RETURN SHA256(state)))

| Field | Bytes | Meaning |
|---|---|---|
| `gid` | 36 | The coin that the first ledger transaction spent: the ledger's identity |
| `fs`, `fn` | 32, 4 | Newest final state and the number of the batch that led to it |
| `ts`, `tn` | 32, 4 | State after the newest batch, and its number |
| `pend` | 32 | Tree of waiting batches, 4,096 places |
| `dep`, `dc` | 32, 4 | Tree of deposits and the number of the next one |
| `paid` | 32 | Tree of what each account was paid in total |
| `sl` | 32 | Marks the last batch that was dropped, which frees its bond |
| `cl` | 32 | Marks the last demand that was closed, which frees its stake |
| `salt` | 1 | Chosen so that the state's hash never sorts before the scripts |

A waiting batch commits to the state before and after it, the tree of its groups, the deposits it
may take in, a tree with one place for a demand on each record, and the number of open demands.

## The scripts

| Script | Moves the ledger by | Input 1 |
|---|---|---|
| `commit4`, `commit64`, `commit448` | Adding a batch of 4, 64 or 448 groups of twelve records | The author's coin, which pays the bond |
| `deposit` | Adding coins and one account | The user's coin |
| `finalize` | Making the oldest waiting batch final | Its bond, at least 144 blocks old, back to its author |
| `fraud` | Dropping a batch and all later ones, by re-running one group | Its bond, half as a reward |
| `demand` | Asking for one record's signature | The asker's coin, which pays the stake |
| `answer` | Showing it | The stake, to whoever answers |
| `timeout` | Dropping the batch after no answer | The stake, at least 36 blocks old |
| `claim` | Paying an account what it withdrew | A coin for the fee |
| `touch` | Nothing. A bond can only be spent beside the vault, and this is the plain way | A bond, or a coin |

Every script opens the state, checks the vault's descent (paper, section 5.3), applies its rule, and
forces the transaction to match (section 5.1).

## The records

`from`, `to`, `amount`: four bytes each, lowest byte first.

- `from` and `to` are accounts: a payment. It counts if both exist and differ, the sender has the
  amount and has a key left.
- `to` is 0: a withdrawal. The amount goes to the account's Bitcoin address after the batch is final.
- `from` is 0 and `to` is the next deposit, amount 0: opens that account.
- Anything else counts for nothing. A true batch may contain it.

The sender signs `SHA256(gid, record, number of the key)`. The number comes from the ledger. An account may send once
in a group, and only if it was open when the group began. Otherwise its signature cannot be checked
against the state before the group, so an honest operator never packs it that way.

## The values

Defaults in `contract.Params`. They are placeholders for a test network, not advice for real money.

| Value | Default | Reason |
|---|---|---|
| Window | 144 blocks, about a day | Time for a watcher to notice and for a transaction to get in |
| Answer time | 36 blocks, about six hours | The author has the signature ready |
| Bond | 5,000,000 sats | Half of it also has to pay for a fraud proof of 22,513 vB: 111 sats a vB |
| Demand | 200,000 sats | Pays for showing a signature, 4,764 vB, at up to 41 sats a vB |
| Set aside for fees | 50,000 sats | Inside each bond, for the transaction that returns it |

## Known limits

Section 9.3 of the paper lists them. The ones that matter most to someone reading the code:

- Fraud rewards and timeouts can be copied by anyone who sees them waiting. Safety does not depend
  on who sends them.
- The vault is one output. Congestion, censorship and pinning around it have not been studied.
- `Journal` protects against crashes and mistakes, not against restoring an old copy of its file.
- Weights in the results depend a little on chance (numbers in scripts have no fixed length).
- Nobody outside the project has reviewed the contract or the node patch.
