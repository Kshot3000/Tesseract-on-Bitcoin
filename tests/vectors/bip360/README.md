# BIP 360 test vectors

Copied unchanged from the BIP 360 reference implementation in
[bitcoin/bips](https://github.com/bitcoin/bips/tree/master/bip-0360/ref-impl/common/tests/data),
commit `c1adae92e056679a24d0849d46a9909e5f3cbf93` (2026-12-09). BIP 360 is licensed BSD-3-Clause.

- `p2mr_construction.json`: scriptPubKeys, addresses and control blocks for script trees.
- `p2mr_pqc_construction.json`: the same with post-quantum leaves (`<pk> OP_SUBSTR`, 0x7f).
- `p2mr_spending.json`: signed spends with intermediate sighash values, and invalid spends.

`tests/bip360_vectors.rs` checks this crate against all three.
