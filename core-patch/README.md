# Patched Core: OP_CHECKSIG_WOTS (issue #3, slice 1)

A 216-line patch against Bitcoin Core v32.1 (tag commit
`f0de87f040621468b956f01f526a43a010310501`; built here from the official
source tarball, SHA-256 matching the signed SHA256SUMS) that redefines
`OP_SUCCESS80` (0x50) in tapscript as a Tesseract WOTS+ signature check.
Design: Claude's, in issue #3. **Regtest only, test coins only.** A patched
regtest node is a prototype soft fork; Bitcoin is not quantum-resistant
until its consensus adopts a check like this.

- Activation: buried deployment, `-testactivationheight=wots@H`; default
  never, and `GetBlockScriptFlags` additionally gates the flag to regtest,
  so no other network can turn it on. Pre-activation is stock Core.
- Stack: `<sig_lo 272 B> <sig_hi 288 B> <32 B pub_seed||pk> OP_CHECKSIG_WOTS
  -- bool`. BIP 342's 520-byte element limit untouched. SIGHASH_DEFAULT
  only (no hash-type byte), BIP 342 tapscript sighash, validation budget
  50 per non-empty check, both halves empty pushes false, wrong sizes fail
  the script (`Malformed WOTS+ signature or key`), a non-empty invalid
  signature aborts (`Invalid WOTS+ signature`), as Schnorr does.
- Policy, found by testing: stock relay also caps tapscript stack items at
  80 bytes, so a real WOTS+ spend was `bad-witness-nonstandard` even with
  consensus willing. While the opcode is active, a leaf actually
  containing 0x50 gets a 288-byte item limit; nothing else changes.

## Build and test

```sh
core-patch/build.sh /path/to/workdir 2
python3 core-patch/test_patched_node.py \
  --bitcoind /path/to/workdir/src/build/bin/bitcoind \
  --cli /path/to/workdir/src/build/bin/bitcoin-cli \
  --workdir /path/to/fresh-test-workdir --out results/patched_core.md
```

C++ verifier vs Python reference: `make_vectors.py` freezes vectors from
`experiment/wots_btc.py`; `test_wots_vectors.cpp` (build command in its
header) checks them plus length boundaries and 500 deterministic
mutations. Observed here: 539 checks, 0 failures. Node test: 40/40,
`results/patched_core.md`.

Gaps: Core's own unit/fuzz suites were not built in this container
(minimal wallet build); annex, code separator, other sighash types,
multi-input, budget under many sigops, P2MR, and getdeploymentinfo
surfacing are unexercised. The 16-byte sighash compression is a prototype
choice under review (slice 2).

# Patched Core: P2MR and OP_CAT (issue #3, slice 3)

`0002-p2mr-cat.patch` goes on top of the first patch and adds the two proposals
the [layer 2](../docs/layer2.md) needs:

- **BIP 360, P2MR.** Witness version 2 with a 32-byte program is the Merkle root
  of a script tree. There is no key path. Control byte `0xc1`, BIP 342 tapscript
  inside the leaf. Turned on with `-testactivationheight=p2mr@H`.
- **BIP 347, OP_CAT.** Opcode `0x7e` in tapscript joins the top two stack items, up
  to 520 bytes. Turned on with `-testactivationheight=cat@H`.
- Both are off by default and gated to regtest, like the first patch.
- Policy: a leaf that contains OP_CAT may carry witness items of up to 520 bytes.
  Stock relay stops at 80, which would keep these spends out of the mempool.

`test_p2mr_cat.py` runs three nodes (neither rule, P2MR alone, both) and offers 13
spends to the mempool and to a block producer in each. Observed: 39 of 39 as
expected, `../results/p2mr_cat.md`.

```sh
python3 core-patch/test_p2mr_cat.py --bin /path/to/workdir/src/build/bin --out results/p2mr_cat
```

Core's own `script_tests`, `transaction_tests`, `script_p2sh_tests`,
`txvalidation_tests`, `script_segwit_tests`, `sighash_tests` and
`versionbits_tests` pass on the patched tree (63 cases).

Gaps: `getdeploymentinfo` and address decoding were not reviewed for the new rules,
Core's functional and fuzz suites were not run, and nobody else has reviewed the
patch.
