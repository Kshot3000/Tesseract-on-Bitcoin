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
