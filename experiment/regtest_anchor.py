#!/usr/bin/env python3
"""Real-node rollback test for the used-leaf anchor (issue #3 slice 5).

Spends a real WOTS+ leaf on Bitcoin Core regtest through the anchored
signer, mines it, then restores the wallet state directory from a
snapshot taken *before* signing -- the backup/VM rollback that reopens
an unanchored leaf -- and asks the restored wallet to sign a different
transaction spending the same UTXO (different outputs, higher fee: the
replace-by-fee shape). The anchor must refuse. A fresh leaf must still
spend normally, because leaves are unordered and the used set is
per-leaf. Test coins only; no peer-to-peer network is touched.

    python3 experiment/regtest_anchor.py \
        --cli /path/to/bitcoin-cli --datadir /path/to/datadir \
        --rpcport 18443 --wallet tesseract-regtest \
        --state-dir ~/.tesseract-bitcoin-state \
        --anchor-dir ~/.tesseract-bitcoin-anchor \
        --out results/regtest_anchor.md

Leaf secrets live only in --state-dir (mode 0600), never in the repo.
The pre-signing snapshot is deleted after the rollback it simulates.
Every number written to --out was observed from Core, the transaction
bytes, or the signer's own refusal in this run.
"""
import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiment"))
import anchor_btc as a  # noqa: E402
import regtest_pq as node  # noqa: E402  (RPC helpers, leaf funding, measuring)
import wots_btc as w  # noqa: E402


def spend(signer, script, spk, control, fund, vout, value, fee):
    tx = {"version": 2, "locktime": 0,
          "inputs": [{"txid": fund, "vout": vout, "sequence": 0xFFFFFFFD, "witness": []}],
          "outputs": node.two_p2tr_outputs(value, fee)}
    sighash = w.tap_sighash(tx, 0, [(value, spk)], leaf_hash=w.tapleaf_hash(script))
    sig = signer.sign_sighash(sighash)
    tx["inputs"][0]["witness"] = [sig[:w.SIG_SPLIT], sig[w.SIG_SPLIT:], script, control]
    return w.serialize_tx(tx)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cli", required=True)
    p.add_argument("--datadir", required=True)
    p.add_argument("--rpcport", default="18443")
    p.add_argument("--wallet", default="tesseract-regtest")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--anchor-dir", required=True)
    p.add_argument("--out")
    args = p.parse_args()
    node.ARGS = args
    state = Path(args.state_dir).expanduser()
    anchor_dir = Path(args.anchor_dir).expanduser()
    for d in (state, anchor_dir):
        if ROOT in d.resolve().parents or d.resolve() == ROOT:
            raise SystemExit("state and anchor dirs must be outside the repository")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)

    if args.wallet not in node.rpc("listwallets"):
        try:
            node.rpc("loadwallet", args.wallet)
        except RuntimeError:
            node.rpc("createwallet", args.wallet)
    if node.rpc("getbalance", wallet=True) < 1:
        node.mine(101)
    r = {"core": node.rpc("getnetworkinfo")["subversion"],
         "chain": node.rpc("getblockchaininfo")["chain"]}

    wallet_id = a.load_or_create_wallet_id(state)
    anchor = a.FileLeafAnchor.enroll(anchor_dir, wallet_id)

    # Fund a leaf, snapshot the wallet state, then spend through the anchor.
    signer, script, spk, control, fund, vout, value = node.new_leaf(state)
    snapshot = Path(tempfile.mkdtemp(prefix="wallet-backup-", dir=state.parent))
    shutil.rmtree(snapshot)
    shutil.copytree(state, snapshot)
    try:
        raw = spend(a.AnchoredSigner(signer, anchor, wallet_id),
                    script, spk, control, fund, vout, value, fee=2000)
        ok, why = w.validate_pq_spend(raw, 0, [(value, spk)])
        if not ok:
            raise RuntimeError(f"our validator rejected the anchored spend: {why}")
        r["spend"] = {**node.measure(raw.hex()), "validator": why, "funding_txid": fund,
                      "value_sats": value, "leaf_id": signer.leaf_id}
        r["spend"]["mempool"], r["spend"]["confirmations"] = node.mine_in_block(raw.hex())

        # The rollback: the whole wallet state goes back to before signing.
        shutil.rmtree(state)
        shutil.copytree(snapshot, state)
    finally:
        shutil.rmtree(snapshot, ignore_errors=True)
    r["local_marker_after_rollback"] = (state / f"used-{signer.leaf_id}").exists()
    r["anchor_holds_leaf"] = anchor.is_reserved(wallet_id, signer.leaf_id)

    # The restored wallet is asked for a different transaction on the
    # same UTXO: different outputs, higher fee.
    restored = w.OneTimeSigner(state, signer.secret, signer.pub_seed)
    try:
        spend(a.AnchoredSigner(restored, anchor, wallet_id),
              script, spk, control, fund, vout, value, fee=5000)
        r["rollback"] = "NOT REFUSED (bug)"
    except a.LeafAlreadyReserved as e:
        r["rollback"] = f"refused: {e}"

    # A fresh leaf still spends: the used set is per-leaf, not a scalar.
    s2, script2, spk2, control2, fund2, vout2, value2 = node.new_leaf(state)
    raw2 = spend(a.AnchoredSigner(s2, anchor, wallet_id),
                 script2, spk2, control2, fund2, vout2, value2, fee=2000)
    ok2, why2 = w.validate_pq_spend(raw2, 0, [(value2, spk2)])
    if not ok2:
        raise RuntimeError(f"our validator rejected the fresh-leaf spend: {why2}")
    r["fresh_leaf"] = {**node.measure(raw2.hex()), "validator": why2}
    r["fresh_leaf"]["mempool"], r["fresh_leaf"]["confirmations"] = \
        node.mine_in_block(raw2.hex())
    r["anchor_used_leaves"] = len(anchor.used_leaves(wallet_id))
    r["height"] = node.rpc("getblockcount")

    print(json.dumps(r, indent=2))
    if args.out:
        Path(args.out).write_text(render(r))
    return 0


def render(r):
    s, f = r["spend"], r["fresh_leaf"]
    return f"""# Regtest experiment: a rolled-back wallet cannot re-sign its leaf

Generated by `python3 experiment/regtest_anchor.py` against a real Bitcoin
Core node ({r['core']}, chain `{r['chain']}`), height {r['height']} at the
end of the run. Test coins only; the transaction ids exist only on this
regtest chain. This is issue #3 slice 5: the external monotonic anchor in
`experiment/anchor_btc.py`, porting Tesseract's `src/anchor.rs` design to
Bitcoin leaves.

## What happened [Measured]

* A WOTS+ leaf output of {s['value_sats']} sats (funding txid
  `{s['funding_txid']}`) was spent through the anchored signer: txid
  `{s['txid']}`, {s['witness']} witness bytes, {s['weight']} WU
  ({s['vsize']} vB), our validator -- "{s['validator']}". Core's mempool
  refused the OP_SUCCESS leaf on policy ("{s['mempool']}"); consensus
  accepted the block containing it via `generateblock`
  ({s['confirmations']} confirmation(s) when measured), exactly as in
  `results/regtest_pq.md`.
* The wallet state directory was then restored from a snapshot taken
  before signing. After the rollback the local used-leaf marker was
  present: {str(r['local_marker_after_rollback']).lower()}; the anchor
  still held the leaf: {str(r['anchor_holds_leaf']).lower()}.
* The restored wallet was asked to sign a different transaction spending
  the same UTXO -- different outputs, a higher fee, the replace-by-fee
  shape that section 13 of the paper shows hands the key away. Result:
  {r['rollback']}.
* A fresh leaf spent normally afterwards (txid `{f['txid']}`,
  {f['witness']} witness bytes, {f['weight']} WU,
  {f['confirmations']} confirmation(s)): leaves are unordered, so the
  anchor's append-only used set blocks exactly the leaves it holds
  ({r['anchor_used_leaves']} after this run), nothing else.

## What this does and does not prove

The signer-side rollback gap is closed for a wallet that signs through
the anchor: restoring an older wallet image cannot release a second
signature from a reserved leaf, and `tests/test_anchor.py` pins the
rest of the contract (unavailable anchor, wrong wallet identity,
unanchored history, crash after reservation, eight cloned signers
racing one leaf releasing exactly one signature, and an unanchored
control that does re-sign after rollback).

## Gaps this run does not close [Gap]

* `FileLeafAnchor` is a reference adapter. That the anchor directory is
  truly outside the restorable image -- a separate machine, a TPM/HSM,
  an append-only witness -- is a deployment property this code cannot
  prove, and a backup restoring both directories together defeats it.
* A malicious holder of an exportable leaf secret can sign around the
  anchor; that needs non-exportable keys or signing through the anchor.
* Consensus still does not check the signature (stock Core, OP_SUCCESS):
  that is issue #3 slice 1, the patched node. This slice protects the
  honest wallet from itself, not the coin from everyone else.
"""


if __name__ == "__main__":
    sys.exit(main())
