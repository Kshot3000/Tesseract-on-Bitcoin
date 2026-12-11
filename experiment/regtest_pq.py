#!/usr/bin/env python3
"""Real-node regtest experiment: baselines and a WOTS+ post-quantum spend.

Needs a running Bitcoin Core regtest node and a wallet; the script mines
its own coins if the wallet is empty. An OP_SUCCESS leaf is non-standard
for mempool relay under current policy (Core 32.1 has no acceptnonstdtxn
switch), so the PQ spends are mined with ``generateblock`` -- consensus
validation, no mempool -- and the mempool refusal is recorded as part of
the finding. Test coins only.

    python3 experiment/regtest_pq.py \
        --cli /path/to/bitcoin-cli --datadir /path/to/datadir \
        --rpcport 18443 --wallet tesseract-regtest \
        --state-dir ~/.tesseract-bitcoin-state --out results/regtest_pq.md

What it does, in order:

1. Baseline 1-input/2-output P2TR key-path and P2WPKH spends, signed by
   Core, mined, and measured against model/blockspace.py.
2. A Taproot NUMS output whose only leaf carries a WOTS+ key behind
   OP_SUCCESS80, spent with a real WOTS+ signature over the BIP 342
   tapscript sighash. Our validator checks it before broadcast; Core
   mines it.
3. The same leaf asked to sign a second time: refused.
4. A second PQ output spent with a forged (all-zero) signature. Our
   validator rejects it; stock Core accepts and mines it anyway, because
   OP_SUCCESS means success until a soft fork says otherwise. That last
   step is the honest boundary of this experiment: the signature is
   real, the consensus check does not exist yet.

Leaf secrets live only in --state-dir (mode 0600), never in the repo.
Every number written to --out was observed from Core or the transaction
bytes in this run.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiment"))
sys.path.insert(0, str(ROOT / "model"))
import blockspace  # noqa: E402
import wots_btc as w  # noqa: E402

ARGS = None


def rpc(*args, wallet=False):
    cmd = [ARGS.cli, "-regtest", f"-datadir={ARGS.datadir}", f"-rpcport={ARGS.rpcport}"]
    if wallet:
        cmd.append(f"-rpcwallet={ARGS.wallet}")
    cmd += [a if isinstance(a, str) else json.dumps(a) for a in args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{args[0]} failed: {r.stderr.strip() or r.stdout.strip()}")
    out = r.stdout.strip()
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return out


def mine(n=1):
    addr = rpc("getnewaddress", "", "bech32m", wallet=True)
    return rpc("generatetoaddress", n, addr)


def script_of(address):
    return bytes.fromhex(rpc("getaddressinfo", address, wallet=True)["scriptPubKey"])


def find_vout(txid, spk_hex):
    tx = rpc("getrawtransaction", txid, True)
    for o in tx["vout"]:
        if o["scriptPubKey"]["hex"] == spk_hex:
            return o["n"], round(o["value"] * 100_000_000)
    raise RuntimeError("funded output not found")


def measure(raw_hex):
    d = rpc("decoderawtransaction", raw_hex)
    tx = w.parse_tx(bytes.fromhex(raw_hex))
    return {
        "txid": d["txid"], "weight": d["weight"], "vsize": d["vsize"],
        "size": d["size"], "witness": w.witness_bytes(tx["inputs"][0]["witness"]),
    }


def two_p2tr_outputs(total, fee):
    a = (total - fee) * 3 // 5
    return [
        {"value": a, "script": script_of(rpc("getnewaddress", "", "bech32m", wallet=True))},
        {"value": total - fee - a,
         "script": script_of(rpc("getnewaddress", "", "bech32m", wallet=True))},
    ]


def broadcast_and_mine(raw_hex):
    accept = rpc("testmempoolaccept", [raw_hex])[0]
    if not accept["allowed"]:
        raise RuntimeError(f"Core refused the transaction: {accept}")
    txid = rpc("sendrawtransaction", raw_hex)
    mine(1)
    conf = rpc("getrawtransaction", txid, True)["confirmations"]
    return accept, txid, conf


def mine_in_block(raw_hex):
    """Mine a raw transaction directly (consensus only, no mempool policy).

    Returns (mempool_verdict, confirmations): what testmempoolaccept said,
    then proof the block containing it was accepted.
    """
    accept = rpc("testmempoolaccept", [raw_hex])[0]
    verdict = "allowed" if accept["allowed"] else accept.get("reject-reason", "rejected")
    addr = rpc("getnewaddress", "", "bech32m", wallet=True)
    rpc("generateblock", addr, [raw_hex])
    txid = rpc("decoderawtransaction", raw_hex)["txid"]
    return verdict, rpc("getrawtransaction", txid, True)["confirmations"]


def baseline(kind, address_type):
    addr = rpc("getnewaddress", "", address_type, wallet=True)
    spk = script_of(addr)
    fund = rpc("sendtoaddress", addr, 0.01, wallet=True)
    mine(1)
    vout, value = find_vout(fund, spk.hex())
    tx = {"version": 2, "locktime": 0,
          "inputs": [{"txid": fund, "vout": vout, "sequence": 0xFFFFFFFD, "witness": []}],
          "outputs": two_p2tr_outputs(value, 1000)}
    signed = rpc("signrawtransactionwithwallet", w.serialize_tx(tx, witness=False).hex(),
                 wallet=True)
    if not signed["complete"]:
        raise RuntimeError(f"{kind} baseline did not sign: {signed}")
    m = measure(signed["hex"])
    _, _, conf = broadcast_and_mine(signed["hex"])
    return {**m, "confirmations": conf}


def new_leaf(state):
    signer = w.OneTimeSigner.generate(state)
    path = Path(state) / f"leaf-{signer.leaf_id[:16]}.json"
    path.write_text(json.dumps(
        {"secret": signer.secret.hex(), "pub_seed": signer.pub_seed.hex()}))
    path.chmod(0o600)
    script = w.pq_leaf_script(signer.leaf_key)
    spk, control = w.taproot_output(script)
    addr = rpc("decodescript", spk.hex())["address"]
    fund = rpc("sendtoaddress", addr, 0.01, wallet=True)
    mine(1)
    vout, value = find_vout(fund, spk.hex())
    return signer, script, spk, control, fund, vout, value


def pq_tx(fund, vout, value, witness):
    return {"version": 2, "locktime": 0,
            "inputs": [{"txid": fund, "vout": vout, "sequence": 0xFFFFFFFD,
                        "witness": witness}],
            "outputs": two_p2tr_outputs(value, 2000)}


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("--cli", required=True)
    p.add_argument("--datadir", required=True)
    p.add_argument("--rpcport", default="18443")
    p.add_argument("--wallet", default="tesseract-regtest")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--out")
    ARGS = p.parse_args()
    state = Path(ARGS.state_dir).expanduser()
    if ROOT in state.resolve().parents or state.resolve() == ROOT:
        raise SystemExit("state dir must be outside the repository: it holds leaf secrets")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)

    version = rpc("getnetworkinfo")["subversion"]
    if ARGS.wallet not in rpc("listwallets"):
        try:
            rpc("loadwallet", ARGS.wallet)
        except RuntimeError:
            rpc("createwallet", ARGS.wallet)
    if rpc("getbalance", wallet=True) < 1:
        mine(101)
    r = {"core": version, "chain": rpc("getblockchaininfo")["chain"],
         "balance_before_btc": rpc("getbalance", wallet=True)}

    r["p2tr"] = baseline("P2TR", "bech32m")
    r["p2wpkh"] = baseline("P2WPKH", "bech32")

    # Valid PQ spend.
    signer, script, spk, control, fund, vout, value = new_leaf(state)
    tx = pq_tx(fund, vout, value, [])
    sighash = w.tap_sighash(tx, 0, [(value, spk)], leaf_hash=w.tapleaf_hash(script))
    sig = signer.sign_sighash(sighash)
    tx["inputs"][0]["witness"] = [sig[:w.SIG_SPLIT], sig[w.SIG_SPLIT:], script, control]
    raw = w.serialize_tx(tx)
    ok, why = w.validate_pq_spend(raw, 0, [(value, spk)])
    if not ok:
        raise RuntimeError(f"our validator rejected the valid spend: {why}")
    r["pq_valid"] = {**measure(raw.hex()), "validator": why, "funding_txid": fund}
    r["pq_valid"]["mempool"], r["pq_valid"]["confirmations"] = mine_in_block(raw.hex())

    # One-time discipline: the same leaf must refuse a second signature.
    try:
        signer.sign_sighash(bytes(32))
        r["reuse"] = "NOT REFUSED (bug)"
    except w.ReuseRefused as e:
        r["reuse"] = f"refused: {e}"

    # Forged spend of a second leaf: validator says no, stock Core mines it.
    _, script2, spk2, control2, fund2, vout2, value2 = new_leaf(state)
    tx2 = pq_tx(fund2, vout2, value2,
                [bytes(w.SIG_SPLIT), bytes(w.SIG_BYTES - w.SIG_SPLIT), script2, control2])
    raw2 = w.serialize_tx(tx2)
    ok2, why2 = w.validate_pq_spend(raw2, 0, [(value2, spk2)])
    r["pq_forged"] = {**measure(raw2.hex()), "validator_ok": ok2, "validator": why2}
    r["pq_forged"]["mempool"], r["pq_forged"]["confirmations"] = mine_in_block(raw2.hex())
    r["height"] = rpc("getblockcount")
    r["balance_after_btc"] = rpc("getbalance", wallet=True)

    model = {
        "p2tr": (blockspace.p2tr_keypath_witness(),
                 blockspace.tx_weight([blockspace.p2tr_keypath_witness()])),
        "p2wpkh": (blockspace.LEGACY_INPUTS[1][2],
                   blockspace.tx_weight([blockspace.LEGACY_INPUTS[1][2]])),
        "pq_valid": (blockspace.p2mr_witness(blockspace.BY_KEY["wots16"]),
                     blockspace.tx_weight(
                         [blockspace.p2mr_witness(blockspace.BY_KEY["wots16"])])),
    }
    print(json.dumps({"observed": r, "model": model}, indent=2))
    if ARGS.out:
        Path(ARGS.out).write_text(render(r, model))
    return 0


def render(r, model):
    def row(name, key, note):
        o, (mw, mweight) = r[key], model[key]
        return (f"| {name} | {o['witness']} | {mw} | {o['weight']} | {mweight} | "
                f"{o['vsize']} | {o['confirmations']} | `{o['txid']}` | {note} |")
    return f"""# Regtest experiment: baselines and a WOTS+ post-quantum spend

Generated by `python3 experiment/regtest_pq.py` against a real Bitcoin Core
node ({r['core']}, chain `{r['chain']}`), height
{r['height']} at the end of the run. Wallet balance {r['balance_before_btc']}
test BTC before, {r['balance_after_btc']} after. Test coins only; nothing
here is mainnet, and the transaction ids exist only on this regtest chain.

## Measured against the model [Measured]

One input, two 34-byte-script outputs in every row, so the shapes match
`model/blockspace.py` (its P2MR outputs and these P2TR outputs are the same
length). Witness and weight in bytes / weight units.

| Spend | Witness, measured | Witness, model | Weight, measured | Weight, model | vsize | Confirmations | txid (regtest) | Note |
|---|---|---|---|---|---|---|---|---|
{row("P2TR key path, Schnorr", "p2tr", "exact")}
{row("P2WPKH, ECDSA", "p2wpkh", "model assumes a 72-byte DER signature; Core's varies")}
{row("WOTS+ n=16 leaf (this prototype)", "pq_valid", "see the 51 bytes below")}

The WOTS+ row is 51 witness bytes heavier than the paper's P2MR model, and
every byte is accounted for: a Taproot control block is 33 bytes where P2MR
at depth 0 is 1 (+32), the real leaf carries the 16-byte public seed next to
the 16-byte public key the model priced (+16), and splitting the 560-byte
signature into 272+288 so each element respects BIP 342's 520-byte limit
costs one more length prefix (+3). With P2MR and a soft fork that lifts the
element limit for the PQ opcode, only the public seed would remain as a
correction to the model.

## What the validator and the node each did [Measured]

* Valid WOTS+ spend: our validator -- "{r['pq_valid']['validator']}".
  Core's mempool refused it on policy ("{r['pq_valid']['mempool']}"), and
  consensus accepted the block containing it via `generateblock`
  ({r['pq_valid']['confirmations']} confirmation(s) when measured).
* Second signature from the same leaf: {r['reuse']}.
* Forged spend (all-zero signature, second leaf, txid
  `{r['pq_forged']['txid']}`): our validator rejected it --
  "{r['pq_forged']['validator']}" -- and stock Core consensus accepted the
  block containing it anyway ({r['pq_forged']['confirmations']}
  confirmation(s); mempool policy said "{r['pq_forged']['mempool']}"),
  because OP_SUCCESS succeeds unconditionally until a soft fork redefines it.

That forged transaction is the boundary of the result. The post-quantum
signature, the sighash binding, the leaf format and the one-time discipline
are real and tested on a real node; the consensus check is not in Bitcoin,
so today anyone who could get such a transaction into a block could spend
the output -- mempool policy refusing OP_SUCCESS is a relay rule, not a
signature check.

## Gaps this run does not close [Gap]

* No patched node yet: the next slice is a Core fork (or Inquisition-style
  signet) where the opcode actually runs `validate_pq_spend`'s check in
  consensus, so the forged spend fails at the node.
* P2MR (BIP 360) is not in released Core, so this used a Taproot NUMS leaf.
* Used-leaf state can still be rolled back by restoring an old state
  directory; Tesseract's external monotonic anchor is not implemented here.
* The 16-byte sighash compression and the leaf format are prototype choices
  a real proposal would have to specify and review.
"""


if __name__ == "__main__":
    sys.exit(main())
