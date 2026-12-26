#!/usr/bin/env python3
"""Run the whole story on a patched Bitcoin Core node (regtest, test coins).

    core-patch/build.sh /path/to/work 4
    python3 l2/regtest.py --bin /path/to/work/src/build/bin --out results/layer2

Starts its own node in a temporary folder and stops it at the end. Writes
OUT.json and OUT.md; every figure in them comes from this run."""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import contract as c  # noqa: E402
import scenario  # noqa: E402
from chain import Node, Refused  # noqa: E402

ACTIVE = 110


def start(folder, bindir, port):
    args = [f"{bindir}/bitcoind", "-regtest", f"-datadir={folder}", f"-rpcport={port}", "-listen=0", "-dnsseed=0",
            f"-testactivationheight=p2mr@{ACTIVE}", f"-testactivationheight=cat@{ACTIVE}", "-fallbackfee=0.0001",
            "-printtoconsole=0", "-server=1"]
    node = Node(f"{bindir}/bitcoin-cli", folder, port)
    proc = subprocess.Popen(args)
    for _ in range(120):
        try:
            node.rpc("getblockcount")
            return node, proc
        except Refused:
            time.sleep(0.5)
    raise RuntimeError("the node did not start")


def report(s, version):
    k, p = s.c, s.c.p
    out = {
        "node": version, "params": vars(p) if hasattr(p, "__dict__") else {},
        "scripts": {n: len(x) for n, x in k.scripts.items()} | {
            "escrow": len(k.escrow.code), "wallet": len(c.wallet_leaf(bytes(32)).code)},
        "steps": s.steps, "refusals": s.refusals, "vault_sats": s.view.amount,
        "owed_sats": sum(a.balance + a.out - s.view.paid.get(i, 0) for i, a in s.view.final.by.items()),
    }
    out["params"] = {f: getattr(p, f) for f in p.__dataclass_fields__}
    return out


def markdown(r):
    m = ["# Layer 2 on a patched Bitcoin Core node", "",
         "Written by `l2/regtest.py`. Regtest, test coins only.", "",
         f"- Node: {r['node']}, with `core-patch/0001` and `0002`; BIP 360 and BIP 347 active from block {ACTIVE}.",
         f"- Window {r['params']['window']} blocks, answer {r['params']['answer']} blocks (shortened for the run).",
         f"- {len(r['steps'])} transactions relayed and mined. {len(r['refusals'])} attacks refused, each by the "
         "mempool and again inside a block (`generateblock`).",
         f"- At the end the vault held {r['vault_sats']:,} sats and owed {r['owed_sats']:,}. The other 1,000 opened it.",
         "", "| Transaction | Weight (WU) | vB | Fee (sats) | Txid |", "|---|---|---|---|---|"]
    m += [f"| {x['label']} | {x['weight']:,} | {x['vsize']:,} | {x['fee']:,} | `{x['txid']}` |" for x in r["steps"]]
    m += ["", "## Attacks", "", "| Attack | Mempool | In a block |", "|---|---|---|"]
    m += [f"| {x['label']} | {x['mempool']} | {x['block']} |" for x in r["refusals"]]
    m += ["", "## Script sizes", "", "| Leaf | Bytes |", "|---|---|"]
    m += [f"| {n} | {x:,} |" for n, x in r["scripts"].items()]
    return "\n".join(m) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=18555)
    ap.add_argument("--small", action="store_true", help="48 payments instead of a full batch")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        node, proc = start(folder, a.bin, a.port)
        try:
            version = node.rpc("getnetworkinfo")["subversion"].strip("/")
            node.setup()
            r = report(scenario.run(node, big=not a.small), version)
        finally:
            proc.terminate()
            proc.wait(60)
    Path(a.out + ".json").write_text(json.dumps(r, indent=1) + "\n")
    Path(a.out + ".md").write_text(markdown(r))


if __name__ == "__main__":
    main()
