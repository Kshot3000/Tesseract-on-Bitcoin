#!/usr/bin/env python3
"""The paper's layer 2 tables and figures, from the run on the patched node.

Reads results/layer2.json (written by l2/regtest.py) and compares it with the
payment sizes in blockspace.py.

    python3 model/layer2.py
"""
import json
from pathlib import Path

import blockspace as bs

RUN = Path(__file__).resolve().parent.parent / "results/layer2.json"
RELAY_VB = 101_000      # DEFAULT_CLUSTER_SIZE_LIMIT_KVB in Core 32.1: unconfirmed transactions that hang together
RIVALS = ["P2TR key path, Schnorr (today)", "P2MR leaf, WOTS+ n=16 (Tesseract parameters)", "P2MR leaf, FN-DSA-512 (Falcon)",
          "P2MR leaf, ML-DSA-44", "P2MR leaf, SLH-DSA-SHA2-128s"]
STEPS = [   # label in the run, name in the paper, who sends it
    ("Create the vault", "Create the vault", "Anyone, once"),
    ("Deposit, account 12", "Deposit and open an account", "The user"),
    ("Batch: 5,376 payments", "Post a full batch: 5,376 payments", "The operator, or anyone"),
    ("Batch posted by a user, with their own withdrawal", "Post the smallest batch: up to 48 payments", "Anyone"),
    ("Finalise a batch", "Make a batch final", "Anyone"),
    ("Pay the withdrawal", "Pay out a withdrawal", "Anyone, to the user's address"),
    ("Demand a signature", "Demand a signature", "Anyone in doubt"),
    ("Answer with the signature", "Show the signature", "Whoever has it"),
    ("No answer: drop the batch", "Drop a batch after no answer", "Anyone"),
    ("Prove the fraud", "Prove a false balance, 12 payments run again", "Anyone"),
    ("Collect half its bond", "Collect half the bond", "Anyone"),
    ("Its author gets the bond back", "Refund the bond of an innocent batch", "Anyone, to its author"),
]


def run():
    return json.loads(RUN.read_text())


def _batch(r):
    return next(s for s in r["steps"] if s["label"] == "Batch: 5,376 payments")


def payment_vb():
    """vB of a payment with one input and two outputs, by scheme."""
    return {x["name"]: x["vb"] for x in rivals()}


def rivals():
    rows = [line.strip("| ").split(" | ") for line in bs.TABLES["spends"]().splitlines()[2:]]
    return [{"name": c[0], "vb": float(c[3].replace(",", ""))} for c in rows if c[0] in RIVALS]


def table_space():
    b = _batch(run())
    each = b["weight"] / 4 / 5376
    out = ["| How the payment is made | vB per payment | Payments in the space of that one batch | Space against the layer 2 |",
           "|---|---|---|---|", f"| Layer 2, full batch, measured | {each:.2f} | 5,376 | ×1 |"]
    for x in sorted(rivals(), key=lambda x: x["vb"]):
        out.append(f"| {x['name']} | {x['vb']:,.2f} | {int(b['vsize'] // x['vb']):,} | ×{x['vb'] / each:,.0f} |")
    return "\n".join(out)


def table_steps():
    steps = {}
    for s in run()["steps"]:
        steps[s["label"]] = max(steps.get(s["label"], (0, 0)), (s["weight"], s["vsize"]))
    out = ["| Transaction | Who can send it | Weight (WU) | Size (vB) |", "|---|---|---|---|"]
    out += [f"| {name} | {who} | {steps[k][0]:,} | {steps[k][1]:,} |" for k, name, who in STEPS]
    return "\n".join(out)


def table_scripts():
    s = run()["scripts"]
    names = {"commit448": "Post a batch, up to 5,376 records", "commit64": "Post a batch, up to 768 records",
             "commit4": "Post a batch, up to 48 records", "deposit": "Deposit", "finalize": "Make a batch final",
             "fraud": "Prove a false batch", "demand": "Demand a signature", "answer": "Show the signature",
             "timeout": "Drop a batch after no answer", "claim": "Pay out a withdrawal",
             "touch": "Change nothing (lets a bond look at the vault)", "escrow": "Bonds and stakes",
             "wallet": "An ordinary coin behind a one-time key"}
    return "\n".join(["| Script | Bytes |", "|---|---|"] + [f"| {names[k]} | {s[k]:,} |" for k in names])


def table_refused():
    out, fields = [], []
    for x in run()["refusals"]:
        if x["label"].startswith("rewrite the state"):
            fields.append(x)
        else:
            out.append(x["label"][0].upper() + x["label"][1:])
    half = [f"Rewrite the vault's state (one try for each of its {len(fields)} fields)"] + out
    rows = [half[i:i + 2] + [""] * (2 - len(half[i:i + 2])) for i in range(0, len(half), 2)]
    return "\n".join(["| Tried | Tried |", "|---|---|"] + [f"| {a} | {b} |" for a, b in rows])


TABLES = {"l2_space": table_space, "l2_steps": table_steps, "l2_scripts": table_scripts, "l2_refused": table_refused}


def figures():
    r, b = run(), _batch(run())
    each, block = b["weight"] / 4 / 5376, 4_000_000 // b["weight"]
    size = {s["label"]: s["vsize"] for s in r["steps"]}
    vb = payment_vb()
    relay = RELAY_VB // b["vsize"]
    return {
        "l2_steps": str(len(r["steps"])), "l2_refused": str(len(r["refusals"])),
        "l2_batch_vb": f"{b['vsize']:,}", "l2_vb_each": f"{each:.1f}",
        "l2_vs_today": f"{vb[RIVALS[0]] / each:.0f}", "l2_vs_wots": f"{vb[RIVALS[1]] / each:.0f}",
        "l2_vs_mldsa": f"{vb[RIVALS[3]] / each:.0f}", "l2_vs_slh": f"{vb[RIVALS[4]] / each:.0f}",
        "l2_batches_block": str(block), "l2_pay_block": f"{block * 5376:,}", "l2_pay_s": f"{block * 5376 / 600:.0f}",
        "l2_relay_batches": str(relay), "l2_relay_pay": f"{relay * 5376:,}", "l2_relay_s": f"{relay * 5376 / 600:.0f}",
        "l2_fraud_vb": f"{size['Prove the fraud']:,}", "l2_answer_vb": f"{size['Answer with the signature']:,}",
        "l2_deposit_vb": f"{size['Deposit, account 12']:,}", "l2_claim_vb": f"{size['Pay the withdrawal']:,}",
        "l2_vault": f"{r['vault_sats']:,}", "l2_owed": f"{r['owed_sats']:,}",
        "l2_fraud_script": f"{r['scripts']['fraud']:,}",
    }


if __name__ == "__main__":
    for name, fn in TABLES.items():
        print(f"## {name}\n\n{fn()}\n")
    for k, v in figures().items():
        print(k, v)
