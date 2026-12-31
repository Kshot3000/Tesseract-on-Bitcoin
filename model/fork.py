#!/usr/bin/env python3
"""The paper's fork tables and figures, from the runs on the patched nodes.

Reads results/fork.json (fork/regtest.py) and results/fork_bench.json
(fork/bench.py), and compares them with the payment sizes in blockspace.py.

    python3 model/fork.py
"""
import json
from pathlib import Path

import blockspace as bs

RESULTS = Path(__file__).resolve().parent.parent / "results"
KEY, FIRST, FALLBACK = 48, 548, 5777             # BIP 363
CHUNK = 520
PAYMENTS = [   # label in the run, name in the paper
    ("everyday payment, first signature", "Everyday payment, first signature of a key"),
    ("everyday payment, second signature of the key", "Everyday payment, second signature of that key"),
    ("fallback payment, no memory needed", "Payment with the fallback signature"),
    ("curve and SHRINCS together", "Payment signed with both, curve and SHRINCS"),
    ("2-of-3", "Payment from a shared address, two of three sign"),
    ("old coin moved to a new address in time", "Moving an old coin to a new address (one output)"),
    ("rescue of a reused address with the seed's parent key", "Rescue of one reused address (one output)"),
    ("rescue of a Taproot coin with the seed's parent key", "Rescue of one Taproot coin (one output)"),
    ("rescue of P2PKH, P2SH-P2WPKH, P2WPKH and P2WSH 2-of-2", "Rescue of four old coins at once (one output)"),
]


def run():
    return json.loads((RESULTS / "fork.json").read_text())


def pact():
    return json.loads((RESULTS / "pact.json").read_text())


def bench():
    return json.loads((RESULTS / "fork_bench.json").read_text())


def step(label):
    return next(s for s in run()["steps"] if s["label"] == label)


def witness(signature):
    """The witness of a one-key P2MR spend, from the format alone."""
    blob = 1 + signature
    pieces = [min(CHUNK, blob - i) for i in range(0, blob, CHUNK)]
    leaf = 1 + KEY + 1
    return bs.compact_size(len(pieces) + 2) + sum(bs.item(n) for n in pieces) + bs.item(leaf) + bs.item(1)


def weight(signature):
    return bs.tx_weight([witness(signature)])


def table_choice():
    today = bs.tx_weight([bs.p2tr_keypath_witness()])
    rows = [("Schnorr, today", "Elliptic curves", 32, 64, today, "No"),
            ("**SHRINCS, everyday**", "SHA-256", KEY, FIRST, weight(FIRST), "Yes"),
            ("**SHRINCS, fallback**", "SHA-256", KEY, FALLBACK, weight(FALLBACK), "No")]
    for key, rests in (("fndsa512", "NTRU lattices, SHAKE"), ("mldsa44", "Module lattices, SHAKE"), ("slh128s", "SHA-256")):
        s = bs.BY_KEY[key]
        rows.append((s.name, rests, s.pk, s.sig, bs.tx_weight([bs.p2mr_witness(s)]), "No"))
    out = ["| Signature | Rests on | Key (B) | Signature (B) | Payment (vB) | Against today | Payments per block | Needs memory |",
           "|---|---|---|---|---|---|---|---|"]
    for name, rests, pk, sig, w, memory in rows:
        out.append(f"| {name} | {rests} | {pk:,} | {sig:,} | {-(-w // 4):,} | ×{w / today:.1f} | {bs.per_block(w):,} | {memory} |")
    return "\n".join(out)


def table_payments():
    out = ["| Transaction | Weight (WU) | Size (vB) |", "|---|---|---|"]
    out += [f"| {name} | {step(k)['weight']:,} | {step(k)['vsize']:,} |" for k, name in PAYMENTS]
    return "\n".join(out)


def table_attacks():
    out = ["| Attempt | Why the node refused it |", "|---|---|"]
    for x in run()["refused"]:
        why = x["block"].replace("Script evaluated without error but finished with a false/empty top stack element", "The script ended with false")
        out.append(f"| {x['label'][0].upper()}{x['label'][1:]} | {why} |")
    return "\n".join(out)


def table_time():
    b = bench()
    limit = bs.MAX_BLOCK_WEIGHT
    rows = [("Schnorr, today", b["schnorr"], limit // 50, "the most BIP 342's budget allows"),
            ("SHRINCS, first signature of a key", b["first"], limit // (1 + FIRST), "one byte of block for each byte signed"),
            ("SHRINCS, 41st signature of a key", b["depth_40"], limit // (1 + 1175), "the same"),
            ("SHRINCS, fallback", b["fallback"], limit // (1 + FALLBACK), "the same")]
    out = ["| Signature | One check (µs) | Checks in the worst block | That block (s, one core) | Bound |", "|---|---|---|---|---|"]
    out += [f"| {n} | {t:.0f} | {c:,} | {t * c / 1e6:.2f} | {why} |" for n, t, c, why in rows]
    return "\n".join(out)


TABLES = {"fork_choice": table_choice, "fork_payments": table_payments, "fork_attacks": table_attacks, "fork_time": table_time}


def figures():
    r, b = run(), bench()
    today = bs.tx_weight([bs.p2tr_keypath_witness()])
    first, fallback = step(PAYMENTS[0][0]), step(PAYMENTS[2][0])
    mldsa = bs.BY_KEY["mldsa44"]
    rescue = step("rescue of P2PKH, P2SH-P2WPKH, P2WPKH and P2WSH 2-of-2")
    old = next(s for s in pact()["steps"] if s["label"] == "rescue of a 2009 coin with a PACT")
    return {
        "f_pact_refused": str(len(pact()["refused"])), "f_pact_vb": f"{old['vsize']:,}",
        "f_pact_annex": f"{max(pact()['annex'].values()):,}",
        "f_steps": str(len(r["steps"])), "f_refused": str(len(r["refused"])), "f_height": f"{r['height']:,}",
        "f_first_vb": f"{first['vsize']:,}", "f_fallback_vb": f"{fallback['vsize']:,}",
        "f_multi_vb": f"{step('2-of-3')['vsize']:,}", "f_rescue4_vb": f"{rescue['vsize']:,}",
        "f_first_ratio": f"{first['weight'] / today:.1f}", "f_fallback_ratio": f"{fallback['weight'] / today:.1f}",
        "f_per_block": f"{bs.per_block(first['weight']):,}",
        "f_keysig": f"{KEY + FIRST:,}", "f_mldsa_keysig": f"{mldsa.pk + mldsa.sig:,}",
        "f_smaller": f"{(mldsa.pk + mldsa.sig) / (KEY + FIRST):.1f}",
        "f_extra_vb": f"{fallback['vsize'] - first['vsize']:,}",
        "f_first_us": f"{b['first']:.0f}", "f_fallback_us": f"{b['fallback']:.0f}", "f_schnorr_us": f"{b['schnorr']:.0f}",
    }


if __name__ == "__main__":
    for name, table in TABLES.items():
        print(f"## {name}\n\n{table()}\n")
    for k, v in figures().items():
        print(k, v)
