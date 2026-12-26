#!/usr/bin/env python3
"""BIP 360 (P2MR) and BIP 347 (OP_CAT) in the patched node, before and after activation.

    python3 core-patch/test_p2mr_cat.py --bin /path/to/src/build/bin --out results/p2mr_cat

Three regtest nodes, one after the other: neither rule active, P2MR alone,
both. Each case spends a fresh coin and is offered to the mempool and to a
block producer (``generateblock``). Test coins only."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "l2"))
from chain import Refused  # noqa: E402
from regtest import ACTIVE, start  # noqa: E402
from script import push  # noqa: E402
from tx import Tx, spk, tapbranch, tapleaf  # noqa: E402

NEVER = 100_000
CAT, EQUAL, DROP, RETURN = b"\x7e", b"\x87", b"\x75", b"\x6a"
JOIN = CAT + push(b"abcd") + EQUAL
OK, NO = True, False


def cases():
    """name, leaf, witness items, control block, then the expected answers:
    (mempool, block) with nothing active, with P2MR alone, with both."""
    one = b"\xc1"
    side = tapleaf(RETURN)
    yield "right answer: ab, cd", JOIN, [b"ab", b"cd"], one, (NO, OK), (NO, OK), (OK, OK)
    yield "wrong answer: ab, ce", JOIN, [b"ab", b"ce"], one, (NO, OK), (NO, OK), (NO, NO)
    yield "one item only", JOIN, [b"abcd"], one, (NO, OK), (NO, OK), (NO, NO)
    yield "joined item of 520 bytes", CAT + DROP + b"\x51", [bytes(260)] * 2, one, (NO, OK), (NO, OK), (OK, OK)
    yield "joined item of 521 bytes", CAT + DROP + b"\x51", [bytes(260), bytes(261)], one, (NO, OK), (NO, OK), (NO, NO)
    yield "no OP_CAT, true", b"\x51", [], one, (NO, OK), (OK, OK), (OK, OK)
    yield "no OP_CAT, false", b"\x00", [], one, (NO, OK), (NO, NO), (NO, NO)
    yield "two leaves", (JOIN, side), [b"ab", b"cd"], one + side, (NO, OK), (NO, OK), (OK, OK)
    yield "wrong sibling", (JOIN, side), [b"ab", b"cd"], one + bytes(32), (NO, OK), (NO, NO), (NO, NO)
    yield "control byte 0xc0", JOIN, [b"ab", b"cd"], b"\xc0", (NO, OK), (NO, NO), (NO, NO)
    yield "control block of 34 bytes", JOIN, [b"ab", b"cd"], bytes(34), (NO, OK), (NO, NO), (NO, NO)
    yield "a lone 64-byte signature (key path)", None, [bytes(64)], None, (NO, OK), (NO, NO), (NO, NO)
    yield "empty witness", None, [], None, (NO, OK), (NO, NO), (NO, NO)


def attempt(gate, tx):
    try:
        gate(tx)
        return True, "accepted"
    except Refused as e:
        return False, str(e)


def one_node(bindir, port, stage, p2mr, cat):
    out = []
    with tempfile.TemporaryDirectory() as folder:
        node, proc = start(folder, bindir, port, p2mr, cat)
        try:
            node.setup()
            for name, leaf, items, control, *want in cases():
                script, side = leaf if isinstance(leaf, tuple) else (leaf or JOIN, None)
                program = tapleaf(script)
                if side:
                    program = tapbranch(program, side)
                txid, n = node.fund(program, 100_000)
                tx = Tx([(txid, n, 0xFFFFFFFD)], [(90_000, spk(program))])
                tx.wit[0] = items + ([script, control] if control is not None else [])
                got = [attempt(g, tx) for g in (node.test, node.force)]
                out.append({"case": name, "mempool": got[0][1], "block": got[1][1],
                            "as_expected": (got[0][0], got[1][0]) == want[stage]})
        finally:
            proc.terminate()
            proc.wait(60)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=18575)
    a = ap.parse_args()
    stages = [("Neither active: stock rules", NEVER, NEVER), ("BIP 360 alone", ACTIVE, NEVER),
              ("BIP 360 and BIP 347", ACTIVE, ACTIVE)]
    r = {title: one_node(a.bin, a.port, i, p, c) for i, (title, p, c) in enumerate(stages)}
    m = ["# P2MR and OP_CAT in the patched node", "",
         "Written by `core-patch/test_p2mr_cat.py`. Regtest, test coins only. Before activation anyone can take a "
         "P2MR coin with the help of a miner, as with every unknown witness version.", ""]
    for title, rows in r.items():
        m += [f"## {title}", "", "| Spend | Mempool | In a block | As expected |", "|---|---|---|---|"]
        m += [f"| {x['case']} | {x['mempool']} | {x['block']} | {'yes' if x['as_expected'] else 'NO'} |" for x in rows]
        m.append("")
    Path(a.out + ".md").write_text("\n".join(m))
    Path(a.out + ".json").write_text(json.dumps(r, indent=1) + "\n")
    bad = [x["case"] for rows in r.values() for x in rows if not x["as_expected"]]
    total = sum(map(len, r.values()))
    print(f"{total - len(bad)} of {total} as expected", *bad, sep="\n")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
