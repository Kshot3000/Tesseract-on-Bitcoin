#!/usr/bin/env python3
"""Coins that only a PACT can save, on patched Bitcoin Core nodes (regtest, test coins).

    python3 fork/regtest_pact.py --bin WORK/src/build/bin --stock STOCK/src/build/bin --out results/pact

Every old coin here has a public key that the chain has already shown, so a
quantum computer can sign for it. In this run the thief simply has the private
keys. Writes OUT.json and OUT.md; every figure in them comes from this run."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from regtest import DELAY, OPEN, PQ, PQ_ONLY, SUNSET, TRUE, Node, Run, follow, out, spend, spent  # noqa: E402 (before wallet, which adds l2/)
import pact as p  # noqa: E402
import wallet as w  # noqa: E402
from wallet import ForkTx, H, Key, address, chunks, csize, le, push  # noqa: E402

CUTOFF = 140
NET = "bitcoin-regtest"


# ---------------------------------------------------------------- calendar
def calendar(run, digests):
    """What an OpenTimestamps calendar does: a tree over everyone's hashes, its
    root in one transaction, and the way from each hash to the block header."""
    n = run.n
    nodes, paths = [], []
    for i, d in enumerate(digests):
        nonce = H(b"nonce %d" % i)[:16]
        nodes.append((H(d + nonce), [i]))
        paths.append(p.step(p.APPEND, nonce) + p.SHA256)

    def join(row, one, hashes=1):
        """One level of a tree. `one` holds (hash, who is below it)."""
        nxt = []
        for a, b in zip(row[::2], row[1::2]):
            for i in a[1]:
                one[i] += p.step(p.APPEND, b[0]) + p.SHA256 * hashes
            for i in b[1]:
                one[i] += p.step(p.PREPEND, a[0]) + p.SHA256 * hashes
            h = H(a[0] + b[0])
            nxt.append((H(h) if hashes == 2 else h, a[1] + b[1]))
        return nxt + (row[-1:] if len(row) % 2 else [])
    while len(nodes) > 1:
        nodes = join(nodes, paths)
    root = nodes[0][0]
    raw = n("createrawtransaction", [], [{"data": root.hex()}])
    raw = n("signrawtransactionwithwallet", n("fundrawtransaction", raw)["hex"])["hex"]
    txid = n("sendrawtransaction", raw)
    for _ in range(4):                                       # some other people's payments in the same block
        n("sendtoaddress", run.miner, "0.1")
    run.mine()
    bare = bytes.fromhex(n("decoderawtransaction", raw)["txid"])[::-1]
    stripped = strip(bytes.fromhex(raw))
    assert w.H(w.H(stripped)) == bare
    before, after = stripped.split(root)
    top = {0: p.step(p.PREPEND, before) + p.step(p.APPEND, after) + p.SHA256 * 2}
    block = n("getblock", n("getbestblockhash"))
    row = [(bytes.fromhex(t)[::-1], [0] if t == txid else []) for t in block["tx"]]
    while len(row) > 1:
        row = join(row + (row[-1:] and [(row[-1][0], [])] if len(row) % 2 else []), top, 2)
    assert row[0][0] == bytes.fromhex(block["merkleroot"])[::-1]
    return [p.write_ots(d, path + top[0], block["height"]) for d, path in zip(digests, paths)]


def strip(raw):
    """A signed transaction without its witness, as the block's tree has it."""
    tx = ForkTx([], [])
    i = 6

    def take(k):
        nonlocal i
        i += k
        return raw[i - k:i]

    def count():
        k = take(1)[0]
        return k if k < 253 else int.from_bytes(take({253: 2, 254: 4}[k]), "little")
    tx.version = int.from_bytes(raw[:4], "little")
    for _ in range(count()):
        t, k = take(32), int.from_bytes(take(4), "little")
        tx.sigs.append(take(count()))
        tx.vin.append((t, k, int.from_bytes(take(4), "little")))
    for _ in range(count()):
        amount = int.from_bytes(take(8), "little")
        tx.vout.append((amount, take(count())))
    tx.locktime = int.from_bytes(raw[-4:], "little")
    return tx.ser(False)


# ---------------------------------------------------------------- spending
def message(tx, i, coins, leaf, annex):
    """BIP 342's message with an annex, for hash type DEFAULT."""
    m = b"\x00\x00" + le(tx.version) + le(tx.locktime)
    m += H(b"".join(t + le(k) for t, k, _ in tx.vin)) + H(b"".join(le(a, 8) for a, _ in spent(coins)))
    m += H(b"".join(csize(len(s)) + s for _, s in spent(coins))) + H(b"".join(le(q) for _, _, q in tx.vin))
    m += H(b"".join(le(a, 8) + csize(len(s)) + s for a, s in tx.vout))
    m += b"\x03" + le(i) + H(csize(len(annex)) + annex)
    return w.tagged("TapSighash", m + w.tapleaf(leaf) + b"\x00" + b"\xff" * 4)


class Old:
    """An old address whose public key the chain has shown."""

    def __init__(self, name, keys, script, code=b""):
        self.name, self.keys, self.script, self.code, self.coins = name, keys, script, code, []

    def seal(self, label):
        """What the page in pact/ does with the owner's wallet: sign, hash, keep."""
        self.salt = H(b"salt " + label)
        text = p.message(NET, self.script, self.salt)
        k = self.keys[0]
        if self.code:
            self.kind, self.proof = p.SIMPLE, p.sign_multi(self.keys, self.script, text, self.code)
        elif self.script[0] == 0x51:
            self.kind, self.proof = p.SIMPLE, p.sign_taproot(k, self.script, text)
        elif self.script[0] == 0:
            self.kind, self.proof = p.SIMPLE, p.sign_simple(k, self.script, text)
        else:
            self.kind, self.proof = p.SIGNMESSAGE, p.signmessage(k, text, 27)
        return p.commitment(self.salt, self.proof)

    def keep(self, ots):
        self.file = json.loads(json.dumps(p.recovery(NET, self.script, self.salt, self.kind, self.proof, ots)))
        salt, self.annex = p.open_recovery(self.file)
        assert salt == self.salt


def scenario(run, nodes):
    n = run.n

    def key(label):
        return H(b"pact regtest " + label)
    satoshi, reused, tap, lost, slow = (key(x) for x in (b"2009", b"reused", b"taproot", b"no pact", b"too late"))
    multi = b"\x52" + push(w.public(key(b"m1"))) + push(w.public(key(b"m2"))) + b"\x52\xae"

    def p2wpkh(k):
        return b"\x00" + push(p.hash160(w.public(k)))
    old = [Old("P2PK, a coin from 2009", [satoshi], push(p.uncompressed(satoshi)) + b"\xac"),
           Old("P2WPKH, reused", [reused], p2wpkh(reused)),
           Old("P2TR", [tap], b"\x51" + push(w.public(tap)[1:])),
           Old("P2WSH 2-of-2, reused", [key(b"m1"), key(b"m2")], b"\x00" + push(H(multi)), multi)]
    without = Old("P2PK, no PACT", [lost], push(p.uncompressed(lost)) + b"\xac")
    late = Old("P2PK, PACT after the cutoff", [slow], push(p.uncompressed(slow)) + b"\xac")
    every = [*old, without, late]

    def sign_old(tx):
        """Curve signatures for every old input. The owner has the keys, and so has the thief."""
        prev, wifs = [], []
        for x in every:
            for t, k, amount, script in x.coins:
                if any((t, k) == v[:2] for v in tx.vin):
                    entry = {"txid": t[::-1].hex(), "vout": k, "scriptPubKey": script.hex(), "amount": f"{amount / 1e8:.8f}"}
                    prev.append(entry | ({"witnessScript": x.code.hex()} if x.code else {}))
                    wifs += [w.b58encode(b"\xef" + s + (b"" if x.script[-1] == 0xac else b"\x01")) for s in x.keys]
        raw = n("signrawtransactionwithkey", tx.ser(False).hex(), sorted(set(wifs)), prev)["hex"] if prev else None
        if not raw:
            return tx
        raw = bytes.fromhex(raw)
        if raw[4:6] != b"\x00\x01":                         # no witness: add empty ones, which adopt() expects
            raw = raw[:4] + b"\x00\x01" + raw[4:-4] + bytes(len(tx.vin)) + raw[-4:]
        return tx.adopt(raw)

    # Old coins. The first address has two, so that one can be left behind.
    outs = [(1_000_000, x.script) for x in every] + [(1_000_000, old[0].script)]
    bare = ForkTx([], [*outs, (400_000_000, OPEN)])
    raw = le(2) + b"\x00" + csize(len(bare.vout)) + b"".join(le(a, 8) + csize(len(s)) + s for a, s in bare.vout) + le(0)
    raw = n("signrawtransactionwithwallet", n("fundrawtransaction", raw.hex(), {"changePosition": len(bare.vout)}, False)["hex"])["hex"]
    funding = bytes.fromhex(n("sendrawtransaction", raw))[::-1]
    run.mine()
    for i, x in enumerate(every):
        x.coins.append((funding, i, *outs[i]))
    old[0].coins.append((funding, len(every), *outs[-1]))
    faucet = (funding, len(outs), *bare.vout[-1])
    # The reused addresses get used, so that the chain shows their keys.
    for x in (old[1], old[3]):
        tx = sign_old(spend(x.coins, [(990_000, x.script)]))
        n("sendrawtransaction", tx.ser().hex())
        run.mine()
        x.coins = [out(tx)]

    print("before the cutoff", flush=True)
    stamps = calendar(run, [x.seal(x.name.encode()) for x in old])
    stamped = run.height()
    assert stamped < CUTOFF
    for x, ots in zip(old, stamps):
        x.keep(ots)
    run.check(f"block {stamped} timestamps four PACTs with one 32-byte hash, and shows none of the addresses", True)
    print("after the cutoff", flush=True)
    run.mine_to(CUTOFF)
    late.keep(calendar(run, [late.seal(b"late")])[0])
    assert run.height() == CUTOFF

    print("stage 3", flush=True)
    run.mine_to(PQ_ONLY)
    run.mine_to(SUNSET)
    first = old[0]
    safe = address(w.single(Key("safe").public))
    owner, thief = Key("pact owner"), Key("pact thief")
    run.no("a 2009 coin with its curve signature alone", sign_old(spend(first.coins[:1], [(990_000, safe)])), "without a quantum-safe rescue")

    each = 100_000

    def promises(coin, entries, label):
        leaves = [w.promise(p.secret(x.salt), k.public) for x, k in entries]
        f = ForkTx([(*coin[:2], 0xFFFFFFFD)], [(each, address(s)) for s in leaves] + [(coin[2] - each * len(leaves) - 2000, OPEN)])
        f.wit[0] = [TRUE, w.CONTROL]
        run.ok(label, f)
        return [(out(f, i), s) for i, s in enumerate(leaves)], out(f, len(leaves))
    entries = [(x, owner) for x in old] + [(old[0], owner), (old[0], owner), (late, owner)]
    made, change = promises(faucet, entries, "seven promises in one transaction")
    promised = run.height()

    def rescue(openings, coins, fee, by=owner, to=safe, annex=None):
        """openings: (promise, old address)."""
        inputs = [m[0] for m, _ in openings] + coins
        tx = sign_old(spend(inputs, [(sum(c[2] for c in inputs) - fee, to)]))
        for i, ((_, leaf), x) in enumerate(openings):
            a = x.annex if annex is None else annex
            m = message(tx, i, inputs, leaf, a) if a else tx.message(i, spent(inputs), leaf)
            tx.wit[i] = [*chunks(by.sign(m)), p.secret(x.salt), b"", leaf, w.CONTROL] + ([a] if a else [])
        return tx
    one = [(made[0], first)]
    run.mine(DELAY - 2)
    good = rescue(one, first.coins[:1], 2500)
    run.no("rescue one block too early", good, "rescue-immature")
    run.mine()
    assert run.height() + 1 - promised == DELAY

    # What fails for anyone: no opening, a wrong one, or one that came too late.
    run.no("no opening", rescue(one, first.coins[:1], 2500, annex=b""), "rescue-pact")
    kind, script, proof = first.kind, first.script, first.proof
    height, path = p.read_ots(stamps[0])[1][0]
    run.no("opening that names another block", rescue(one, first.coins[:1], 2500, annex=p.annex(kind, script, proof, height - 1, path)), "rescue-pact")
    run.no("signature changed after the timestamp", rescue(one, first.coins[:1], 2500, annex=p.annex(kind, script, proof[:-1] + bytes([proof[-1] ^ 1]), height, path)), "rescue-pact")
    run.no("the opening of one address for another address", rescue(one, without.coins, 2500), "without a quantum-safe rescue")
    run.no("PACT that was timestamped after the cutoff", rescue([(made[6], late)], late.coins, 2500), "rescue-pact")

    # The owner's rescue is public now. What can a thief with every old key do with it?
    t = ForkTx(good.vin, [(good.vout[0][0], address(w.single(thief.public)))])
    t = sign_old(t)
    t.wit[0] = good.wit[0]
    run.no("thief rewrites the rescue and signs with the old key", t, "Invalid SHRINCS")
    copied, change = promises(change, [(first, thief)], "thief copies the salt into a promise of its own")
    run.no("thief opens the copied promise at once", rescue([(copied[0], first)], first.coins[:1], 2500, by=thief), "rescue-immature")
    run.ok("rescue of a 2009 coin with a PACT", good)
    run.ok("rescue of a reused address, a Taproot coin and a reused multisig, three PACTs at once",
           rescue([(made[i], old[i]) for i in (1, 2, 3)], [c for x in old[1:] for c in x.coins], 6000))
    run.mine(DELAY)
    run.no("thief opens the copied promise after the full wait", rescue([(copied[0], first)], first.coins[1:], 2500, by=thief), "rescue-seen")
    run.ok("owner's spare promise saves the 2009 coin left behind", rescue([(made[4], first)], first.coins[1:], 2500))

    print("chain", flush=True)
    follow(run, nodes)
    return {"stamped": stamped, "annex": {x.name: len(x.annex) for x in old}}


def markdown(r):
    m = ["# Rescue with a PACT, on patched Bitcoin Core nodes", "", "Written by `fork/regtest_pact.py`. Regtest, test coins only.", "",
         f"- Node: {r['node']} with `fork/0001-tesseract-fork.patch`.",
         f"- A PACT must be timestamped before block {CUTOFF}. Here that was block {r['stamped']}. Stage 1 from block {PQ}, "
         f"stage 2 from {PQ_ONLY}, stage 3 from {SUNSET}.",
         "- Every old coin in this run has a public key that the chain already shows. The thief has every old private key.",
         "- The timestamps are made by a stand-in for an OpenTimestamps calendar, in the same file format.",
         f"- {len(r['steps'])} transactions relayed and mined. {len(r['refused'])} attempts refused, each by the mempool and in a block.",
         f"- The run ended at block {r['height']:,}.", "", "| Transaction | Block | Weight (WU) | vB |", "|---|---|---|---|"]
    m += [f"| {x['label']} | {x['height']:,} | {x['weight']:,} | {x['vsize']:,} |" for x in r["steps"]]
    m += ["", "## Size of an opening", "", "| Old address | Bytes in the witness |", "|---|---|"]
    m += [f"| {k} | {v:,} |" for k, v in r["annex"].items()]
    m += ["", "## Refused", "", "| Attempt | Mempool | In a block |", "|---|---|---|"]
    m += [f"| {x['label']} | {x['mempool']} | {x['block']} |" for x in r["refused"]]
    m += ["", "## Checks on the chain", ""] + [f"- {x[0].upper()}{x[1:]}." for x in r["checks"]]
    return "\n".join(m) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--stock", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=28700)
    a = ap.parse_args()
    heights = [f"-testactivationheight={k}@{v}" for k, v in (("pactcutoff", CUTOFF), ("pq", PQ), ("pqonly", PQ_ONLY), ("ecsunset", SUNSET))]
    with tempfile.TemporaryDirectory() as folder:
        started = []

        def node(name, bindir, k, *args):
            (Path(folder) / name).mkdir()
            started.append(Node(bindir, a.bin, Path(folder) / name, a.port + 10 * k, *args))
            return started[-1]
        try:
            main_node, stock = node("new", a.bin, 0, *heights), node("stock", a.stock, 1)
            stock("addnode", f"127.0.0.1:{a.port + 1000}", "add")
            run = Run(main_node)
            more = scenario(run, {"stock": stock, "fresh": lambda: node("fresh", a.bin, 2, *heights, "-assumevalid=0")})
            r = {"node": main_node("getnetworkinfo")["subversion"].strip("/"), "height": run.height(), **more,
                 "steps": run.steps, "refused": run.refused, "checks": run.checks}
        finally:
            for x in started:
                x.proc.terminate()
                x.proc.wait()
    Path(a.out + ".json").write_text(json.dumps(r, indent=1) + "\n")
    Path(a.out + ".md").write_text(markdown(r))
    print(f"{len(r['steps'])} mined, {len(r['refused'])} refused, {len(r['checks'])} checks")


if __name__ == "__main__":
    main()
