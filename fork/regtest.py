#!/usr/bin/env python3
"""The whole fork on patched Bitcoin Core nodes: payments, attacks, and old coins (regtest, test coins).

    fork/build.sh /path/to/work
    python3 fork/regtest.py --bin WORK/src/build/bin --stock STOCK/src/build/bin --out results/fork

Three nodes: an upgraded one, an unmodified Core 32.1 beside it, and at the end
a new upgraded one that checks the whole chain from the first block. Every
refused transaction is offered to the mempool and to a block (generateblock).
Writes OUT.json and OUT.md; every figure in them comes from this run."""
import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wallet as w  # noqa: E402
from wallet import HARD, ForkTx, H, Key, address, chunks  # noqa: E402

PQ, PQ_ONLY, SUNSET, DELAY = 130, 150, 170, 1008
TRUE = b"\x51"
OPEN = address(TRUE)                       # a coin anyone can spend: mining rewards and change in this test


class Refused(Exception):
    pass


class Node:
    def __init__(self, bindir, cli, folder, port, *args):
        self.cli = [f"{cli}/bitcoin-cli", "-regtest", f"-datadir={folder}", f"-rpcport={port}"]
        self.cmd = [f"{bindir}/bitcoind", "-regtest", f"-datadir={folder}", f"-rpcport={port}", f"-port={port + 1000}",
                    "-listen=1", "-bind=127.0.0.1", "-dnsseed=0", "-fallbackfee=0.0001", "-printtoconsole=0", *args]
        self.port = port
        self.start()

    def start(self):
        self.proc = subprocess.Popen(self.cmd)
        for _ in range(200):
            try:
                self("getblockcount")
                return
            except Refused:
                time.sleep(0.1)
        raise RuntimeError("the node did not start")

    def stop(self):
        self("stop")
        self.proc.wait()

    def __call__(self, method, *args):
        lines = [a if isinstance(a, str) else json.dumps(a) for a in args]
        r = subprocess.run([*self.cli, "-stdin", method], input="\n".join(lines), capture_output=True, text=True)
        if r.returncode:
            raise Refused((r.stderr or r.stdout).strip().splitlines()[-1])
        try:
            return json.loads(r.stdout)
        except ValueError:
            return r.stdout.strip()


def short(reason):
    """Core's reason without transaction ids, which differ every run."""
    m = re.search(r"flag-failed \((.*)\), input", reason)
    if m:
        return m[1]
    m = re.search(r"bad-txns-[a-z-]+|non-BIP68-final", reason)
    return m[0] if m else re.sub(r" ?[0-9a-f]{64}", "", reason)


class Run:
    def __init__(self, node):
        self.n, self.steps, self.refused, self.checks = node, [], [], []
        node("createwallet", "old")
        self.miner = node("getnewaddress", "", "bech32")
        node("generatetoaddress", 110, self.miner)
        self.open_address = node("decodescript", OPEN.hex())["address"]

    # -------------------------------------------------------------- chain
    def height(self):
        return self.n("getblockcount")

    def reward_to(self):
        return self.open_address if self.height() + 1 >= PQ_ONLY else self.miner

    def mine(self, count=1):
        for _ in range(count if self.height() + count >= PQ_ONLY > self.height() + 1 else 0):
            self.n("generatetoaddress", 1, self.reward_to())
            count -= 1
        if count:
            self.n("generatetoaddress", count, self.reward_to())

    def mine_to(self, height):
        """Until the next block has this height."""
        self.mine(height - 1 - self.height())

    def fund_old(self, script, amount=1_000_000):
        """Pay a script from the old wallet, before stage 2."""
        address_ = self.n("decodescript", script.hex()).get("address")
        txid = self.n("sendtoaddress", address_, f"{amount / 1e8:.8f}")
        self.mine()
        vout = self.n("getrawtransaction", txid, True, self.n("getbestblockhash"))["vout"]
        k = next(o["n"] for o in vout if o["scriptPubKey"]["hex"] == script.hex())
        self.keep(txid, k)
        return bytes.fromhex(txid)[::-1], k, amount, script

    def keep(self, txid, k):
        """Stop the old wallet from spending this coin by itself."""
        self.n("lockunspent", False, [{"txid": txid, "vout": k}])

    # ------------------------------------------------------------- record
    def ok(self, label, tx):
        raw = tx.ser().hex()
        t = self.n("testmempoolaccept", [raw])[0]
        if not t["allowed"]:
            raise SystemExit(f"FAIL {label}: {t.get('reject-details') or t['reject-reason']}")
        self.n("sendrawtransaction", raw)
        self.mine()
        assert self.n("getrawmempool") == [], label
        self.steps.append({"label": label, "height": self.height(), "weight": tx.weight(), "vsize": t["vsize"],
                           "witness": [tx.witness_size(i) for i in range(len(tx.vin))]})
        print(f"  ok      {label}: {t['vsize']} vB", flush=True)
        return tx

    def no(self, label, tx, *want):
        raw = tx.ser().hex()
        t = self.n("testmempoolaccept", [raw])[0]
        pool = "ACCEPTED" if t["allowed"] else short(t.get("reject-details") or t["reject-reason"])
        try:
            self.n("generateblock", self.reward_to(), [raw], False)
            block = "ACCEPTED"
        except Refused as e:
            block = short(str(e))
        if "ACCEPTED" in (pool, block) or not any(x in block for x in want) or not any(x in pool for x in want):
            raise SystemExit(f"FAIL {label}: mempool {pool!r}, block {block!r}, expected {want}")
        self.refused.append({"label": label, "height": self.height() + 1, "mempool": pool, "block": block})
        print(f"  refused {label}: {block}", flush=True)

    def check(self, label, good):
        if not good:
            raise SystemExit(f"FAIL {label}")
        self.checks.append(label)
        print(f"  check   {label}", flush=True)


# --------------------------------------------------------------- spending
def out(tx, k=0):
    return tx.txid(), k, *tx.vout[k]


def spend(coins, outputs):
    return ForkTx([(t, n, 0xFFFFFFFD) for t, n, _, _ in coins], outputs)


def spent(coins):
    return [(a, s) for _, _, a, s in coins]


def pay(coins, scripts, sign, fee):
    total = sum(c[2] for c in coins)
    share = (total - fee) // len(scripts)
    tx = spend(coins, [(share, s) for s in scripts])
    sign(tx)
    return tx


def shrincs_input(tx, i, coins, leaf, key, *, extra=(), fallback=False, hash_type=0):
    sig = key.sign(tx.message(i, spent(coins), leaf, hash_type), fallback)
    tx.wit[i] = [*chunks(sig, hash_type), *extra, leaf, w.CONTROL]


def scenario(run, nodes):
    n = run.n
    curve = 7
    curve_key = w._mul(curve, (w.GX, w.GY))[0].to_bytes(32, "big")
    alice, bob, carol = Key("alice"), Key("bob"), Key("carol")
    A, B, C = (w.single(k.public) for k in (alice, bob, carol))
    multi, both = w.two_of_three(alice.public, bob.public, carol.public), w.hybrid(curve_key, carol.public)
    twice = b"\x6e" + A + b"\x69" + A              # OP_2DUP, check, OP_VERIFY, check the same signature again

    # Old coins, made while everything is still allowed.
    xprv = next(d["desc"] for d in n("listdescriptors", True)["descriptors"] if d["desc"].startswith("wpkh(") and not d["internal"])
    master = w.Extended.parse(re.search(r"tprv\w+", xprv)[0])
    old = {}
    for name, kind, purpose, tap in (("P2PKH", "legacy", 44, 0), ("P2SH-P2WPKH", "p2sh-segwit", 49, 0), ("P2WPKH", "bech32", 84, 0),
                                     ("P2TR", "bech32m", 86, 1), ("P2WPKH, reused", "bech32", 84, 0), ("P2WPKH, left behind", "bech32", 84, 0),
                                     ("P2WPKH, reused, no seed proof", "bech32", 84, 0)):
        info = n("getaddressinfo", n("getnewaddress", "", kind))
        index = int(info["hdkeypath"].split("/")[-1])
        parent = master.path(purpose | HARD, 1 | HARD)
        key = parent.path(HARD, 0, index)
        old[name] = {"script": bytes.fromhex(info["scriptPubKey"]), "address": info["address"], "key": key, "parent": parent,
                     "pub": w.public(key.key), "hint": w.path_hint(0, [0, index], tap)}
        if purpose != 86:
            assert info.get("pubkey", old[name]["pub"].hex()) == old[name]["pub"].hex(), name
    cosigners = [w.Extended(H(b"cosigner %d" % i), bytes(32)) for i in (1, 2)]
    ms = b"\x52" + b"".join(b"\x21" + w.public(x.key) for x in cosigners) + b"\x52\xae"
    old["P2WSH 2-of-2"] = {"script": b"\x00\x20" + H(ms), "ms": ms}
    for name, o in old.items():
        o["coin"] = run.fund_old(o["script"])
    # Two addresses get used once, so that the chain shows their keys.
    for name in ("P2WPKH, reused", "P2WPKH, reused, no seed proof"):
        o = old[name]
        tx = ForkTx([(*o["coin"][:2], 0xFFFFFFFD)], [(990_000, o["script"])])
        raw = n("signrawtransactionwithwallet", tx.ser(False).hex())["hex"]
        n("sendrawtransaction", raw)
        run.mine()
        o["coin"] = (tx.txid(), 0, 990_000, o["script"])
        run.keep(tx.txid()[::-1].hex(), 0)

    def sign_old(tx):
        """The elliptic curve signatures, for every old input the wallet or the cosigners know."""
        raw = tx.ser(False).hex()
        raw = n("signrawtransactionwithwallet", raw)["hex"]
        prev = [{"txid": t[::-1].hex(), "vout": k, "scriptPubKey": old["P2WSH 2-of-2"]["script"].hex(), "witnessScript": ms.hex(),
                 "amount": 0.01} for t, k, _ in tx.vin if (t, k) == old["P2WSH 2-of-2"]["coin"][:2]]
        if prev:
            raw = n("signrawtransactionwithkey", raw, [x.wif() for x in cosigners], prev)["hex"]
        return tx.adopt(bytes.fromhex(raw))

    faucet = run.fund_old(OPEN, 400_000_000)

    print("stage 1", flush=True)
    a1, a2, a3 = (run.fund_old(address(A)) for _ in range(3))
    m1, h1, t1 = run.fund_old(address(multi)), run.fund_old(address(both)), run.fund_old(address(twice))
    assert run.height() < PQ - 1, "too many blocks before stage 1"
    run.mine_to(PQ)

    def simple(coin, leaf, key, scripts, fee, **kw):
        return pay([coin], scripts, lambda tx: shrincs_input(tx, 0, [coin], leaf, key, **kw), fee)

    P = [address(B), address(C)]
    good = simple(a1, A, alice, P, 600)
    # ---- attacks on an ordinary payment
    bad = simple(a1, A, bob, P, 600)
    run.no("signed with another SHRINCS key", bad, "Invalid SHRINCS")
    t = ForkTx(good.vin, [(good.vout[0][0], OPEN), good.vout[1]])
    t.wit = good.wit
    run.no("payment sent to someone else after signing", t, "Invalid SHRINCS")
    t = ForkTx([(a2[0], a2[1], 0xFFFFFFFD)], good.vout)
    t.wit = good.wit
    run.no("signature copied to another coin of the same key", t, "Invalid SHRINCS")

    def altered(change):
        t = ForkTx(good.vin, good.vout)
        t.wit = [list(good.wit[0])]
        change(t.wit[0])
        return t

    def flip(items):
        items[0] = items[0][:-1] + bytes([items[0][-1] ^ 1])

    def recut(items):
        blob = items[1] + items[0]
        items[0:2] = [blob[500:], blob[:500]]

    def other_type(items):
        items[1] = b"\x05" + items[1][1:]
    run.no("one bit of the signature changed", altered(flip), "Invalid SHRINCS")
    run.no("signature cut into other pieces", altered(recut), "Malformed SHRINCS")
    run.no("a piece missing", altered(lambda i: i.pop(0)), "Operation not valid")
    run.no("a piece too many", altered(lambda i: i.insert(0, b"\x01")), "Stack size must be exactly one", "stack")
    run.no("undefined hash type", altered(other_type), "Invalid SHRINCS")
    run.no("no signature", altered(lambda i: i.__setitem__(slice(0, 2), [b""])), "false/empty")
    # ---- payments
    run.ok("everyday payment, first signature", good)
    run.ok("everyday payment, second signature of the key", simple(a2, A, alice, P, 600))
    run.ok("signature that names hash type ALL", simple(a3, A, alice, P, 700, hash_type=w.ALL))
    c = out(good)
    run.ok("fallback payment, no memory needed", simple(c, B, bob, P, 3400, fallback=True))

    def sign_multi(who):
        def sign(tx):
            wit = []
            for key in (alice, bob, carol):                    # alice's pieces end up on top
                part = chunks(key.sign(tx.message(0, spent([m1]), multi))) if key in who else [b""]
                wit = part + wit
            tx.wit[0] = [*wit, multi, w.CONTROL]
        return sign
    run.no("2-of-3 with one signature", pay([m1], P, sign_multi([alice]), 1300), "false/empty")
    run.ok("2-of-3", pay([m1], P, sign_multi([alice, carol]), 1300))

    def sign_hybrid(curve_too, pq_too, tx):
        m = tx.message(0, spent([h1]), both)
        tx.wit[0] = [*(chunks(carol.sign(m)) if pq_too else [b""]), w.schnorr_sign(curve, m) if curve_too else b"", both, w.CONTROL]
    run.no("curve and SHRINCS, only the curve signs", pay([h1], P, lambda tx: sign_hybrid(True, False, tx), 700), "false/empty")
    run.no("curve and SHRINCS, only SHRINCS signs", pay([h1], P, lambda tx: sign_hybrid(False, True, tx), 700), "VERIFY", "Invalid", "failed")
    run.ok("curve and SHRINCS together", pay([h1], P, lambda tx: sign_hybrid(True, True, tx), 700))
    run.no("one signature checked twice for the price of one", simple(t1, twice, alice, P, 700), "Too much signature validation")
    curve_leaf = w.push(curve_key) + b"\xac"
    e1 = run.fund_old(address(curve_leaf)) if run.height() + 2 < PQ_ONLY else None
    if e1:
        def only_curve(tx):
            tx.wit[0] = [w.schnorr_sign(curve, tx.message(0, spent([e1]), curve_leaf)), curve_leaf, w.CONTROL]
        run.no("curve key alone in a new address", pay([e1], P, only_curve, 700), "elliptic curves alone")

    # Promises can be made as soon as stage 1 is active; here they follow in stage 3 to show that late is fine.
    print("stage 2", flush=True)
    run.mine_to(PQ_ONLY)
    wpkh = old["P2WPKH"]
    run.no("old coin to an old address", sign_old(spend([wpkh["coin"]], [(990_000, wpkh["script"])])), "quantum-vulnerable")
    try:
        n("generatetoaddress", 1, run.miner)
        raise SystemExit("FAIL reward to an old address")
    except Refused as e:
        run.check("a mining reward to an old address is refused", "quantum-vulnerable" in str(e))
    spare = n("listunspent", 101)
    big = next(u for u in spare if u["amount"] > 1)
    coin = (bytes.fromhex(big["txid"])[::-1], big["vout"], round(big["amount"] * 1e8), bytes.fromhex(big["scriptPubKey"]))
    run.ok("old coin moved to a new address in time", sign_old(spend([coin], [(coin[2] - 1000, address(A))])))

    print("stage 3", flush=True)
    run.mine_to(SUNSET)
    run.no("old coin with its curve signature alone", sign_old(spend([wpkh["coin"]], [(990_000, address(A))])), "without a quantum-safe rescue")

    first = [old[x] for x in ("P2PKH", "P2SH-P2WPKH", "P2WPKH", "P2WSH 2-of-2")]
    secret = w.hash_secret(*(o.get("pub") or o["ms"] for o in first))
    seed_secret, tap_secret = w.extended_secret(wpkh["parent"]), w.extended_secret(old["P2TR"]["parent"])
    reused, left, loose = old["P2WPKH, reused"], old["P2WPKH, left behind"], old["P2WPKH, reused, no seed proof"]
    owner, thief = Key("owner"), Key("thief")
    leaves = [w.promise(secret, owner.public), w.promise(seed_secret, owner.public), w.promise(tap_secret, owner.public),
              w.promise(seed_secret, owner.public),                          # a second promise for what is left behind
              w.promise(w.hash_secret(loose["pub"]), thief.public)]          # the key is already public: anyone can promise this
    each = 100_000
    f = ForkTx([(*faucet[:2], 0xFFFFFFFD)], [(each, address(x)) for x in leaves] + [(faucet[2] - each * len(leaves) - 2000, OPEN)])
    f.wit[0] = [TRUE, w.CONTROL]
    run.ok("five promises in one transaction", f)
    promised = run.height()
    p_hash, p_seed, p_tap, p_left, p_thief = (out(f, i) for i in range(5))
    change = out(f, 5)

    def rescue(promises, coins, to, fee, key=owner):
        """promises: (coin, leaf, secret, hint)."""
        every = [p[0] for p in promises] + coins
        tx = spend(every, [(sum(c[2] for c in every) - fee, to)])
        sign_old(tx)
        for i, (_, leaf, sec, hint) in enumerate(promises):
            shrincs_input(tx, i, every, leaf, key, extra=(sec, hint))
        return tx
    one = [(p_hash, leaves[0], secret, b"")]
    coins = [o["coin"] for o in first]
    run.mine(DELAY - 2)
    early = rescue(one, coins, address(A), 3000)
    run.no("rescue one block too early", early, "rescue-immature")
    run.mine()
    assert run.height() + 1 - promised == DELAY
    # The same transaction is good now. First, what a thief can do with it once it is public:
    late = ForkTx([(*change[:2], 0xFFFFFFFD)], [(each, address(w.promise(secret, thief.public))), (change[2] - each - 1000, OPEN)])
    late.wit[0] = [TRUE, w.CONTROL]
    t = ForkTx(early.vin, [(early.vout[0][0], address(w.single(thief.public)))])
    t.sigs, t.wit = list(early.sigs), list(early.wit)
    stolen = sign_old(spend([p_hash] + coins, t.vout))                       # the quantum thief signs for every old key
    stolen.wit[0] = early.wit[0]
    run.no("thief rewrites the rescue and signs with the old keys", stolen, "Invalid SHRINCS")
    run.ok("thief copies the secret into a promise of its own", late)
    p_late = out(late)
    leaf = w.promise(secret, thief.public)
    run.no("thief opens the copied promise at once", rescue([(p_late, leaf, secret, b"")], coins, address(A), 3000, thief), "rescue-immature")
    run.ok("rescue of P2PKH, P2SH-P2WPKH, P2WPKH and P2WSH 2-of-2", early)
    # Reused address: a hash proves nothing, the seed does.
    run.no("reused address, thief's hash promise", rescue([(p_thief, leaves[4], w.hash_secret(loose["pub"]), b"")], [loose["coin"]], address(A), 2000, thief), "rescue-seen")
    # (sign with the wallet: the wallet stands in for a quantum computer that has the key)
    opened = rescue([(p_seed, leaves[1], seed_secret, reused["hint"])], [reused["coin"]], address(A), 2000)
    # The parent key is public once this is sent. A thief is quick, and one coin under that key stays behind.
    change = out(late, 1)
    f = ForkTx([(*change[:2], 0xFFFFFFFD)], [(each, address(w.promise(seed_secret, thief.public))), (change[2] - each - 1000, OPEN)])
    f.wit[0] = [TRUE, w.CONTROL]
    run.ok("thief sees the parent key in the mempool and gets its own promise mined first", f)
    tx = run.ok("rescue of a reused address with the seed's parent key", opened)
    run.ok("rescue of a Taproot coin with the seed's parent key", rescue([(p_tap, leaves[2], tap_secret, old["P2TR"]["hint"])], [old["P2TR"]["coin"]], address(A), 2000))
    run.mine(DELAY)
    run.no("thief opens that promise after the full wait",
           rescue([(out(f), w.promise(seed_secret, thief.public), seed_secret, left["hint"])], [left["coin"]], address(A), 2000, thief), "rescue-seen")
    run.ok("owner's older promise still saves the coin left behind", rescue([(p_left, leaves[3], seed_secret, left["hint"])], [left["coin"]], address(A), 2000))

    print("chain", flush=True)
    follow(run, nodes)
    return tx


def tip_of(n):
    return n("getbestblockhash"), n("gettxoutsetinfo", "muhash")["muhash"]


def follow(run, nodes):
    n, want = run.n, tip_of(run.n)

    def same(other):
        for _ in range(600):
            if other("getbestblockhash") == want[0]:
                break
            time.sleep(0.1)
        return tip_of(other) == want
    run.check("an unmodified Core 32.1 node has the same tip and the same coins", same(nodes["stock"]))
    back = n("getblockhash", PQ_ONLY - 5)
    n("invalidateblock", back)
    assert run.height() == PQ_ONLY - 6
    n("reconsiderblock", back)
    run.check(f"undoing {n('getblockcount') - PQ_ONLY + 6:,} blocks and replaying them gives the same coins", tip_of(n) == want)
    n.stop()
    n.start()
    run.check("a restart keeps the tip and the coins", tip_of(n) == want)
    fresh = nodes["fresh"]()
    fresh("addnode", f"127.0.0.1:{n.port + 1000}", "onetry")
    run.check("a new upgraded node that checks every signature from the first block agrees", same(fresh))
    run.check("verifychain at the deepest level passes", n("verifychain", 4, 0) is True)


def markdown(r):
    m = ["# The fork on patched Bitcoin Core nodes", "", "Written by `fork/regtest.py`. Regtest, test coins only.", "",
         f"- Node: {r['node']} with `fork/0001-tesseract-fork.patch`.",
         f"- Stage 1 from block {PQ}, stage 2 from {PQ_ONLY}, stage 3 from {SUNSET}. A promise must be {DELAY:,} blocks old.",
         f"- {len(r['steps'])} transactions relayed and mined. {len(r['refused'])} attempts refused, each by the mempool and in a block.",
         f"- The run ended at block {r['height']:,}.", "", "| Transaction | Block | Weight (WU) | vB |", "|---|---|---|---|"]
    m += [f"| {x['label']} | {x['height']:,} | {x['weight']:,} | {x['vsize']:,} |" for x in r["steps"]]
    m += ["", "## Refused", "", "| Attempt | Mempool | In a block |", "|---|---|---|"]
    m += [f"| {x['label']} | {x['mempool']} | {x['block']} |" for x in r["refused"]]
    m += ["", "## Checks on the chain", ""] + [f"- {x[0].upper()}{x[1:]}." for x in r["checks"]]
    return "\n".join(m) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--stock", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=28600)
    a = ap.parse_args()
    heights = [f"-testactivationheight={k}@{v}" for k, v in (("pq", PQ), ("pqonly", PQ_ONLY), ("ecsunset", SUNSET))]
    with tempfile.TemporaryDirectory() as folder:
        started = []

        def node(name, bindir, k, *args):
            (Path(folder) / name).mkdir()
            started.append(Node(bindir, a.bin, Path(folder) / name, a.port + 10 * k, *args))
            return started[-1]
        try:
            main_node = node("new", a.bin, 0, *heights)
            stock = node("stock", a.stock, 1)
            stock("addnode", f"127.0.0.1:{a.port + 1000}", "add")
            run = Run(main_node)
            scenario(run, {"stock": stock, "fresh": lambda: node("fresh", a.bin, 2, *heights, "-assumevalid=0")})
            r = {"node": main_node("getnetworkinfo")["subversion"].strip("/"), "height": run.height(),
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
