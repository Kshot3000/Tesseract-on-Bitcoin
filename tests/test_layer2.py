"""Tests for the layer 2 in l2/. No node needed: the scripts run in l2/script.py.

The run on a patched Bitcoin Core node is l2/regtest.py.
"""
import copy
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "l2"))

import build  # noqa: E402
import contract as c  # noqa: E402
import keys  # noqa: E402
import scenario  # noqa: E402
import script  # noqa: E402
import state  # noqa: E402
import tx as t  # noqa: E402
from chain import Refused, Sim, check_input  # noqa: E402

QUICK = c.Params(window=10, answer=4, groups=(4,))


def quiet(*_):
    pass


class Bip360Vectors(unittest.TestCase):
    """Our P2MR trees against the test vectors in the BIP."""

    def test_construction(self):
        data = json.loads((ROOT / "tests/vectors/bip360/p2mr_construction.json").read_text())
        done = 0
        for v in data["test_vectors"]:
            tree = v["given"].get("scriptTree")
            if not tree or "merkleRoot" not in v["intermediary"]:
                continue
            leaves = []

            def walk(node):
                if isinstance(node, dict):
                    code = bytes.fromhex(node["script"])
                    h = t.tagged("TapLeaf", bytes([node["leafVersion"]]) + t.csize(len(code)) + code)
                    leaves.append(h)
                    return h
                return t.tapbranch(*map(walk, node)) if len(node) == 2 else walk(node[0])
            root = walk(tree)
            self.assertEqual([h.hex() for h in leaves], v["intermediary"]["leafHashes"], v["id"])
            self.assertEqual(root.hex(), v["intermediary"]["merkleRoot"], v["id"])
            self.assertEqual(t.spk(root).hex(), v["expected"]["scriptPubKey"], v["id"])
            done += 1
        self.assertEqual(done, 7)


class Scripts(unittest.TestCase):
    def run_asm(self, a, values):
        script.run(bytes(a.code), a.witness(values), lambda *_: False)

    def test_numbers(self):
        """enc4 and enc1 give the bytes that Python gives, or fail."""
        for n in [0, 1, 127, 128, 255, 256, 32767, 32768, 65535, 65536, 2**23 - 1, 2**23, 2**31 - 1]:
            a = c.C().take_num("n").enc4().do("?want EQUALVERIFY").finish()
            self.run_asm(a, {"n": n, "want": c.le(n)})
            a = c.C().take_num("n").enc1().do("?want EQUALVERIFY").finish()
            if n < 256:
                self.run_asm(a, {"n": n, "want": bytes([n])})
            else:
                with self.assertRaises(script.ScriptError):
                    self.run_asm(a, {"n": n, "want": bytes([n & 255])})

    def test_number_forms(self):
        """A witness number has one form: no minus, no spare zeros, 4 bytes."""
        a = c.C().take_num("n").do("DROP").finish()
        self.run_asm(a, {"n": 5})
        for bad in (-5, b"\x05\x00", b"\x80", b"\x00", bytes(5)):
            with self.assertRaises(script.ScriptError):
                self.run_asm(a, {"n": bad})

    def test_limits(self):
        for code, wit in ((b"\x7e", [bytes(300), bytes(221)]), (b"\x51" * 1001, []), (b"\x51", [bytes(521)])):
            with self.assertRaises(script.ScriptError):
                script.run(code, wit, None)

    def test_climb(self):
        """Both kinds of climb agree with the Python tree, for every bit."""
        tree, rng = state.Tree(5), random.Random(1)
        for i in range(32):
            tree.set(i, rng.randbytes(32))
        for i in range(32):
            new = tree.copy()
            new.set(i, t.H(b"new"))
            a = c.C().take_num("i").bits("i", 5).do("?o ?n").climb2("s", 5)
            a.do("?rn EQUALVERIFY ?ro EQUALVERIFY").finish()
            w = {"i": i, "o": tree.node(0, i), "n": t.H(b"new"), "rn": new.root, "ro": tree.root}
            self.run_asm(a, w | build.path("s", tree.path(i)))
            with self.assertRaises(script.ScriptError):
                self.run_asm(a, w | build.path("s", tree.path(i)) | {"i": i ^ 1})

    def test_witness_names(self):
        a = c.C().do("?a ?b EQUALVERIFY").finish()
        with self.assertRaises(KeyError):
            a.witness({"a": 1})
        with self.assertRaises(KeyError):
            a.witness({"a": 1, "b": 1, "c": 1})

    def test_check_accepts_only_this_transaction(self):
        """The signature s = e + 1 by the key 1 passes, s + 1 does not."""
        for m in range(400):
            m = t.H(bytes([m & 255, m >> 8]))
            e = int.from_bytes(t.challenge(m), "big")
            self.assertTrue(t.schnorr_verify(t.G + ((e + 1) % t.ORDER).to_bytes(32, "big"), t.G, m))
            if m[0] < 8:
                self.assertFalse(t.schnorr_verify(t.G + ((e + 2) % t.ORDER).to_bytes(32, "big"), t.G, m))
                self.assertFalse(t.schnorr_verify(t.G + ((e + 1) % t.ORDER).to_bytes(32, "big"), t.G, t.H(m)))


class Keys(unittest.TestCase):
    def test_one_time_signature(self):
        rng = random.Random(3)
        for i in range(5):
            m, seed = rng.randbytes(32), rng.randbytes(32)
            pk, sig = keys.one_time_public(seed, i), keys._sign(seed, i, m)
            self.assertEqual(keys.recover(sig, m), pk)
            self.assertNotEqual(keys.recover(sig, t.H(m)), pk)

    def test_checksum(self):
        """Raising any digit lowers the checksum, so a digit chain has to run back."""
        for m in (bytes(32), b"\xff" * 32, t.H(b"x")):
            d = keys.digits(m)
            self.assertEqual(sum(d[:64]) + 256 * d[64] + 16 * d[65] + d[66], 64 * 15)

    def test_second_message_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            j = Path(td) / "journal"
            w = keys.Wallet(bytes(32), keys.Journal(j))
            i, _ = w.new_key()
            one = w.sign(i, t.H(b"1"))
            self.assertEqual(one, w.sign(i, t.H(b"1")))
            w = keys.Wallet(bytes(32), keys.Journal(j))    # after a restart
            with self.assertRaises(keys.Reuse):
                w.sign(i, t.H(b"2"))
            self.assertEqual(one, w.sign(i, t.H(b"1")))

    def test_last_key_is_for_leaving(self):
        a = scenario.account_keys(0)
        with self.assertRaises(ValueError):
            a.sign(1023, t.H(b"x"))
        with self.assertRaises(ValueError):
            a.sign(1024, t.H(b"x"), leaving=True)
        self.assertEqual(len(a.sign(1023, t.H(b"x"), leaving=True)), 67)


class OneRecord(unittest.TestCase):
    """The script that re-runs one record, against the rules in Python."""

    CLAIMS = ("transfer", "deposit", "system", "same", "high", "missing", "missing receiver", "refused")

    @classmethod
    def setUpClass(cls):
        a = c.C()
        a.take("dep", 32).take_num("bcn").take("rec0", 12).take_num("next").take("root", 32)
        c.execute(a, 0)
        a.do("?wr EQUALVERIFY ?wn NUMEQUALVERIFY")
        cls.asm = a.finish()

    def world(self, rng):
        """Accounts 1 to 4 open, one more deposit waiting or not."""
        acc, dep, tree = state.Accounts(), {}, state.Tree(c.DEPTH)
        for i in range(1, 7):
            bal = rng.choice([0, 1, 500, 2**20, 2**28])
            dep[i] = state.Acct(rng.randbytes(32), rng.randbytes(32), 0, bal, 0)
            tree.set(i, dep[i].leaf())
        for i in range(1, 5):
            acc.by[i] = state.Acct(dep[i].key, dep[i].exit, rng.choice([0, 7, 1023, 1024]), rng.choice([0, 5, 1000, 2**24]),
                                   rng.choice([0, 9, state.CAP - 3, state.CAP]))
            acc.tree.set(i, acc.by[i].leaf())
        acc.next = 5
        return acc, dep, tree

    def record(self, rng):
        if rng.random() < 0.1:
            return state.record(0, 5, 0)
        small = [0, 1, 2, 3, 4, 5, 6, 9]
        f = rng.choice(small * 4 + [2**20 - 1, 2**20, 2**24, 2**31])
        to = rng.choice(small * 4 + [2**20 - 1, 2**20, 2**24, 2**31])
        a = rng.choice([0, 0, 0, 1, 3, 4, 5, 6, 1000, 1001, 2**24, 2**24 + 1, 2**31 - 1, 2**31])
        return state.record(f, to, a)

    def attempt(self, acc, dep, tree, bc, rec, hints, root, nxt):
        w = {"dep": tree.root, "bcn": bc, "rec0": rec, "next": acc.next, "root": acc.tree.root, "wr": root, "wn": nxt}
        script.run(bytes(self.asm.code), self.asm.witness(w | hints), None)

    def test_script_and_python_agree(self):
        rng, kinds = random.Random(5), {}
        for _ in range(1500):
            acc, dep, tree = self.world(rng)
            bc, rec, h, after = rng.choice([5, 6, 7]), self.record(rng), {}, acc.copy()
            ok = after.step(rec, dep, bc, h, "0.")
            i = h.pop("0.dp", None)
            if i is not None:
                h |= build.path("0.dp", tree.path(i))
            self.attempt(acc, dep, tree, bc, rec, h, after.tree.root, after.next)
            kind = ok, h["0.ok"], h.get("0.open"), h.get("0.w1"), h.get("0.w2"), h.get("0.missing"), h.get("0.who")
            kinds[kind] = kinds.get(kind, 0) + 1
        # transfer, deposit, system, same, high, no sender, no receiver, refused
        self.assertEqual(len(kinds), 8)
        self.assertGreater(min(kinds.values()), 5)

    def claim(self, kind, acc, dep, tree, bc, rec):
        """The best a liar can do: hints and the result for a claimed kind,
        whatever the record really is."""
        f, to, a = (state.i4(rec[i:i + 4]) for i in (0, 4, 8))
        root, nxt, dummy = acc.tree.root, acc.next, state.Acct(bytes(32), bytes(32))
        s, h = acc.by.get(f, dummy), {}

        def path(name, tr, i):
            h.update(build.path(f"0.{name}", tr.path(i % (1 << c.DEPTH))))
        if kind == "transfer":
            tr = acc.tree.copy()
            h |= {"ok": 1, "f": f, "t": to, "a": a, "ks": s.key + s.exit, "ns": s.nonce, "bs": s.balance, "es": s.out}
            path("sp", tr, f)
            tr.set(f, state.Acct(s.key, s.exit, s.nonce + 1, max(0, s.balance - a), (s.out + (0 if to else a)) % 2**32).leaf())
            if to:
                r = acc.by.get(to, dummy)
                h |= {"kr": r.key + r.exit, "nr": r.nonce, "br": r.balance, "er": r.out}
                path("rp", tr, to)
                tr.set(to, state.Acct(r.key, r.exit, r.nonce, (r.balance + a) % 2**32, r.out).leaf())
            root = tr.root
        elif kind == "deposit":
            d = dep.get(nxt, dummy)
            h |= {"ok": 0, "open": 1, "leaf": d.leaf()}
            path("dp", tree, nxt)
            path("np", acc.tree, nxt)
            tr = acc.tree.copy()
            tr.set(nxt, d.leaf())
            root, nxt = tr.root, nxt + 1
        elif kind == "system":
            h |= {"ok": 0, "open": 0, "w1": 1, "w2": 1, "yt": to, "ya": rec[8:]}
        elif kind == "same":
            h |= {"ok": 0, "open": 0, "w1": 1, "w2": 0, "x": rec[:4], "xa": rec[8:]}
        elif kind == "high":
            at = random.Random(rec).choice([2, 3, 6, 7, 11])
            h |= {"ok": 0, "open": 0, "w1": 0, "w2": 1, "pre": rec[:at], "byte": rec[at:at + 1], "post": rec[at + 1:],
                  "bv": rec[at]}
        else:
            h |= {"ok": 0, "open": 0, "w1": 0, "w2": 0, "vf": f, "vt": to, "va": a}
            if kind == "refused":
                h |= {"missing": 0, "vk": s.key + s.exit, "vn": s.nonce, "vb": s.balance, "ve": s.out}
                path("vp", acc.tree, f)
            else:
                who = int(kind == "missing receiver")
                h |= {"missing": 1, "who": who}
                path("vp", acc.tree, to if who else f)
        return {k if k.startswith("0.") else "0." + k: v for k, v in h.items()}, root, nxt

    def test_no_false_account_of_a_record(self):
        """Whatever a prover says about a record, the only result the script
        takes is the one the rules give. So a true batch cannot be 'proven'
        false, and no record has two meanings."""
        rng, taken, refused = random.Random(6), 0, 0
        for _ in range(500):
            acc, dep, tree = self.world(rng)
            bc, rec, after = rng.choice([5, 6, 7]), self.record(rng), acc.copy()
            after.step(rec, dep, bc)
            truth = after.tree.root, after.next
            for kind in self.CLAIMS:
                hints, root, nxt = self.claim(kind, acc, dep, tree, bc, rec)
                try:
                    self.attempt(acc, dep, tree, bc, rec, hints, root, nxt)
                except script.ScriptError:
                    refused += 1
                else:
                    taken += 1
                    self.assertEqual((root, nxt), truth, (kind, rec.hex()))
        self.assertGreater(taken, 500)
        self.assertGreater(refused, 2000)


class Story(unittest.TestCase):
    """The whole life of the ledger on the simulator, thefts included."""

    @classmethod
    def setUpClass(cls):
        cls.sent, real = [], Sim.send

        def send(chain, tx):
            fee = real(chain, tx)
            cls.sent.append(tx)
            return fee
        with mock.patch.object(Sim, "send", send):
            cls.story = scenario.run(Sim(), quiet, big=False, params=QUICK)

    def ledger_txs(self):
        return [x for x in self.sent if len(x.wit[0]) > 100]

    def test_it_ran(self):
        self.assertEqual(len(self.story.steps), 35)
        self.assertEqual(len(self.story.refusals), 37)
        labels = [r["label"] for r in self.story.refusals]
        self.assertEqual(len(set(labels)), len(labels))

    def test_every_leaf_was_used(self):
        used = {x.wit[0][-2] for x in self.sent} | {x.wit[1][-2] for x in self.sent}
        self.assertLessEqual({bytes(s) for s in self.story.c.scripts.values()}, used)
        self.assertIn(bytes(self.story.c.escrow.code), used)

    def test_limits(self):
        """Nothing comes near Bitcoin's limits: 1,000 stack items, 520 bytes."""
        peak = 0
        for x in self.sent:
            for i in range(2):
                stats = {}
                check_input(x, i, x.spent, stats)
                peak = max(peak, stats["peak"])
                self.assertLessEqual(max(map(len, x.wit[i][:-2])), 520)
            self.assertLess(x.weight(), 400_000)
            self.assertLessEqual(len(x.ser(False)), 520)
        self.assertLess(peak, 1000)

    def test_outputs_cannot_be_changed(self):
        """Nobody can edit a transaction on its way: not one sat, not one byte."""
        for x in self.ledger_txs():
            for n, (amt, s) in enumerate(x.vout):
                for new in ((amt - 1, s), (amt, s[:-1] + bytes([s[-1] ^ 1]))):
                    y = copy.copy(x)
                    y.vout = x.vout[:n] + [new] + x.vout[n + 1:]
                    with self.assertRaises(Refused):
                        check_input(y, 0, x.spent)

    def test_witness_cannot_be_changed(self):
        """Flip one bit of one witness item. The only items that may change are
        fillers, which the taken branch throws away."""
        rng, fillers = random.Random(9), 0
        pool = [(x, i, k) for x in self.ledger_txs() for i in (0, 1) for k in range(len(x.wit[i]) - 1)]
        for x, i, k in rng.sample(pool, 600):
            old = x.wit[i][k]
            bit = rng.randrange(8 * len(old)) if old else 0
            new = bytearray(old or b"\0")
            new[bit // 8] ^= 1 << bit % 8
            y = copy.copy(x)
            y.wit = [list(w) for w in x.wit]
            y.wit[i][k] = bytes(new)
            try:
                check_input(y, i, x.spent)
            except Refused:
                continue
            self.assertEqual(old, b"", (x.wit[i][-2][:4].hex(), k))
            fillers += 1
        self.assertLess(fillers, 300)


class Bites(unittest.TestCase):
    """Take one check out of the contract and the matching theft goes through.

    This shows that each refusal in the story is that check's doing."""

    CUTS = [
        ("$o.sl $ex EQUALVERIFY", "", "take the bond of a waiting batch"),
        ("@enn @ofn LESSTHANOREQUAL VERIFY", "@enn @ofn 2DROP", "take back a bond before the batch is final"),
        ("$i.gid @gid EQUALVERIFY", "@gid DROP", "free a bond with another ledger"),
        ("?crest CAT SHA256 SHA256 0x01000000 CAT =op1", "?crest DROP DROP ?op1",
         "finalise with an old lookalike of the bond"),
        ("CAT @ks EQUALVERIFY", "CAT @ks 2DROP", "answer with one chain value changed"),
        ("=nbt $bt @o EQUALVERIFY", "=nbt @o DROP", "demand the same signature again"),
        ("@root EQUALVERIFY", "@root 2DROP", "claim one sat more than was withdrawn"),
        ("=npaid $paid @o EQUALVERIFY", "=npaid @o DROP", "claim the same withdrawal twice"),
        ("CAT SHA256 @post EQUAL NOT VERIFY", "CAT SHA256 @post 2DROP", "prove a true batch false"),
        ("$bo 0x00000000 EQUALVERIFY", "", "finalise while a demand is open"),
        (f"$ra {c.hx(c.le(QUICK.bond // 2, 8))} EQUALVERIFY", "", "keep the whole bond of a dropped batch"),
        ("$rp $refund EQUALVERIFY", "", "send its bond to somebody else"),
    ]

    def broken(self, label, **patches):
        with mock.patch.multiple(c.C, **patches), self.assertRaises(AssertionError) as e:
            scenario.run(Sim(), quiet, big=False, params=QUICK)
        self.assertEqual(str(e.exception), f"accepted: {label}")

    def test_cuts(self):
        real = c.C.do
        for old, new, label in self.CUTS:
            seen = []

            def do(a, text):
                seen.append(old in text)
                return real(a, text.replace(old, new))
            with self.subTest(label):
                self.broken(label, do=do)
                self.assertTrue(any(seen))

    def test_without_lineage(self):
        self.broken("spend the vault with a copy of the ledger", lineage=lambda a: a)


if __name__ == "__main__":
    unittest.main()
