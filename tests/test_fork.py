"""Tests for the fork's tools and results. No node needed.

The node's own tests are in the patch (pqfork_tests, shrincs_tests), and the
run on real nodes is fork/regtest.py.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "fork"), str(ROOT / "model")]

import fork  # noqa: E402
import regtest as fork_run  # noqa: E402
import wallet as w  # noqa: E402

PATCH = (ROOT / "fork/0001-tesseract-fork.patch").read_text()
VECTORS = ROOT / "tests/vectors/shrincs/bip363.json"


def added(path):
    """The text of a file that the patch adds."""
    part = PATCH.split(f"+++ b/{path}\n", 1)[1].split("\ndiff --git ", 1)[0]
    return "".join(line[1:] + "\n" for line in part.splitlines()[1:] if line.startswith("+"))


class Vectors(unittest.TestCase):
    def test_the_patch_carries_the_same_vectors(self):
        self.assertEqual(added("src/test/data/shrincs.json"), VECTORS.read_text())

    def test_the_authors_code_accepts_them(self):
        for v in json.loads(VECTORS.read_text()):
            sig, key, msg, ctx = (bytes.fromhex(v[k]) for k in ("signature", "pubkey", "message", "context"))
            self.assertTrue(w.shrincs.shrincs_verify(msg, sig, ctx, key), v["name"])
            self.assertFalse(w.shrincs.shrincs_verify(msg + b"x", sig, ctx, key), v["name"])


class Wallet(unittest.TestCase):
    def test_bip32(self):
        # BIP 32, test vector 1: m, then m/0'/1
        m = w.Extended.parse("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
        want = w.Extended.parse("xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs")
        got = m.path(w.HARD, 1)
        self.assertEqual((got.key, got.chain), (want.key, want.chain))

    def test_pieces(self):
        for size in (548, 1040 - 1, 1040, 5777):
            sig = bytes(range(256)) * 23
            pieces = w.chunks(sig[:size], 1)
            self.assertEqual(b"".join(pieces[::-1]), b"\x01" + sig[:size])
            self.assertTrue(all(len(p) == 520 for p in pieces[1:]) and 0 < len(pieces[0]) <= 520)

    def test_promise_has_the_one_form_the_node_knows(self):
        leaf = w.promise(b"\x01" + bytes(32), bytes(48))
        self.assertEqual(len(leaf), 86)
        self.assertEqual((leaf[:3], leaf[35:37], leaf[85:]), (b"\x75\xa8\x20", b"\x88\x30", b"\xbb"))

    def test_a_key_counts_its_signatures(self):
        key = w.Key("test", depth=3)
        sizes = [len(key.sign(bytes(32))) for _ in range(5)]
        self.assertEqual(sizes, [548, 564, 580, 580, 5777])       # three deep: four one-time keys, then the fallback
        self.assertTrue(w.shrincs.shrincs_verify(bytes(32), key.sign(bytes(32), True), b"", key.public))

    def test_mixed_transaction_round_trip(self):
        tx = w.ForkTx([(bytes([i]) * 32, i, 5) for i in (1, 2)], [(1000, w.address(b"\x51"))])
        tx.sigs[1], tx.wit[0] = b"\x02\x03\x04", [b"a" * 520, b"", b"\xc1"]
        copy = w.ForkTx(tx.vin, tx.vout).adopt(tx.ser())
        self.assertEqual(copy.ser(), tx.ser())


class Results(unittest.TestCase):
    def test_report_matches_the_run(self):
        self.assertEqual((ROOT / "results/fork.md").read_text(), fork_run.markdown(fork.run()))

    def test_every_attack_was_refused_twice(self):
        for x in fork.run()["refused"]:
            self.assertNotIn("ACCEPTED", (x["mempool"], x["block"]), x["label"])

    def test_measured_sizes_are_what_the_format_says(self):
        for label, signature in (("everyday payment, first signature", fork.FIRST), ("fallback payment, no memory needed", fork.FALLBACK)):
            step = fork.step(label)
            self.assertEqual((step["weight"], step["witness"]), (fork.weight(signature), [fork.witness(signature)]))


class Safety(unittest.TestCase):
    def test_heights_can_only_be_set_on_regtest(self):
        """The patch gives no network a height. Only the regtest switch sets one."""
        code = [x[1:] for x in PATCH.splitlines() if x.startswith("+") and not x.startswith("+++")]
        for name in ("PqHeight", "PqOnlyHeight", "EcSunsetHeight", "PactCutoffHeight"):
            sets = [x.strip() for x in code if f"{name} =" in x or f"{name}{{" in x]
            self.assertEqual([x for x in sets if "params." not in x or "consensus." in x],
                             [f"int {name}{{std::numeric_limits<int>::max()}};", f"consensus.{name} = int{{height}};"])


if __name__ == "__main__":
    unittest.main()
