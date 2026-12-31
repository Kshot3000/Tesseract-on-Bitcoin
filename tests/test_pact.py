"""PACT tools, vectors and results. No node needed.

The rule itself is tested in the patch (pact_tests, pqfork_tests), the page in
pact/test, and all of them on real nodes by fork/regtest_pact.py."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "fork")]

import make_pact_vectors  # noqa: E402
import pact as p  # noqa: E402
import regtest_pact as run  # noqa: E402

PATCH = (ROOT / "fork/0001-tesseract-fork.patch").read_text()
VECTORS = ROOT / "tests/vectors/pact/openings.json"
BIP322 = ROOT / "tests/vectors/bip322/vectors.json"
RESULT = json.loads((ROOT / "results/pact.json").read_text())


def added(path):
    """The text of a file that the patch adds."""
    part = PATCH.split(f"+++ b/{path}\n", 1)[1].split("\ndiff --git ", 1)[0]
    return "".join(line[1:] + "\n" for line in part.splitlines()[1:] if line.startswith("+"))


class Vectors(unittest.TestCase):
    def test_the_patch_carries_the_same_vectors(self):
        self.assertEqual(added("src/test/data/pact_openings.json"), VECTORS.read_text())
        self.assertEqual(json.loads(added("src/test/data/bip322_vectors.json")), json.loads(BIP322.read_text()))

    def test_they_are_what_the_tool_makes(self):
        before = VECTORS.read_text()
        try:
            make_pact_vectors.main()
            self.assertEqual(VECTORS.read_text(), before)
        finally:
            VECTORS.write_text(before)

    def test_recovery_files_open(self):
        for v in json.loads(VECTORS.read_text()):
            salt, annex = p.open_recovery(v["recovery"])
            self.assertEqual((salt.hex(), annex.hex()), (v["salt"], v["annex"]), v["name"])
            wrong = v["recovery"] | {"proof": "ff" + v["proof"][2:]}
            self.assertRaises(AssertionError, p.open_recovery, wrong)

    def test_draft_vector(self):
        """v01 of the PACT/v1 draft."""
        proof = bytes.fromhex("30450221" + "ab" * 32 + "0220" + "cd" * 32)
        self.assertEqual(p.commitment(bytes(32), proof).hex(), "4dbeaa0941c1f09cf8e9296d3da58c2c4d643211ba8d7855453d979783959d93")


class Timestamps(unittest.TestCase):
    def test_round_trip_and_branches(self):
        path = p.step(p.APPEND, b"a" * 200) + p.SHA256 + p.step(p.PREPEND, b"b") + p.SHA256
        self.assertEqual(p.read_ots(p.write_ots(bytes(32), path, 912095)), (bytes(32), [(912095, path)]))
        # Two branches: a calendar that still waits, and one through RIPEMD-160, which the rule does not count.
        waiting = b"\x00" + p.PENDING + b"\x02\x01x"
        block = b"\x00" + p.BITCOIN + b"\x01\x05"
        blob = p.OTS_MAGIC + b"\x01" + p.SHA256 + bytes(32) + b"\xff" + waiting + b"\xff\x03" + block + p.SHA256 + block
        self.assertEqual(p.read_ots(blob), (bytes(32), [(5, p.SHA256)]))


class Results(unittest.TestCase):
    def test_report_matches_the_run(self):
        self.assertEqual((ROOT / "results/pact.md").read_text(), run.markdown(RESULT))

    def test_every_attempt_was_refused_twice(self):
        for x in RESULT["refused"]:
            self.assertNotIn("ACCEPTED", (x["mempool"], x["block"]), x["label"])

    def test_the_page_says_how_many(self):
        page = (ROOT / "pact/index.html").read_text()
        self.assertIn(f"<b>{len(RESULT['refused'])} attempts</b>", page)


if __name__ == "__main__":
    unittest.main()
