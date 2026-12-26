"""Tests for the block-space and WOTS+ reuse models and the paper checker.

The block-space anchors are the worked examples in the BIP texts themselves,
so the model is checked against Bitcoin's own arithmetic, not against itself.

    python3 -m unittest discover -s tests -v
"""
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "model"))
sys.path.insert(0, str(ROOT / "scripts"))

import blockspace as bs  # noqa: E402
import layer2  # noqa: E402
import check_paper  # noqa: E402
import wots_reuse as wr  # noqa: E402


class BipAnchors(unittest.TestCase):
    def test_p2tr_keypath_witness_is_66_bytes(self):
        # BIP 360, "Transaction Size and Fees": a P2TR key path witness is 66 bytes.
        self.assertEqual(bs.p2tr_keypath_witness(), 66)

    def test_p2tr_keypath_input_is_57_5_vbytes(self):
        self.assertEqual(bs.vbytes(bs.input_weight(bs.p2tr_keypath_witness())), 57.5)

    def test_p2mr_checksig_witness_matches_bip360(self):
        # BIP 360: 103 + 32m bytes for m <= 7, 105 + 32m for m >= 8.
        s = bs.BY_KEY["schnorr"]
        for m in range(0, 8):
            self.assertEqual(bs.p2mr_witness(s, m), 103 + 32 * m)
        for m in (8, 9, 64, 128):
            self.assertEqual(bs.p2mr_witness(s, m), 105 + 32 * m)

    def test_bip360_saving_at_depth_seven(self):
        # BIP 360: P2MR saves 32 bytes over P2TR script path, 34 at m = 7 (CompactSize boundary).
        def p2tr_script_path(m):
            return bs.compact_size(3) + bs.item(64) + bs.item(34) + bs.item(33 + 32 * m)

        s = bs.BY_KEY["schnorr"]
        for m in range(0, 12):
            saving = p2tr_script_path(m) - bs.p2mr_witness(s, m)
            self.assertEqual(saving, 34 if m == 7 else 32, m)

    def test_legacy_input_sizes(self):
        # Well-known sizes: P2WPKH 68 vB with a 72-byte signature, P2PKH 148 bytes.
        by = {n: (ss, w) for n, ss, w in bs.LEGACY_INPUTS}
        self.assertEqual(bs.vbytes(bs.legacy_input_weight(*by["P2WPKH"])), 68.0)
        self.assertEqual(bs.legacy_input_weight(*by["P2PKH"]) // 4, 148)

    def test_p2tr_one_in_two_out_is_154_vbytes(self):
        self.assertEqual(bs.vbytes(bs.tx_weight([bs.p2tr_keypath_witness()])), 154.0)

    def test_sigops_bound_is_4m_over_50(self):
        # BIP 342 footnote: 4 mega weight units divided by 80,000 sigops.
        self.assertEqual(bs.worst_case_sigops(), 80_000)

    def test_compact_size_and_push_boundaries(self):
        self.assertEqual([bs.compact_size(n) for n in (252, 253, 65535, 65536)], [1, 3, 3, 5])
        self.assertEqual([bs.push_opcode(n) for n in (75, 76, 255, 256, 65535)], [1, 2, 2, 3, 3])

    def test_post_quantum_spends_cost_more_than_today(self):
        rows, base = bs.spend_rows()
        for name, _, _, tpb, s in rows[1:]:
            if s.pq:
                self.assertLess(tpb, base, name)

    def test_wots16_model_is_the_implemented_leaf(self):
        # Issue #3 slice 2: the leaf carries a 16-byte public seed next to
        # the 16-byte compressed key, and the 560-byte signature rides as
        # 272+288 so no element breaks BIP 342's 520-byte limit. The P2MR
        # model plus Taproot's 32 extra control-block bytes (33 vs 1 at
        # depth 0) must reproduce the measured regtest witness exactly
        # (results/regtest_pq.md: 636 B), with no unexplained remainder.
        s = bs.BY_KEY["wots16"]
        self.assertEqual(s.pk, 32)
        self.assertEqual(s.sig_elements, (272, 288))
        self.assertTrue(all(n <= 520 for n in s.sig_elements))
        self.assertEqual(bs.p2mr_witness(s), 604)
        self.assertEqual(bs.p2mr_witness(s) + 32, 636)

    def test_wots32_priced_with_seed_and_split(self):
        # Hypothetical comparison row, priced like n=16: 32-byte seed +
        # 32-byte key, 67 chains split chain-aligned under 520 bytes.
        s = bs.BY_KEY["wots32"]
        self.assertEqual(s.pk, 64)
        self.assertEqual(sum(s.sig_elements), 67 * 32)
        self.assertTrue(all(n <= 520 for n in s.sig_elements))
        self.assertEqual(bs.p2mr_witness(s), 2227)

    def test_cli_refuses_unknown_argument(self):
        r = subprocess.run([sys.executable, str(ROOT / "model/blockspace.py"), "--bogus"], capture_output=True)
        self.assertEqual(r.returncode, 2)


class WotsReuse(unittest.TestCase):
    def test_checksum_matches_tesseract(self):
        # Tesseract src/wots.rs checksum_digits test: all-zero digest -> [1, 14, 0], all-0xF -> [0, 0, 0].
        self.assertEqual(wr.checksum_digits([0] * 32), [1, 14, 0])
        self.assertEqual(wr.checksum_digits([15] * 32), [0, 0, 0])

    def test_one_signature_leaves_only_the_signed_digest(self):
        rng = random.Random(1)
        for _ in range(20):
            d = wr.all_digits([rng.randrange(16) for _ in range(32)])
            self.assertEqual(wr.forge_count(d, 32), 1)

    def test_exact_count_matches_brute_force_on_a_small_key(self):
        # 4 message digits: 16^4 digests, small enough to enumerate.
        rng = random.Random(7)
        for k in (1, 2, 3):
            signed = [wr.all_digits([rng.randrange(16) for _ in range(4)]) for _ in range(k)]
            lows = wr.floors(signed)
            brute = 0
            for x in range(16**4):
                digits = [(x >> (4 * (3 - i))) & 15 for i in range(4)]
                if all(a >= b for a, b in zip(wr.all_digits(digits), lows)):
                    brute += 1
            self.assertEqual(wr.forge_count(lows, 4), brute, k)

    def test_more_signatures_mean_less_work(self):
        rows = {(r[0], r[1]): r[2] for r in wr.run()}
        self.assertGreater(rows[(32, 1)], rows[(32, 2)])
        self.assertGreater(rows[(32, 2)], rows[(32, 3)])
        self.assertGreater(rows[(32, 3)], rows[(32, 4)])
        self.assertGreater(rows[(64, 2)], rows[(64, 3)])


class Checker(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.paper = self.tmp / "paper.md"
        shutil.copy(check_paper.LAYER2_PAPER, self.paper)

    def check(self):
        return check_paper.check(self.paper, must_show=check_paper.MUST_SHOW[check_paper.LAYER2_PAPER])[0]

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_repository_papers_pass(self):
        for paper, tables in check_paper.MUST_SHOW.items():
            fails, n_tables, n_figs = check_paper.check(paper)
            self.assertEqual(fails, [])
            self.assertEqual(n_tables, len(tables))
            self.assertGreater(n_figs, 10)

    def test_missing_table_fails(self):
        text = self.paper.read_text()
        self.paper.write_text(text.replace("<!-- table:spends -->", "", 1))
        self.assertIn("paper does not show model table 'spends'", self.check())

    def test_edited_figure_fails(self):
        text = self.paper.read_text()
        figs = check_paper.FIG_RE.findall(text)
        value, key = figs[0]
        self.paper.write_text(text.replace(f"{value}<!-- fig:{key} -->", f"9{value}<!-- fig:{key} -->", 1))
        fails = self.check()
        self.assertTrue(any(key in f for f in fails), fails)

    def test_edited_table_cell_fails(self):
        text = self.paper.read_text()
        self.paper.write_text(text.replace("| 6,493 |", "| 6,494 |", 1))
        fails = self.check()
        self.assertTrue(any("spends" in f for f in fails), fails)

    def test_unknown_figure_and_bare_marker_fail(self):
        self.paper.write_text(self.paper.read_text() + "\n12<!-- fig:nope -->\n<!-- fig:spends_x -->\n")
        fails = self.check()
        self.assertTrue(any("unknown figure 'nope'" in f for f in fails), fails)
        self.assertTrue(any("no number directly before" in f for f in fails), fails)


if __name__ == "__main__":
    unittest.main()
