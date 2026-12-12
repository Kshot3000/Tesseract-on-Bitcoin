#!/usr/bin/env python3
"""Tests for experiment/wots_btc.py. No node needed; the real-node run is
experiment/regtest_pq.py, gated on a Bitcoin Core binary."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiment"))
import wots_btc as w  # noqa: E402

# BIP 341 wallet test vectors (bitcoin/bips, bip-0341/wallet-test-vectors.json).
VEC_TX = (
    "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7"
    "cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f5833843336892"
    "28c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7"
    "eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd"
    "3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32ac"
    "d050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c940100000000"
    "00000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb"
    "6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b0000000019"
    "76a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff"
    "670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d"
)
VEC_PREVOUTS = [
    (420000000, "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"),
    (462000000, "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"),
    (294000000, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"),
    (504000000, "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e"),
    (630000000, "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605"),
    (378000000, "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc"),
    (672000000, "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831"),
    (546000000, "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5"),
    (588000000, "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220"),
]


def make_spend(state_dir, outputs=None):
    """A signed PQ spend of a made-up prevout, for validator tests."""
    signer = w.OneTimeSigner.generate(state_dir)
    script = w.pq_leaf_script(signer.leaf_key)
    spk, control = w.taproot_output(script)
    tx = {
        "version": 2, "locktime": 0,
        "inputs": [{"txid": "11" * 32, "vout": 0, "sequence": 0xFFFFFFFD, "witness": []}],
        "outputs": outputs or [
            {"value": 60_000, "script": b"\x51\x20" + b"\x22" * 32},
            {"value": 39_000, "script": b"\x51\x20" + b"\x33" * 32},
        ],
    }
    prevouts = [(100_000, spk)]
    sighash = w.tap_sighash(tx, 0, prevouts, leaf_hash=w.tapleaf_hash(script))
    sig = signer.sign_sighash(sighash)
    tx["inputs"][0]["witness"] = [sig[:w.SIG_SPLIT], sig[w.SIG_SPLIT:], script, control]
    return signer, tx, prevouts


class TestBip341Anchors(unittest.TestCase):
    def test_leaf_hash_tweak_and_control_block(self):
        script = bytes.fromhex(
            "20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac")
        internal = bytes.fromhex(
            "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")
        self.assertEqual(
            w.tapleaf_hash(script).hex(),
            "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21")
        spk, control = w.taproot_output(script, internal)
        self.assertEqual(
            spk.hex(),
            "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3")
        self.assertEqual(
            control.hex(),
            "c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")

    def test_keypath_sighashes_match_published_vectors(self):
        tx = w.parse_tx(bytes.fromhex(VEC_TX))
        prev = [(v, bytes.fromhex(s)) for v, s in VEC_PREVOUTS]
        self.assertEqual(
            w.tap_sighash(tx, 3, prev, hash_type=1).hex(),
            "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669")
        self.assertEqual(
            w.tap_sighash(tx, 4, prev, hash_type=0).hex(),
            "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef")

    def test_parse_serialize_roundtrip(self):
        raw = bytes.fromhex(VEC_TX)
        self.assertEqual(w.serialize_tx(w.parse_tx(raw), witness=False), raw)


class TestWots(unittest.TestCase):
    def test_checksum_digits_match_tesseract(self):
        # Same cases as Tesseract src/wots.rs tests.
        self.assertEqual(w.digits(bytes(16))[32:], [1, 14, 0])
        d = w.digits(b"\xff" * 16)
        self.assertTrue(all(x == 15 for x in d[:32]))
        self.assertEqual(d[32:], [0, 0, 0])

    def test_sign_verify_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            s = w.OneTimeSigner.generate(td)
            sig = s.sign_sighash(b"\x11" * 32)
            self.assertEqual(len(sig), 560)
            self.assertTrue(w.wots_verify(s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, b"\x11" * 32), sig))
            self.assertFalse(w.wots_verify(s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, b"\x12" * 32), sig))
            flipped = bytes([sig[0] ^ 1]) + sig[1:]
            self.assertFalse(w.wots_verify(s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, b"\x11" * 32), flipped))
            self.assertFalse(w.wots_verify(s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, b"\x11" * 32), bytes(560)))
            self.assertFalse(w.wots_verify(s.pub_seed, s.pk, bytes(16), sig[:-1]))

    def test_key_material_and_sighash_lengths_are_enforced(self):
        # Slice-2 review: generate() made the right sizes, but the
        # constructor and helpers accepted anything.
        for secret, ps in ((b"", bytes(16)), (bytes(31), bytes(16)),
                           (bytes(32), bytes(15)), (bytes(32), bytes(17))):
            with self.assertRaises(ValueError):
                w.wots_public_key(secret, ps)
            with self.assertRaises(ValueError):
                w.wots_sign(secret, ps, bytes(16))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                w.OneTimeSigner(td, b"short", bytes(16))
        with self.assertRaises(ValueError):
            w.sighash_digest(bytes(16), bytes(31))
        with self.assertRaises(ValueError):
            w.sighash_digest(bytes(15), bytes(32))

    def test_second_signature_is_refused_even_after_restart(self):
        with tempfile.TemporaryDirectory() as td:
            s = w.OneTimeSigner.generate(td)
            s.sign_sighash(b"\x11" * 32)
            with self.assertRaises(w.ReuseRefused):
                s.sign_sighash(b"\x22" * 32)
            # A fresh process/object over the same state dir refuses too.
            again = w.OneTimeSigner(td, s.secret, s.pub_seed)
            with self.assertRaises(w.ReuseRefused):
                again.sign_sighash(b"\x11" * 32)


class TestValidator(unittest.TestCase):
    def test_valid_spend_and_sizes(self):
        with tempfile.TemporaryDirectory() as td:
            _, tx, prev = make_spend(td)
            ok, _ = w.validate_pq_spend(w.serialize_tx(tx), 0, prev)
            self.assertTrue(ok)
            wit = tx["inputs"][0]["witness"]
            self.assertTrue(all(len(x) <= 520 for x in wit))  # BIP 342 element limit
            # 1 + (3+272) + (3+288) + (1+34) + (1+33)
            self.assertEqual(w.witness_bytes(wit), 636)

    def test_forged_tampered_and_redirected_spends_fail(self):
        with tempfile.TemporaryDirectory() as td:
            _, tx, prev = make_spend(td)
            raw = w.serialize_tx(tx)
            # Forged: well-formed zero signature.
            forged = w.parse_tx(raw)
            forged["inputs"][0]["witness"][0] = bytes(w.SIG_SPLIT)
            forged["inputs"][0]["witness"][1] = bytes(w.SIG_BYTES - w.SIG_SPLIT)
            self.assertFalse(w.validate_pq_spend(w.serialize_tx(forged), 0, prev)[0])
            # Tampered: one bit of the real signature.
            bad = w.parse_tx(raw)
            a = bad["inputs"][0]["witness"][0]
            bad["inputs"][0]["witness"][0] = bytes([a[0] ^ 1]) + a[1:]
            self.assertFalse(w.validate_pq_spend(w.serialize_tx(bad), 0, prev)[0])
            # Redirected: real signature, different output (sighash binds it).
            moved = w.parse_tx(raw)
            moved["outputs"][0]["script"] = b"\x51\x20" + b"\x44" * 32
            self.assertFalse(w.validate_pq_spend(w.serialize_tx(moved), 0, prev)[0])
            # Wrong prevout / malformed bytes refuse, never crash open.
            self.assertFalse(w.validate_pq_spend(raw, 0, [(100_000, b"\x51\x20" + b"\x55" * 32)])[0])
            self.assertFalse(w.validate_pq_spend(b"\x00\x01", 0, prev)[0])


if __name__ == "__main__":
    unittest.main()
