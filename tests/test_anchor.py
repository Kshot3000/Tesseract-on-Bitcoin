#!/usr/bin/env python3
"""Tests for experiment/anchor_btc.py (issue #3 slice 5). No node needed;
the real-node rollback run is experiment/regtest_anchor.py."""
import multiprocessing as mp
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiment"))
import anchor_btc as a  # noqa: E402
import wots_btc as w  # noqa: E402

SIGHASH_1 = b"\x11" * 32
SIGHASH_2 = b"\x22" * 32  # a different transaction: the dangerous second signature


def make_wallet(td):
    state, anchored = Path(td) / "wallet", Path(td) / "anchor"
    wallet_id = a.load_or_create_wallet_id(state)
    return state, a.FileLeafAnchor.enroll(anchored, wallet_id), wallet_id


def rollback(state, snapshot):
    """Restore the wallet state directory from a pre-signing snapshot."""
    shutil.rmtree(state)
    shutil.copytree(snapshot, state)


def _race_worker(state, anchor_dir, wallet_id, secret, pub_seed, sighash, barrier, out):
    signer = w.OneTimeSigner(state, secret, pub_seed)
    anchored = a.AnchoredSigner(signer, a.FileLeafAnchor(anchor_dir), wallet_id)
    barrier.wait()
    try:
        out.put(("signed", anchored.sign_sighash(sighash).hex()))
    except Exception as e:  # noqa: BLE001 - the test counts refusals by type
        out.put((type(e).__name__, str(e)))


class TestAnchor(unittest.TestCase):
    def test_rolled_back_wallet_cannot_resign(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            snapshot = Path(td) / "backup"
            shutil.copytree(state, snapshot)  # backup taken before signing
            sig = a.AnchoredSigner(s, anchor, wallet_id).sign_sighash(SIGHASH_1)
            self.assertTrue(w.wots_verify(
                s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, SIGHASH_1), sig))

            rollback(state, snapshot)
            restored = w.OneTimeSigner(state, s.secret, s.pub_seed)
            with self.assertRaises(a.LeafAlreadyReserved) as cm:
                a.AnchoredSigner(restored, anchor, wallet_id).sign_sighash(SIGHASH_2)
            self.assertIn("rollback", str(cm.exception))
            # Even re-signing the same transaction is refused: the anchor
            # holds leaf identities, not intentions.
            with self.assertRaises(a.LeafAlreadyReserved):
                a.AnchoredSigner(restored, anchor, wallet_id).sign_sighash(SIGHASH_1)

    def test_unanchored_control_rollback_does_resign(self):
        # The gap being closed, pinned: without the anchor a restored
        # state directory releases a second, valid signature.
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "wallet"
            s = w.OneTimeSigner.generate(state)
            snapshot = Path(td) / "backup"
            shutil.copytree(state, snapshot)
            s.sign_sighash(SIGHASH_1)
            rollback(state, snapshot)
            second = w.OneTimeSigner(state, s.secret, s.pub_seed).sign_sighash(SIGHASH_2)
            self.assertTrue(w.wots_verify(
                s.pub_seed, s.pk, w.sighash_digest(s.pub_seed, SIGHASH_2), second))

    def test_unavailable_anchor_means_no_signature(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            shutil.rmtree(anchor.dir)  # anchor gone after startup
            with self.assertRaises(a.AnchorUnavailable):
                a.AnchoredSigner(s, anchor, wallet_id).sign_sighash(SIGHASH_1)
            # And the leaf was not claimed locally either: nothing signed.
            self.assertFalse((state / f"used-{s.leaf_id}").exists())
            with self.assertRaises(a.AnchorUnavailable):
                a.FileLeafAnchor(Path(td) / "never-enrolled")

    def test_wrong_wallet_identity_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            with self.assertRaises(a.WrongKey):
                a.AnchoredSigner(s, anchor, b"\x99" * 32).sign_sighash(SIGHASH_1)
            with self.assertRaises(a.WrongKey):
                a.FileLeafAnchor.enroll(anchor.dir, b"\x99" * 32)
            # The enrolled wallet itself is unaffected.
            self.assertEqual(
                len(a.AnchoredSigner(s, anchor, wallet_id).sign_sighash(SIGHASH_1)), 560)

    def test_local_history_the_anchor_never_saw_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            s.sign_sighash(SIGHASH_1)  # signed unanchored, before enrollment discipline
            with self.assertRaises(a.UnanchoredHistory):
                a.AnchoredSigner(s, anchor, wallet_id).sign_sighash(SIGHASH_2)

    def test_crash_between_reservation_and_signature_burns_the_leaf(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            anchored = a.AnchoredSigner(s, anchor, wallet_id)

            def crash(_sighash):
                raise RuntimeError("simulated crash after anchor reservation")

            s.sign_sighash = crash  # anchor advances, signature never exists
            with self.assertRaises(RuntimeError):
                anchored.sign_sighash(SIGHASH_1)
            self.assertTrue(anchor.is_reserved(wallet_id, s.leaf_id))
            self.assertFalse((state / f"used-{s.leaf_id}").exists())
            again = w.OneTimeSigner(state, s.secret, s.pub_seed)
            with self.assertRaises(a.LeafAlreadyReserved):
                a.AnchoredSigner(again, anchor, wallet_id).sign_sighash(SIGHASH_1)

    def test_cloned_signers_racing_one_leaf_release_exactly_one_signature(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            s = w.OneTimeSigner.generate(state)
            n = 8
            ctx = mp.get_context("fork")
            barrier, out = ctx.Barrier(n), ctx.Queue()
            clones = []
            for i in range(n):
                clone_state = Path(td) / f"clone-{i}"  # each clone its own image
                shutil.copytree(state, clone_state)
                clones.append(ctx.Process(
                    target=_race_worker,
                    args=(str(clone_state), str(anchor.dir), wallet_id, s.secret,
                          s.pub_seed, bytes([i + 1]) * 32, barrier, out)))
            for p in clones:
                p.start()
            results = [out.get(timeout=60) for _ in clones]
            for p in clones:
                p.join(timeout=60)
                self.assertEqual(p.exitcode, 0)
            signed = [r for r in results if r[0] == "signed"]
            self.assertEqual(len(signed), 1, results)
            self.assertTrue(all(r[0] == "LeafAlreadyReserved"
                                for r in results if r[0] != "signed"), results)
            self.assertEqual(anchor.used_leaves(wallet_id), [s.leaf_id])

    def test_used_set_is_per_leaf_and_directories_must_be_separate(self):
        with tempfile.TemporaryDirectory() as td:
            state, anchor, wallet_id = make_wallet(td)
            one, two = w.OneTimeSigner.generate(state), w.OneTimeSigner.generate(state)
            a.AnchoredSigner(one, anchor, wallet_id).sign_sighash(SIGHASH_1)
            # Leaves are unordered: spending one never blocks another.
            self.assertEqual(
                len(a.AnchoredSigner(two, anchor, wallet_id).sign_sighash(SIGHASH_2)), 560)
            self.assertEqual(len(anchor.used_leaves(wallet_id)), 2)
            inside = a.FileLeafAnchor.enroll(state / "anchor", wallet_id)
            with self.assertRaises(a.AnchorError):
                a.AnchoredSigner(w.OneTimeSigner.generate(state), inside, wallet_id)


if __name__ == "__main__":
    unittest.main()
