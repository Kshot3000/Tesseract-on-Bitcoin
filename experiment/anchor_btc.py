#!/usr/bin/env python3
"""External monotonic anchor for the Bitcoin WOTS+ one-time signer.

The problem (white paper section 13, issue #3 slice 5): ``OneTimeSigner``
in ``wots_btc.py`` claims a leaf in the wallet's own state directory
before signing, so a crash cannot reopen it -- but restoring that
directory from an older backup or VM image can. The restored wallet
honestly believes the leaf is unused, and a second signature hands an
attacker the key (median 2^29.2 forging attempts at n=16, section 13).

The fix is Tesseract's, decided 2026-12-10 and implemented there for
hash-KES in ``src/anchor.rs`` (PR #222): the part of the signing state
that must never go backwards lives *outside* the restorable image, is
bound to the key identity, is advanced write-ahead before a signature
is released, and fails closed on any doubt. Rotation onto a newly
enrolled anchor is the recovery for mismatch or loss, never the
primary defense.

One honest adaptation. Tesseract's hash-KES positions are ordered, so
its anchor is a scalar high-water mark, ``(period, offset)``. Bitcoin
leaves here are not ordered: each leaf is its own random WOTS+ key,
created and spent in any order, so there is no position to be "above".
The monotonic state is therefore an append-only *set* of reserved
leaf identities (``leaf_id = SHA-256(pub_seed || pk)``), bound to one
enrolled wallet identity. It only grows; a leaf in the set can never
be signed again, and markers are never pruned (a confirmed spend can
reorg, and an unconfirmed one is exactly the replace-by-fee case).
The cost is one small marker per leaf ever signed.

Signing order, and what each failure means:

1. Anchor already has the leaf -> refuse. If the local state does not,
   the wallet was rolled back or crashed after reserving; either way
   the leaf is burned.
2. Local state has the leaf but the anchor does not -> refuse. A
   signature may have been released unanchored, so neither state
   bounds the other (Tesseract's ``UnanchoredHistory`` rule).
3. Reserve on the anchor, atomically (``O_EXCL``), fsynced, *before*
   the local claim and before the signature exists. Of any number of
   cloned signers racing one leaf, exactly one wins the reservation.
4. Only then claim locally and sign. A crash between 3 and 4 loses
   the leaf safely; it never reopens it.

Anchor unavailable, corrupt, or enrolled for a different wallet is
always a refusal, never a guess and never an unanchored signature.

Limits, stated plainly, same as Tesseract's: ``FileLeafAnchor`` is a
reference adapter. It enforces that the anchor directory is not inside
the wallet state (or vice versa), but whether it is truly outside the
restorable image -- a separate machine, a TPM/HSM counter store, an
append-only witness -- is a property of the deployment, not of this
code. A backup that restores both directories together defeats it.
And software consulting an anchor cannot stop a malicious holder of
an exportable leaf secret from signing around it; that needs
non-exportable keys or signing through the anchor. [Gap]

The unanchored ``OneTimeSigner`` remains, labelled as what it is:
crash-safe, rollback-unsafe.

Composing with the Rust crate: Claude's work-in-progress branch
(``ccr-900e87f3-nbyo3d``, not on main) has ``src/leafbook.rs``, a local
append-only journal whose ``reserve`` issues the ``Permit`` a key needs
to sign, and whose own docstring names the rollback it cannot catch.
This anchor is that missing half, and the contract is deliberately
identity-agnostic -- it reserves opaque 32-byte leaf identities -- so
the crate can wrap it by reserving on the anchor *before*
``LeafBook::reserve`` and treating any anchor refusal as no permit.
That order also covers a race the journal alone has: two processes
that both opened the journal before either reserved can both append
the same key and both get permits (the journal only notices the
duplicate on reopen), while the anchor's ``O_EXCL`` reservation has
exactly one winner. One seam to settle when the crate lands: the
identities differ -- Python's ``leaf_id`` is ``SHA-256(pub_seed ||
pk)``, the crate's ``key_id`` is a framed hash of its public key, and
the two WOTS+ constructions are not byte-identical either. The anchor
does not care, as long as one wallet always presents the same identity
for the same leaf; mixing identities for one leaf would defeat it.

Research prototype, test coins only. Python 3.10+, standard library
only.
"""
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wots_btc as w  # noqa: E402


class AnchorError(RuntimeError):
    """Every anchor refusal is fail-closed: no signature may follow it."""


class AnchorUnavailable(AnchorError):
    """The anchor could not be reached, read, or durably written."""


class WrongKey(AnchorError):
    """The anchor is enrolled for a different wallet identity."""


class LeafAlreadyReserved(AnchorError, w.ReuseRefused):
    """The anchor's used set already holds this leaf."""


class UnanchoredHistory(AnchorError):
    """Local state signed a leaf the anchor never reserved."""


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load_or_create_wallet_id(state_dir):
    """The wallet's public identity, persisted with the wallet state.

    Random 32 bytes, not a secret. A rollback restores the same
    identity, which is the point: the restored wallet still answers to
    the same anchor. Losing the state entirely mints a new identity,
    which the old anchor refuses as ``WrongKey`` -- recovery is
    rotation onto a newly enrolled anchor, with new leaves.
    """
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = state_dir / "wallet-id"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        wallet_id = bytes.fromhex(path.read_text().strip())
        if len(wallet_id) != 32:
            raise AnchorError("corrupt wallet identity; refusing to guess") from None
        return wallet_id
    wallet_id = secrets.token_bytes(32)
    with os.fdopen(fd, "w") as f:
        f.write(wallet_id.hex() + "\n")
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(state_dir)
    return wallet_id


class FileLeafAnchor:
    """Reference adapter: one enrolled wallet, an append-only used set.

    ``reserve`` is atomic across processes on one filesystem
    (``O_EXCL``) and durable before it returns (file and directory
    fsynced). See the module docstring for what a deployment adapter
    must add: real separation from the restorable image.
    """

    def __init__(self, anchor_dir):
        self.dir = Path(anchor_dir)
        self._enrolled_id()  # opening a missing/corrupt anchor fails here

    @classmethod
    def enroll(cls, anchor_dir, wallet_id):
        if len(wallet_id) != 32:
            raise AnchorError("wallet identity must be 32 bytes")
        anchor_dir = Path(anchor_dir)
        (anchor_dir / "leaves").mkdir(parents=True, exist_ok=True, mode=0o700)
        path = anchor_dir / "enrollment"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            anchor = cls(anchor_dir)
            anchor._check(wallet_id)  # same wallet re-enrolling is fine
            return anchor
        with os.fdopen(fd, "w") as f:
            f.write(wallet_id.hex() + "\n")
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(anchor_dir)
        return cls(anchor_dir)

    def _enrolled_id(self):
        try:
            enrolled = bytes.fromhex((self.dir / "enrollment").read_text().strip())
        except (OSError, ValueError) as e:
            raise AnchorUnavailable(f"anchor enrollment unreadable: {e}") from None
        if len(enrolled) != 32:
            raise AnchorUnavailable("anchor enrollment is corrupt")
        return enrolled

    def _check(self, wallet_id):
        # Re-read on every use: an anchor that vanished or was swapped
        # since startup must refuse, not sign from memory.
        if not secrets.compare_digest(self._enrolled_id(), wallet_id):
            raise WrongKey("anchor is enrolled for a different wallet identity")

    @staticmethod
    def _leaf_path_name(leaf_id):
        if len(leaf_id) != 64 or any(c not in "0123456789abcdef" for c in leaf_id):
            raise AnchorError("leaf identity must be a SHA-256 hex digest")
        return leaf_id

    def is_reserved(self, wallet_id, leaf_id):
        self._check(wallet_id)
        return (self.dir / "leaves" / self._leaf_path_name(leaf_id)).exists()

    def used_leaves(self, wallet_id):
        self._check(wallet_id)
        return sorted(p.name for p in (self.dir / "leaves").iterdir())

    def reserve(self, wallet_id, leaf_id, commitment=b""):
        """Atomically add a leaf to the used set, durable before return."""
        self._check(wallet_id)
        leaves = self.dir / "leaves"
        try:
            fd = os.open(leaves / self._leaf_path_name(leaf_id),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise LeafAlreadyReserved(
                f"anchor already holds leaf {leaf_id[:16]}; refusing a second signature"
            ) from None
        except OSError as e:
            raise AnchorUnavailable(f"anchor reservation failed: {e}") from None
        with os.fdopen(fd, "wb") as f:
            f.write(commitment)
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(leaves)


class AnchoredSigner:
    """A ``OneTimeSigner`` that must win the anchor before it signs."""

    def __init__(self, signer, anchor, wallet_id):
        if isinstance(anchor, FileLeafAnchor):
            state, anchored = signer.state_dir.resolve(), anchor.dir.resolve()
            if state == anchored or state in anchored.parents or anchored in state.parents:
                raise AnchorError(
                    "anchor and wallet state must be separate directories: "
                    "a rollback of one must not be a rollback of both")
        self.signer = signer
        self.anchor = anchor
        self.wallet_id = wallet_id

    def __getattr__(self, name):  # leaf_id, leaf_key, pub_seed, pk, ...
        return getattr(self.signer, name)

    def sign_sighash(self, sighash):
        s = self.signer
        local = (s.state_dir / f"used-{s.leaf_id}").exists()
        if self.anchor.is_reserved(self.wallet_id, s.leaf_id):
            where = ("wallet state agrees" if local else
                     "wallet state does not have it: rollback, or a crash "
                     "after reserving -- the leaf is burned either way")
            raise LeafAlreadyReserved(
                f"anchor already holds leaf {s.leaf_id[:16]} ({where}); "
                "refusing a second signature")
        if local:
            raise UnanchoredHistory(
                f"wallet state signed leaf {s.leaf_id[:16]} but the anchor "
                "never reserved it; a signature may have been released "
                "unanchored, so signing stops")
        # Write-ahead: the anchor advances before the signature exists.
        self.anchor.reserve(self.wallet_id, s.leaf_id, w.sha256(sighash))
        return s.sign_sighash(sighash)
