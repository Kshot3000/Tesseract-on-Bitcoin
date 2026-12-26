"""Hash-based keys: one-time signatures and a Merkle tree of them.

One-time signature: Winternitz over plain SHA-256, n = 32, w = 16. A key is
67 chains of 15 hashes: 64 for the digits of a 32-byte message, 3 for the
checksum. Signing twice with one key lets others forge (section 13 of
the paper), so every signer here writes down what it is about to sign, on disk,
before the signature exists, and refuses anything else for that key.

* ``Wallet``   Bitcoin outputs: one P2MR output, one key.
* ``Account``  layer 2 accounts: 1,024 keys under one Merkle root. The
               account's nonce, kept by the ledger, picks the key.
"""
import hashlib
import os
from pathlib import Path

CHAINS, W1, HEIGHT = 67, 15, 10


def H(b):
    return hashlib.sha256(b).digest()


def digits(m):
    if len(m) != 32:
        raise ValueError("a message is 32 bytes")
    d = [n for b in m for n in (b >> 4, b & 15)]
    c = 64 * W1 - sum(d)
    return d + [c >> 8, (c >> 4) & 15, c & 15]


def _start(seed, index, i):
    return H(b"tesseract/btc/chain" + seed + index.to_bytes(4, "big") + bytes([i]))


def _run(x, n):
    for _ in range(n):
        x = hashlib.sha256(x).digest()
    return x


def fold(ends):
    """Public key of one one-time key: its chain ends, hashed in order."""
    k = ends[0]
    for e in ends[1:]:
        k = H(k + e)
    return k


def one_time_public(seed, index):
    return fold([_run(_start(seed, index, i), W1) for i in range(CHAINS)])


def _sign(seed, index, m):
    return [_run(_start(seed, index, i), d) for i, d in enumerate(digits(m))]


def recover(sig, m):
    """The public key a signature belongs to (verification = compare it)."""
    return fold([_run(s, W1 - d) for s, d in zip(sig, digits(m), strict=True)])


class Reuse(Exception):
    """A second message for a one-time key."""


class Journal:
    """What each one-time key has signed. Written and synced before signing.

    ``path=None`` keeps it in memory, for tests. Restoring an old copy of the
    file forgets signatures: see experiment/anchor_btc.py for the anchor that
    stops that."""

    def __init__(self, path=None):
        self.path, self.seen = Path(path) if path else None, {}
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                key, m = line.split()
                if self.seen.setdefault(key, m) != m:
                    raise Reuse(f"journal holds two messages for {key}")

    def claim(self, key, m):
        old = self.seen.get(key)
        if old is not None:
            if old != m.hex():
                raise Reuse(f"key {key[:16]} already signed something else")
            return
        if self.path:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, f"{key} {m.hex()}\n".encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        self.seen[key] = m.hex()


class Account:
    def __init__(self, seed, journal=None):
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self.seed, self.journal = seed, journal or Journal()
        self.levels = [[one_time_public(seed, i) for i in range(1 << HEIGHT)]]
        while len(self.levels[-1]) > 1:
            row = self.levels[-1]
            self.levels.append([H(row[i] + row[i + 1]) for i in range(0, len(row), 2)])
        self.root = self.levels[-1][0]

    def path(self, index):
        return [self.levels[h][(index >> h) ^ 1] for h in range(HEIGHT)]

    def sign(self, index, m, leaving=False):
        """One signature for key ``index``; the same message may be repeated.

        The last key is kept for taking everything out: after it the account
        can never sign again, and what it holds would be stuck."""
        if not 0 <= index < 1 << HEIGHT:
            raise ValueError("the account has used all its keys")
        if index == (1 << HEIGHT) - 1 and not leaving:
            raise ValueError("the last key is kept for leaving")
        self.journal.claim(f"{self.root.hex()}:{index}", m)
        return _sign(self.seed, index, m)


class Wallet:
    """Bitcoin side: every address is a fresh one-time key."""

    def __init__(self, seed, journal=None):
        self.seed, self.journal, self.next = H(b"tesseract/btc/wallet" + seed), journal or Journal(), 0

    def new_key(self):
        self.next += 1
        return self.next - 1, one_time_public(self.seed, self.next - 1)

    def sign(self, index, m):
        self.journal.claim(f"wallet:{H(self.seed).hex()}:{index}", m)
        return _sign(self.seed, index, m)
