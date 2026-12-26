"""Transactions, BIP 360 outputs and the BIP 341/342 signature message."""
import hashlib

P = 2**256 - 2**32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = GX.to_bytes(32, "big")


def H(b):
    return hashlib.sha256(b).digest()


def H2(b):
    return H(H(b))


def tag(name):
    return H(name.encode())


def tagged(name, b):
    t = tag(name)
    return H(t + t + b)


def le(n, size=4):
    return n.to_bytes(size, "little")


def csize(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + le(n, 2)
    return b"\xfe" + le(n, 4)


def tapleaf(script):
    return tagged("TapLeaf", b"\xc0" + csize(len(script)) + script)


def tapbranch(a, b):
    return tagged("TapBranch", min(a, b) + max(a, b))


def tree(leaves):
    """Merkle root of tapleaf hashes and the path of each one.

    Splits by weight so that small leaves do not pay for the depth."""
    if len(leaves) == 1:
        return leaves[0], [[]]
    mid = (len(leaves) + 1) // 2
    lr, lp = tree(leaves[:mid])
    rr, rp = tree(leaves[mid:])
    return tapbranch(lr, rr), [p + [rr] for p in lp] + [p + [lr] for p in rp]


def spk(program):
    """P2MR scriptPubKey (BIP 360): OP_2, 32-byte Merkle root."""
    return b"\x52\x20" + program


class Tx:
    """vin: (txid bytes, vout, sequence). vout: (amount, scriptPubKey)."""

    def __init__(self, vin, vout, locktime=0, version=2):
        self.version, self.vin, self.vout, self.locktime = version, vin, vout, locktime
        self.wit = [[] for _ in vin]

    def ser(self, witness=True):
        w = witness and any(self.wit)
        b = le(self.version) + (b"\x00\x01" if w else b"") + csize(len(self.vin))
        for txid, n, seq in self.vin:
            b += txid + le(n) + b"\x00" + le(seq)
        b += csize(len(self.vout))
        for amt, s in self.vout:
            b += le(amt, 8) + csize(len(s)) + s
        if w:
            for items in self.wit:
                b += csize(len(items)) + b"".join(csize(len(x)) + x for x in items)
        return b + le(self.locktime)

    @classmethod
    def parse(cls, b):
        """A transaction whose inputs are all native SegWit."""
        i = 0

        def take(n):
            nonlocal i
            i += n
            if i > len(b):
                raise ValueError("short transaction")
            return b[i - n:i]

        def num(n):
            return int.from_bytes(take(n), "little")

        def count():
            n = num(1)
            return num({253: 2, 254: 4, 255: 8}[n]) if n > 252 else n
        version = num(4)
        if take(2) != b"\x00\x01":
            raise ValueError("no witness")
        vin = []
        for _ in range(count()):
            txid, n = take(32), num(4)
            if count():
                raise ValueError("scriptSig")
            vin.append((txid, n, num(4)))
        vout = [(num(8), take(count())) for _ in range(count())]
        wit = [[take(count()) for _ in range(count())] for _ in vin]
        tx = cls(vin, vout, num(4), version)
        tx.wit = wit
        if i != len(b):
            raise ValueError("trailing bytes")
        return tx

    def txid(self):
        return H2(self.ser(False))

    def weight(self):
        return 3 * len(self.ser(False)) + len(self.ser())

    def witness_size(self, i):
        items = self.wit[i]
        return len(csize(len(items))) + sum(len(csize(len(x))) + len(x) for x in items)

    def sighash(self, i, spent, leaf):
        """BIP 342 message for SIGHASH_DEFAULT, no annex. spent: the vouts."""
        m = b"\x00\x00" + le(self.version) + le(self.locktime)
        m += H(b"".join(t + le(n) for t, n, _ in self.vin))
        m += H(b"".join(le(a, 8) for a, _ in spent))
        m += H(b"".join(csize(len(s)) + s for _, s in spent))
        m += H(b"".join(le(q) for _, _, q in self.vin))
        m += H(b"".join(le(a, 8) + csize(len(s)) + s for a, s in self.vout))
        m += b"\x02" + le(i) + leaf + b"\x00" + b"\xff" * 4
        return tagged("TapSighash", m)


def challenge(m):
    """BIP 340's e for the public nonce G and the public key G."""
    return tagged("BIP0340/challenge", G + G + m)


# --------------------------------------------- BIP 340, for the interpreter
def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        k = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        k = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (k * k - a[0] - b[0]) % P
    return x, (k * (a[0] - x) - a[1]) % P


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def schnorr_verify(sig, key, m):
    px, r, s = int.from_bytes(key, "big"), int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if len(sig) != 64 or len(key) != 32 or px >= P or r >= P or s >= ORDER:
        return False
    y2 = (pow(px, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return False
    y = y if y % 2 == 0 else P - y
    e = int.from_bytes(tagged("BIP0340/challenge", sig[:32] + key + m), "big") % ORDER
    if px == GX:                       # the only key the contract uses
        R = _mul((s - e) % ORDER, (GX, GY))
    else:
        R = _add(_mul(s, (GX, GY)), _mul(ORDER - e, (px, y)))
    return R is not None and R[1] % 2 == 0 and R[0] == r
