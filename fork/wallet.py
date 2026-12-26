"""What a wallet needs for the fork: SHRINCS keys, P2MR scripts, and rescues of old coins.

Test tool. The SHRINCS signer is the BIP authors' demonstration code, which is
slow and not hardened. Never use it with real keys."""
import hashlib
import hmac
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "fork/reference"), str(ROOT / "l2")]
import shrincs  # noqa: E402
from tx import GX, GY, ORDER, H, Tx, _mul, csize, le, spk, tagged, tapleaf  # noqa: E402

CHUNK = 520
ALL = 1
DROP, SHA256, EQUALVERIFY, CHECKSHRINCS = b"\x75", b"\xa8", b"\x88", b"\xbb"
CONTROL = b"\xc1"
HARD = 1 << 31


def push(b):
    assert 1 < len(b) < 76
    return bytes([len(b)]) + b


# ------------------------------------------------------------------ SHRINCS
class Key:
    """A SHRINCS key that counts its signatures. A real wallet must store the
    new count durably before it lets a signature out."""

    def __init__(self, label, depth=40):
        seed = hashlib.shake_256(b"Tesseract fork test key: " + label.encode()).digest(48)
        self.secret, self.public = shrincs.shrincs_keygen(seed, bytes([0, depth]))
        self.count = 0

    def sign(self, message, fallback=False):
        sig = shrincs.shrincs_sign(message, b"", self.secret, None if fallback else self.count, None)
        assert isinstance(sig, bytes)
        self.count += not fallback
        return sig


def chunks(sig, hash_type=0):
    """The witness items for one signature, last piece first."""
    blob = bytes([hash_type]) + sig
    return [blob[i:i + CHUNK] for i in range(0, len(blob), CHUNK)][::-1]


def single(key):
    return push(key) + CHECKSHRINCS


def two_of_three(a, b, c):
    to_alt, from_alt, add, two, numequal = b"\x6b", b"\x6c", b"\x93", b"\x52", b"\x9c"
    return single(a) + to_alt + single(b) + to_alt + single(c) + (from_alt + add) * 2 + two + numequal


def hybrid(curve_key, key):
    return push(curve_key) + b"\xad" + single(key)       # OP_CHECKSIGVERIFY, then SHRINCS


def address(leaf):
    """The output script of a P2MR address with one leaf."""
    return spk(tapleaf(leaf))


# ------------------------------------------------------------- transactions
class ForkTx(Tx):
    """A transaction that may also spend old coins, which use a scriptSig."""

    def __init__(self, vin, vout, **kw):
        super().__init__(vin, vout, **kw)
        self.sigs = [b""] * len(vin)

    def ser(self, witness=True):
        b = super().ser(witness)
        empty = b"".join(t + le(n) + b"\x00" + le(q) for t, n, q in self.vin)
        full = b"".join(t + le(n) + csize(len(s)) + s + le(q) for (t, n, q), s in zip(self.vin, self.sigs))
        return b.replace(empty, full, 1)

    def adopt(self, raw):
        """Take over the scriptSigs and witnesses of a signed copy."""
        i = 6                                            # version, marker and flag
        assert raw[4:6] == b"\x00\x01"

        def take(n):
            nonlocal i
            i += n
            return raw[i - n:i]

        def count():
            n = take(1)[0]
            return n if n < 253 else int.from_bytes(take({253: 2, 254: 4}[n]), "little")
        for k in range(count()):
            take(36)
            self.sigs[k] = take(count()) or self.sigs[k]
            take(4)
        for _ in range(count()):
            take(8)
            take(count())
        for k in range(len(self.vin)):
            items = [take(count()) for _ in range(count())]
            self.wit[k] = items or self.wit[k]
        return self

    def message(self, i, spent, leaf, hash_type=0):
        """What a P2MR input signs: BIP 342's message, for hash types DEFAULT and ALL."""
        assert hash_type in (0, ALL)
        if not hash_type:
            return self.sighash(i, spent, tapleaf(leaf))
        m = b"\x00" + bytes([hash_type]) + le(self.version) + le(self.locktime)
        m += H(b"".join(t + le(n) for t, n, _ in self.vin))
        m += H(b"".join(le(a, 8) for a, _ in spent))
        m += H(b"".join(csize(len(s)) + s for _, s in spent))
        m += H(b"".join(le(q) for _, _, q in self.vin))
        m += H(b"".join(le(a, 8) + csize(len(s)) + s for a, s in self.vout))
        return tagged("TapSighash", m + b"\x02" + le(i) + tapleaf(leaf) + b"\x00" + b"\xff" * 4)


def schnorr_sign(d, m):
    """BIP 340 with a fixed nonce rule. Tests only."""
    pt = _mul(d, (GX, GY))
    d = d if pt[1] % 2 == 0 else ORDER - d
    k = int.from_bytes(H(b"nonce" + d.to_bytes(32, "big") + m), "big") % ORDER
    r = _mul(k, (GX, GY))
    k = k if r[1] % 2 == 0 else ORDER - k
    rx, px = r[0].to_bytes(32, "big"), pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged("BIP0340/challenge", rx + px + m), "big") % ORDER
    return rx + ((k + e * d) % ORDER).to_bytes(32, "big")


# ------------------------------------------------------------------ BIP 32
ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for ch in s.encode():
        n = n * 58 + ALPHABET.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    assert H(H(b[:-4]))[:4] == b[-4:]
    return b[:-4]


def b58encode(b):
    b += H(H(b))[:4]
    n, out = int.from_bytes(b, "big"), b""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r:r + 1] + out
    return out.decode()


def public(k):
    x, y = _mul(int.from_bytes(k, "big"), (GX, GY))
    return bytes([2 + y % 2]) + x.to_bytes(32, "big")


class Extended:
    def __init__(self, key, chain):
        self.key, self.chain = key, chain

    @classmethod
    def parse(cls, text):
        b = b58decode(text)
        assert len(b) == 78 and b[45] == 0
        return cls(b[46:], b[13:45])

    def child(self, i):
        data = (b"\x00" + self.key if i & HARD else public(self.key)) + i.to_bytes(4, "big")
        h = hmac.new(self.chain, data, hashlib.sha512).digest()
        k = (int.from_bytes(h[:32], "big") + int.from_bytes(self.key, "big")) % ORDER
        return Extended(k.to_bytes(32, "big"), h[32:])

    def path(self, *steps):
        x = self
        for i in steps:
            x = x.child(i)
        return x

    def wif(self):
        return b58encode(b"\xef" + self.key + b"\x01")   # test networks


# ------------------------------------------------------------------ rescue
def hash_secret(*shown):
    """For addresses that hide a public key or a script behind a hash."""
    return b"\x01" + b"".join(H(x) for x in shown)


def extended_secret(parent):
    """For any address of a seed wallet: the key just above the last hardened step."""
    return b"\x02" + parent.key + parent.chain


def path_hint(hardened, steps, taproot=False):
    return (hardened | HARD).to_bytes(4, "big") + bytes([len(steps)]) + b"".join(
        s.to_bytes(4, "big") for s in steps) + bytes([taproot])


def promise(secret, key):
    return DROP + SHA256 + push(H(secret)) + EQUALVERIFY + push(key) + CHECKSHRINCS
