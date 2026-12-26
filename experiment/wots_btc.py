#!/usr/bin/env python3
"""WOTS+ post-quantum spends for Bitcoin: reference prototype.

What this is, exactly:

* The WOTS+ one-time signature from Tesseract (``src/wots.rs``, SHA-256
  instance): n=16 bytes, w=16, 35 hash chains (32 message digits + 3
  checksum digits), the same domain framing
  ``H(u32le(len tag) || tag || for each part: u64le(len part) || part)``
  truncated to 16 bytes for the tweakable hash. Byte-for-byte the same
  construction; no Tesseract key is reused here, and the key address is
  fixed to [0, 0, 0] because each Bitcoin leaf gets its own public seed.
* A Taproot (BIP 341) output whose only leaf is
  ``<pub_seed || wots_pk> OP_SUCCESS80`` with BIP 341's NUMS internal key,
  so there is no known key path. ``OP_SUCCESS80`` is the placeholder a
  soft fork would redefine as a post-quantum signature check.
* The signature signs the actual BIP 341/342 tapscript sighash
  (SIGHASH_DEFAULT, ext_flag=1, tapleaf hash, key_version 0, no code
  separator), compressed to the 16-byte WOTS+ digest with Tesseract's
  message framing. It rides in the witness as two stack elements
  (17 chains, then 18 chains) so each element respects BIP 342's
  520-byte limit even though an OP_SUCCESS script would not be checked
  against it today.
* ``validate_pq_spend`` is the validator a patched node would run. Stock
  Bitcoin Core accepts an OP_SUCCESS leaf unconditionally; that gap is
  the point of the regtest experiment, not a detail to hide.
* Used-leaf bookkeeping that refuses to sign twice with one leaf
  (write-ahead, fail closed), because the white paper's section 13 shows
  a second signature hands the key away.

P2MR (BIP 360) is the output type the paper studies, but no released
Bitcoin Core implements it, so this prototype uses the closest thing a
real node validates today: a Taproot script leaf with a NUMS internal
key. The measured size therefore carries a 33-byte control block where
P2MR would carry 1 byte at depth 0.

PROTOTYPE CRYPTOGRAPHY, research only, test coins only. Nothing here
touches mainnet, and Bitcoin is not quantum-resistant because this file
exists: consensus would have to adopt the signature check in a soft fork.

Python 3.10+, standard library only. The paper's stated next step is a
Rust crate; this slice is Python so the experiment integrates with
Bitcoin Core RPC with no dependencies, and the formats are documented
here so the Rust port has a fixed target.
"""
import hashlib
import os
import secrets
from pathlib import Path

# ---------------------------------------------------------------- hashes
def sha256(b):
    return hashlib.sha256(b).digest()


def tagged_hash(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# ---------------------------------------------------------------- WOTS+
# Tesseract src/wots.rs, Sha256 instance, parameters and framing unchanged.
N = 16
W = 16
LEN1 = 32
LEN2 = 3
LEN = LEN1 + LEN2
ADDR = (0, 0, 0)  # each leaf has its own public seed; see module docstring
SIG_BYTES = LEN * N  # 560
SIG_SPLIT = 17 * N  # 272 bytes, then 288: both under BIP 342's 520


def _h(tag, parts):
    d = hashlib.sha256()
    d.update(len(tag).to_bytes(4, "little"))
    d.update(tag.encode())
    for p in parts:
        d.update(len(p).to_bytes(8, "little"))
        d.update(p)
    return d.digest()


def _th(tag, pub_seed, addr, data):
    a = b"".join(x.to_bytes(8, "little") for x in addr)
    return _h(tag, [pub_seed, a, *data])[:N]


def _sk(secret, i):
    b = b"".join(x.to_bytes(8, "little") for x in (*ADDR, i))
    return _h("tesseract/hkes/wots-sk", [secret, b])[:N]


def _chain(x, start, steps, ps, i):
    for j in range(start, start + steps):
        x = _th("tesseract/hkes/f", ps, (*ADDR, i, j), [x])
    return x


def digits(msg):
    """35 base-16 digits of a 16-byte digest: message, then checksum."""
    if len(msg) != N:
        raise ValueError("digest must be 16 bytes")
    d = []
    for byte in msg:
        d += [byte >> 4, byte & 15]
    csum = sum(W - 1 - x for x in d)
    return d + [(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]


def _compress(ends, ps):
    return _th("tesseract/hkes/wots-pk", ps, ADDR, [b"".join(ends)])


def _check_key_material(secret, ps):
    # Slice-2 review: lengths were only implied by generate(). A short or
    # empty secret, or an off-size seed, must fail here rather than derive
    # a weak or nonstandard leaf that only the script builder might catch.
    if len(secret) != 32:
        raise ValueError("leaf secret must be 32 bytes")
    if len(ps) != N:
        raise ValueError("public seed must be 16 bytes")


def wots_public_key(secret, ps):
    _check_key_material(secret, ps)
    return _compress([_chain(_sk(secret, i), 0, W - 1, ps, i) for i in range(LEN)], ps)


def wots_sign(secret, ps, digest):
    """Sign a 16-byte digest. Callers must go through OneTimeSigner."""
    _check_key_material(secret, ps)
    d = digits(digest)
    return b"".join(_chain(_sk(secret, i), 0, d[i], ps, i) for i in range(LEN))


def wots_verify(ps, pk, digest, sig):
    if len(sig) != SIG_BYTES or len(pk) != N or len(ps) != N:
        return False
    d = digits(digest)
    ends = [
        _chain(sig[i * N:(i + 1) * N], d[i], W - 1 - d[i], ps, i) for i in range(LEN)
    ]
    return secrets.compare_digest(_compress(ends, ps), pk)


def sighash_digest(ps, sighash):
    """The 16-byte digest the one-time key signs for a 32-byte sighash.

    Tesseract's message framing (``message_digest`` with period/offset 0).
    Second-preimage resistance is the 128-bit target of the n=16 setting,
    as in SLH-DSA-128; this compression is part of the format a soft fork
    would have to specify, and is a review item, not a settled choice.
    See docs/crypto-review.md (issue #3 slice 2) for the collision and
    multi-target limits of this deterministic 128-bit compression.
    """
    if len(ps) != N:
        raise ValueError("public seed must be 16 bytes")
    if len(sighash) != 32:
        raise ValueError("sighash must be 32 bytes")
    return _th("tesseract/hkes/msg", ps, (0, 0), [sighash])


# ------------------------------------------------------- used-leaf registry
class ReuseRefused(RuntimeError):
    pass


class OneTimeSigner:
    """One WOTS+ leaf, signed at most once, ever, fail closed.

    The leaf is claimed on disk (atomic O_EXCL marker, fsynced) *before*
    the signature is computed, so a crash mid-sign burns the leaf instead
    of reopening it. Restoring the state directory from an old backup
    would still reopen leaves -- the same rollback gap Tesseract found
    for its KES counter. This class alone is crash-safe and
    rollback-unsafe; ``anchor_btc.AnchoredSigner`` wraps it with the
    external monotonic anchor that closes the rollback (issue #3
    slice 5), and is the signer a wallet should use.
    """

    def __init__(self, state_dir, secret, pub_seed):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.secret = secret
        self.pub_seed = pub_seed
        self.pk = wots_public_key(secret, pub_seed)
        self.leaf_id = sha256(pub_seed + self.pk).hex()

    @classmethod
    def generate(cls, state_dir):
        return cls(state_dir, secrets.token_bytes(32), secrets.token_bytes(N))

    @property
    def leaf_key(self):
        """The 32 bytes the leaf script carries: pub_seed || pk.

        The block-space model priced a 16-byte WOTS+ public key; a real
        leaf also needs the 16-byte public seed, which the regtest
        measurement makes visible.
        """
        return self.pub_seed + self.pk

    def sign_sighash(self, sighash):
        marker = self.state_dir / f"used-{self.leaf_id}"
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise ReuseRefused(
                f"leaf {self.leaf_id[:16]} already signed once; refusing a second signature"
            ) from None
        with os.fdopen(fd, "wb") as f:
            f.write(sha256(sighash))
            f.flush()
            os.fsync(f.fileno())
        return wots_sign(self.secret, self.pub_seed, sighash_digest(self.pub_seed, sighash))


# ---------------------------------------------------------------- secp256k1
# Just enough curve arithmetic for the BIP 341 tweak. Public keys only;
# no secret ever touches this code.
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
# BIP 341's NUMS point H: unknown discrete logarithm, so no known key path.
NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")


def _lift_x(x_bytes):
    x = int.from_bytes(x_bytes, "big")
    y = pow((pow(x, 3, _P) + 7) % _P, (_P + 1) // 4, _P)
    if (y * y - (pow(x, 3, _P) + 7)) % _P != 0:
        raise ValueError("x is not on the curve")
    return (x, y if y % 2 == 0 else _P - y)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (m * m - a[0] - b[0]) % _P
    return (x, (m * (a[0] - x) - a[1]) % _P)


def _mul(k, point=_G):
    r = None
    while k:
        if k & 1:
            r = _add(r, point)
        point = _add(point, point)
        k >>= 1
    return r


# ---------------------------------------------------------------- Taproot
LEAF_VERSION = 0xC0
OP_SUCCESS80 = 0x50


def pq_leaf_script(leaf_key):
    """<32-byte pub_seed||pk> OP_SUCCESS80 -- the future PQ opcode's seat."""
    if len(leaf_key) != 32:
        raise ValueError("leaf key must be 32 bytes")
    return bytes([len(leaf_key)]) + leaf_key + bytes([OP_SUCCESS80])


def tapleaf_hash(script, leaf_version=LEAF_VERSION):
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def taproot_output(script, internal_x=NUMS_X):
    """Single-leaf Taproot output. Returns (script_pubkey, control_block)."""
    root = tapleaf_hash(script)
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_x + root), "big")
    q = _add(_lift_x(internal_x), _mul(tweak))
    spk = b"\x51\x20" + q[0].to_bytes(32, "big")
    control = bytes([LEAF_VERSION | (q[1] & 1)]) + internal_x
    return spk, control


# ---------------------------------------------------------------- transactions
# A transaction is a dict: version, locktime, inputs, outputs.
# Input: txid (display hex), vout, sequence, script_sig (bytes), witness (list[bytes]).
# Output: value (sats), script (bytes).

def _ser_input_base(i):
    return (
        bytes.fromhex(i["txid"])[::-1]
        + i["vout"].to_bytes(4, "little")
        + compact_size(len(i.get("script_sig", b"")))
        + i.get("script_sig", b"")
        + i["sequence"].to_bytes(4, "little")
    )


def _ser_output(o):
    return o["value"].to_bytes(8, "little") + compact_size(len(o["script"])) + o["script"]


def serialize_tx(tx, witness=True):
    has_wit = witness and any(i.get("witness") for i in tx["inputs"])
    out = tx["version"].to_bytes(4, "little")
    if has_wit:
        out += b"\x00\x01"
    out += compact_size(len(tx["inputs"])) + b"".join(_ser_input_base(i) for i in tx["inputs"])
    out += compact_size(len(tx["outputs"])) + b"".join(_ser_output(o) for o in tx["outputs"])
    if has_wit:
        for i in tx["inputs"]:
            w = i.get("witness", [])
            out += compact_size(len(w)) + b"".join(compact_size(len(x)) + x for x in w)
    return out + tx["locktime"].to_bytes(4, "little")


def witness_bytes(items):
    """Serialized size of one input's witness, count prefix included."""
    return len(compact_size(len(items)) + b"".join(compact_size(len(x)) + x for x in items))


def tx_weight(tx):
    return 3 * len(serialize_tx(tx, witness=False)) + len(serialize_tx(tx))


def txid_of(tx):
    return sha256(sha256(serialize_tx(tx, witness=False)))[::-1].hex()


class _Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("truncated transaction")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def compact(self):
        n = self.take(1)[0]
        if n < 0xFD:
            return n
        return int.from_bytes(self.take({0xFD: 2, 0xFE: 4, 0xFF: 8}[n]), "little")

    def varbytes(self):
        return self.take(self.compact())


def parse_tx(raw):
    r = _Reader(raw)
    version = int.from_bytes(r.take(4), "little")
    segwit = r.b[r.i:r.i + 2] == b"\x00\x01"
    if segwit:
        r.take(2)
    inputs = []
    for _ in range(r.compact()):
        inputs.append({
            "txid": r.take(32)[::-1].hex(),
            "vout": int.from_bytes(r.take(4), "little"),
            "script_sig": r.varbytes(),
            "sequence": int.from_bytes(r.take(4), "little"),
            "witness": [],
        })
    outputs = []
    for _ in range(r.compact()):
        outputs.append({
            "value": int.from_bytes(r.take(8), "little"),
            "script": r.varbytes(),
        })
    if segwit:
        for i in inputs:
            i["witness"] = [r.varbytes() for _ in range(r.compact())]
    locktime = int.from_bytes(r.take(4), "little")
    if r.i != len(raw):
        raise ValueError("trailing bytes")
    return {"version": version, "locktime": locktime, "inputs": inputs, "outputs": outputs}


# ---------------------------------------------------------------- sighash
def tap_sighash(tx, idx, prevouts, leaf_hash=None, hash_type=0x00):
    """BIP 341 common signature message, SIGHASH_DEFAULT/ALL, no annex.

    ``prevouts`` is [(value_sats, script_pubkey)] for every input.
    With ``leaf_hash`` this is the BIP 342 tapscript sighash (ext_flag=1,
    key_version 0, codesep_pos 0xffffffff); without it, the key-path
    sighash, which the tests anchor to BIP 341's published test vectors.
    Other hash types and annexes are out of scope and refused, not guessed.
    """
    if hash_type not in (0x00, 0x01):
        raise ValueError("only SIGHASH_DEFAULT/ALL")
    if len(prevouts) != len(tx["inputs"]):
        raise ValueError("need every prevout")
    ext_flag = 1 if leaf_hash is not None else 0
    msg = bytes([hash_type])
    msg += tx["version"].to_bytes(4, "little") + tx["locktime"].to_bytes(4, "little")
    msg += sha256(b"".join(
        bytes.fromhex(i["txid"])[::-1] + i["vout"].to_bytes(4, "little") for i in tx["inputs"]))
    msg += sha256(b"".join(v.to_bytes(8, "little") for v, _ in prevouts))
    msg += sha256(b"".join(compact_size(len(s)) + s for _, s in prevouts))
    msg += sha256(b"".join(i["sequence"].to_bytes(4, "little") for i in tx["inputs"]))
    msg += sha256(b"".join(_ser_output(o) for o in tx["outputs"]))
    msg += bytes([ext_flag * 2])  # spend_type, no annex
    msg += idx.to_bytes(4, "little")
    if leaf_hash is not None:
        msg += leaf_hash + b"\x00" + (0xFFFFFFFF).to_bytes(4, "little")
    return tagged_hash("TapSighash", b"\x00" + msg)  # sighash epoch 0


# ---------------------------------------------------------------- validator
def validate_pq_spend(raw, idx, prevouts):
    """The check a soft-fork PQ opcode would do. Returns (ok, reason).

    Verifies the leaf format, that the leaf and NUMS internal key really
    commit to the spent Taproot output, and the WOTS+ signature over the
    tapscript sighash. Stock Core does none of the signature part today.
    """
    try:
        tx = parse_tx(raw)
        w = tx["inputs"][idx]["witness"]
        if len(w) != 4:
            return False, f"witness has {len(w)} elements, want 4"
        sig_a, sig_b, script, control = w
        if (len(sig_a), len(sig_b)) != (SIG_SPLIT, SIG_BYTES - SIG_SPLIT):
            return False, "signature elements are not 272+288 bytes"
        if len(script) != 34 or script[0] != 32 or script[33] != OP_SUCCESS80:
            return False, "leaf is not <32-byte key> OP_SUCCESS80"
        if len(control) != 33 or control[1:] != NUMS_X or control[0] & 0xFE != LEAF_VERSION:
            return False, "control block is not a single NUMS leaf"
        spk, want_control = taproot_output(script)
        if spk != prevouts[idx][1]:
            return False, "leaf does not commit to the spent output"
        if control != want_control:
            return False, "control block parity/version mismatch"
        ps, pk = script[1:17], script[17:33]
        sighash = tap_sighash(tx, idx, prevouts, leaf_hash=tapleaf_hash(script))
        if not wots_verify(ps, pk, sighash_digest(ps, sighash), sig_a + sig_b):
            return False, "WOTS+ signature does not verify for this sighash"
        return True, "WOTS+ signature verifies over the BIP 342 tapscript sighash"
    except Exception as e:  # a validator refuses malformed input, never crashes open
        return False, f"malformed: {e}"
