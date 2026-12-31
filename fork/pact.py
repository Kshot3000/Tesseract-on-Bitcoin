"""PACTs: a signature that is timestamped today, and opened if old coins are ever frozen.

The commitment follows the draft PACT/v1 format (Dan Robinson's idea, May 2026;
format by Ahmed Raza Muhammad Umer). The opening, as an annex of a rescue
input, is this fork's own: see docs/pact.md.

Test tool, like wallet.py. Real owners sign with their own wallet, and the page
in pact/ never sees a key."""
import base64
import hashlib
import json

from wallet import GX, GY, ORDER, H, _mul, b58encode, csize, le, public, push, schnorr_sign, tagged  # noqa: F401

PURPOSE = "Bitcoin quantum-sunset proof of address control"
SIGNMESSAGE, SIMPLE, FULL = 0, 1, 2
SHA256, APPEND, PREPEND = b"\x08", b"\xf0", b"\xf1"
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BITCOIN, PENDING = bytes.fromhex("0588960d73d71901"), bytes.fromhex("83dfe30d2ef90c8e")


# ------------------------------------------------------------- commitment
def message(network, script, salt):
    assert len(salt) == 32
    return json.dumps({"network": network, "purpose": PURPOSE, "salt": salt.hex(), "scriptPubKey": script.hex(),
                       "version": "PACT/v1"}, sort_keys=True, separators=(",", ":"))


def commitment(salt, proof):
    return H(b"PACT/v1 commitment" + salt + H(proof))


def secret(salt):
    """What the promise of the rescue hides."""
    return b"\x03" + salt


# -------------------------------------------------------------- signatures
def hash160(b):
    return hashlib.new("ripemd160", H(b)).digest()


def uncompressed(k):
    x, y = _mul(int.from_bytes(k, "big"), (GX, GY))
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def ecdsa(k, h):
    """(r, s, recovery id), low s, with a fixed nonce rule. Tests only."""
    d, n = int.from_bytes(k, "big"), int.from_bytes(H(b"nonce" + k + h), "big") % ORDER
    x, y = _mul(n, (GX, GY))
    r = x % ORDER
    s = pow(n, -1, ORDER) * (int.from_bytes(h, "big") + r * d) % ORDER
    odd = y % 2
    if s > ORDER // 2:
        s, odd = ORDER - s, 1 - odd
    return r, s, odd


def der(r, s):
    parts = b"".join(b"\x02" + bytes([len(x)]) + x for x in (v.to_bytes(v.bit_length() // 8 + 1, "big") for v in (r, s)))
    return b"\x30" + bytes([len(parts)]) + parts


def signmessage(k, text, first=31):
    """As Bitcoin Core's signmessage. BIP 137 uses 35 and 39 as the first byte for SegWit."""
    body = b"\x18Bitcoin Signed Message:\n" + csize(len(text)) + text.encode()
    r, s, odd = ecdsa(k, H(H(body)))
    return bytes([first + odd]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def to_spend(script, text):
    sig = b"\x00" + push(tagged("BIP0322-signed-message", text.encode()))
    raw = le(0) + b"\x01" + bytes(32) + b"\xff" * 4 + csize(len(sig)) + sig + le(0)
    raw += b"\x01" + le(0, 8) + csize(len(script)) + script + le(0)
    return H(H(raw))


OP_RETURN = le(0, 8) + b"\x01\x6a"


def full(script, text, script_sig):
    """BIP 322's full format, for scripts from before SegWit."""
    return le(0) + b"\x01" + to_spend(script, text) + le(0) + csize(len(script_sig)) + script_sig + le(0) + b"\x01" + OP_RETURN + le(0)


def sign_full(k, script, text, shown=b""):
    """P2PK, or P2PKH with the public key in `shown`."""
    r, s, _ = ecdsa(k, H(H(full(script, text, script) + le(1))))
    return full(script, text, push(der(r, s) + b"\x01") + (push(shown) if shown else b""))


def v0_message(script, text, code):
    outpoint = to_spend(script, text) + le(0)
    return H(H(le(0) + H(H(outpoint)) + H(H(le(0))) + outpoint + csize(len(code)) + code + le(0, 8) + le(0) + H(H(OP_RETURN)) + le(0) + le(1)))


def stack(*items):
    return csize(len(items)) + b"".join(csize(len(x)) + x for x in items)


def sign_simple(k, script, text):
    """P2WPKH."""
    key = public(k)
    r, s, _ = ecdsa(k, v0_message(script, text, b"\x76\xa9" + push(hash160(key)) + b"\x88\xac"))
    return stack(der(r, s) + b"\x01", key)


def sign_taproot(k, script, text):
    """P2TR key path. The key is the output key itself."""
    m = b"\x00\x00" + le(0) + le(0) + H(to_spend(script, text) + le(0)) + H(le(0, 8)) + H(csize(len(script)) + script)
    m += H(le(0)) + H(OP_RETURN) + b"\x00" + le(0)
    return stack(schnorr_sign(int.from_bytes(k, "big"), tagged("TapSighash", m)))


def sign_multi(keys, script, text, code):
    """P2WSH with a multisig script."""
    m = v0_message(script, text, code)
    return stack(b"", *(der(*ecdsa(k, m)[:2]) + b"\x01" for k in keys), code)


# ---------------------------------------------------------- OpenTimestamps
def varint(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


def step(kind, data=b""):
    return kind + (varint(len(data)) + data if data else b"")


def follow(start, path):
    """What a path of append, prepend and SHA-256 steps leads to."""
    now, i = start, 0
    while i < len(path):
        op, i = path[i:i + 1], i + 1
        if op == SHA256:
            now = H(now)
            continue
        assert op in (APPEND, PREPEND), "a step that the fork does not count"
        size, shift = 0, 0
        while True:
            b, i = path[i], i + 1
            size, shift = size | (b & 127) << shift, shift + 7
            if b < 128:
                break
        data, i = path[i:i + size], i + size
        now = now + data if op == APPEND else data + now
    return now


def write_ots(digest, path, height):
    payload = varint(height)
    return OTS_MAGIC + b"\x01" + SHA256 + digest + path + b"\x00" + BITCOIN + varint(len(payload)) + payload


def read_ots(blob):
    """The digest a proof is for, and every (height, path) to a Bitcoin block in it."""
    assert blob.startswith(OTS_MAGIC + b"\x01" + SHA256), "not a SHA-256 OpenTimestamps proof"
    i = len(OTS_MAGIC) + 2 + 32
    digest, found = blob[i - 32:i], []

    def number():
        nonlocal i
        n, shift = 0, 0
        while True:
            b, i = blob[i], i + 1
            n, shift = n | (b & 127) << shift, shift + 7
            if b < 128:
                return n

    def data():
        nonlocal i
        n = number()
        i += n
        assert i <= len(blob), "cut short"
        return blob[i - n:i]

    def branch(tag, path):
        nonlocal i
        if tag == b"\x00":
            i += 8
            kind, payload = blob[i - 8:i], data()
            if kind == BITCOIN and path is not None:
                n = 0
                for k, b in enumerate(payload):
                    n |= (b & 127) << 7 * k
                found.append((n, path))
            return
        body = data() if tag in (APPEND, PREPEND) else b""
        # None: a step the fork does not count (another hash function) lies on this branch.
        path = path + step(tag, body) if path is not None and tag in (APPEND, PREPEND, SHA256) else None
        node(path)

    def node(path):
        nonlocal i
        while True:
            tag, i = blob[i:i + 1], i + 1
            more = tag == b"\xff"
            if more:
                tag, i = blob[i:i + 1], i + 1
            branch(tag, path)
            if not more:
                return
    node(b"")
    assert i == len(blob), "more data than a proof has"
    return digest, sorted(found)


# ----------------------------------------------------------------- opening
def annex(kind, script, proof, height, path):
    return b"\x50PACT\x01" + bytes([kind]) + csize(len(script)) + script + csize(len(proof)) + proof + le(height) + path


def recovery(network, script, salt, kind, proof, ots=None):
    """The file an owner keeps. The page in pact/ writes the same one."""
    return {"format": "PACT/v1 recovery", "network": network, "scriptPubKey": script.hex(), "salt": salt.hex(),
            "message": message(network, script, salt), "proofKind": ("signmessage", "bip322-simple", "bip322-full")[kind],
            "proof": proof.hex(), "commitment": commitment(salt, proof).hex(),
            "ots": base64.b64encode(ots).decode() if ots else None}


def open_recovery(r):
    """The salt and the annex, from a recovery file with a finished timestamp."""
    script, salt, proof = (bytes.fromhex(r[k]) for k in ("scriptPubKey", "salt", "proof"))
    assert r["message"] == message(r["network"], script, salt)
    c = commitment(salt, proof)
    digest, found = read_ots(base64.b64decode(r["ots"]))
    assert digest in (c, H(c)), "a timestamp of something else"
    height, path = found[0]
    path = path if digest == c else SHA256 + path
    kind = ("signmessage", "bip322-simple", "bip322-full").index(r["proofKind"])
    return salt, annex(kind, script, proof, height, path)
