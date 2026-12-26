#!/usr/bin/env python3
"""Test signatures for the node's SHRINCS check, made by the BIP 363 authors' code.

    python3 fork/make_vectors.py            write tests/vectors/shrincs/bip363.json
    python3 fork/make_vectors.py --check    make them again and compare

Every key comes from a fixed public seed. These keys are for tests only."""
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "fork/reference"))
import shrincs  # noqa: E402

OUT = ROOT / "tests/vectors/shrincs/bip363.json"
UNBALANCED, BALANCED = 0, 1
# name, tree shape, depth, signatures already made (None: the stateless fallback), context, message length
CASES = [
    ("first signature", UNBALANCED, 40, 0, b"", 32),
    ("second signature", UNBALANCED, 40, 1, b"", 32),
    ("ninth, two index bytes", UNBALANCED, 40, 8, b"", 32),
    ("25th, four index bytes", UNBALANCED, 40, 24, b"", 32),
    ("33rd, deeper than the index", UNBALANCED, 40, 32, b"", 32),
    ("last but one", UNBALANCED, 40, 39, b"", 32),
    ("last one", UNBALANCED, 40, 40, b"", 32),
    ("balanced tree, first leaf", BALANCED, 4, 0, b"", 32),
    ("balanced tree, inner leaf", BALANCED, 4, 9, b"", 32),
    ("balanced tree, last leaf", BALANCED, 4, 15, b"", 32),
    ("context and empty message", UNBALANCED, 40, 2, b"tesseract", 0),
    ("longest context, long message", UNBALANCED, 40, 3, bytes(255), 1000),
    ("fallback", UNBALANCED, 40, None, b"", 32),
    ("fallback, after the last one", UNBALANCED, 40, 41, b"", 32),
    ("fallback, context, long message", BALANCED, 4, None, b"tesseract", 200),
]


def stream(label, n):
    return hashlib.shake_256(b"Tesseract fork test vector: " + label.encode()).digest(n)


def changed(vector, rng):
    """Copies with one thing wrong, and what the authors' code says about each."""
    sig, key, msg, ctx = (bytes.fromhex(vector[k]) for k in ("signature", "pubkey", "message", "context"))
    size = 1 + 16 + 160 * 14 + 5 * 704 if sig[0] == 255 else len(sig)
    assert len(sig) == size
    spots = sorted({0, 1, 16, 17, 18, 19, 20, 21, len(sig) - 1} | {rng.randrange(len(sig)) for _ in range(10)})
    tries = [("signature", i, 1 << rng.randrange(8)) for i in spots]
    tries += [("pubkey", i, 1 << rng.randrange(8)) for i in (0, 15, 16, 31, 32, 47)]
    tries += [("message", len(msg) - 1, 1)] if msg else []
    tries += [("context", 0, 1)] if ctx else []
    out = []
    for field, i, bit in tries:
        parts = {"signature": sig, "pubkey": key, "message": msg, "context": ctx}
        b = bytearray(parts[field])
        b[i] ^= bit
        parts[field] = bytes(b)
        ok = shrincs.shrincs_verify(parts["message"], parts["signature"], parts["context"], parts["pubkey"])
        out.append({"field": field, "byte": i, "xor": bit, "valid": ok})
    return out


def make():
    keys, vectors, rng = {}, [], random.Random(363)
    for name, shape, depth, count, ctx, length in CASES:
        if (shape, depth) not in keys:
            keys[shape, depth] = shrincs.shrincs_keygen(stream(f"key {shape} {depth}", 48), bytes([shape, depth]))
        seckey, pubkey = keys[shape, depth]
        msg = stream("message " + name, length)
        sig = shrincs.shrincs_sign(msg, ctx, seckey, count, None)
        assert isinstance(sig, bytes) and shrincs.shrincs_verify(msg, sig, ctx, pubkey)
        v = {"name": name, "pubkey": pubkey.hex(), "message": msg.hex(), "context": ctx.hex(), "signature": sig.hex()}
        vectors.append(v | {"changed": changed(v, rng)})
    return json.dumps(vectors, indent=1) + "\n"


def main():
    text = make()
    if sys.argv[1:] == ["--check"]:
        if OUT.read_text() != text:
            sys.exit("the vectors differ from what the authors' code makes")
        print("ok: the vectors are what the authors' code makes")
        return
    OUT.write_text(text)
    vectors = json.loads(text)
    n = sum(len(v["changed"]) for v in vectors)
    print(f"{len(vectors)} signatures, {n} changed copies, {sum(c['valid'] for v in vectors for c in v['changed'])} of them valid")


if __name__ == "__main__":
    main()
