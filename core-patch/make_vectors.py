#!/usr/bin/env python3
"""Generate deterministic WOTS+ test vectors for the patched-Core verifier.

The Python reference (``experiment/wots_btc.py``) is the source of truth;
this script freezes its behaviour into two generated files the C++ side
can be checked against without trusting either implementation's say-so:

* ``wots_vectors.json`` -- the vectors, for humans and other ports;
* ``wots_vectors.h`` -- the same vectors as a C++ table, so
  ``test_wots_vectors.cpp`` needs no JSON parser and no dependencies.

TEST VECTORS ONLY. The secrets and public seeds below are fixed,
published, ASCII-labelled test inputs. They are not keys, they protect
nothing, and nothing may ever be funded to a leaf derived from them --
anyone reading this file can sign for them. The sighashes are hashes of
label strings, not transactions.

Deterministic by construction: no randomness, no timestamps, so
re-running this script must reproduce both files byte for byte. Every
case is checked against ``wots_btc.wots_verify`` before it is written,
and the script refuses to write a case whose observed Python result is
not the expected one.

    python3 core-patch/make_vectors.py

Python 3.10+, standard library only.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiment"))
import wots_btc as w  # noqa: E402

HERE = Path(__file__).resolve().parent

# Fixed, published TEST-ONLY inputs. See the module docstring.
SECRET = b"TESSERACT-WOTS-TEST-VECTOR-ONLY!"       # 32 bytes, not a key
PUB_SEED = b"TESSERACT-TEST!!"                      # 16 bytes
SECRET_2 = w.sha256(b"Tesseract WOTS+ test vector secret 2 (not a key)")
PUB_SEED_2 = b"TEST-SEED-000002"                    # 16 bytes
SIGHASH = w.sha256(b"Tesseract WOTS+ test vector sighash (not a transaction)")
SIGHASH_2 = w.sha256(b"Tesseract WOTS+ test vector sighash 2 (not a transaction)")
WRONG_SIGHASH = w.sha256(b"Tesseract WOTS+ test vector wrong sighash")


def leaf(secret, pub_seed, sighash):
    """(key32, sig560) for one test leaf signing one test sighash.

    Signs directly rather than through OneTimeSigner: these are published
    test inputs with no leaf to protect, and each leaf here signs exactly
    one sighash anyway.
    """
    key = pub_seed + w.wots_public_key(secret, pub_seed)
    sig = w.wots_sign(secret, pub_seed, w.sighash_digest(pub_seed, sighash))
    return key, sig


def flipped(data, index, mask=0x01):
    out = bytearray(data)
    out[index] ^= mask
    return bytes(out)


def build_cases():
    key, sig = leaf(SECRET, PUB_SEED, SIGHASH)
    key_2, sig_2 = leaf(SECRET_2, PUB_SEED_2, SIGHASH_2)
    cases = [
        ("valid", key, SIGHASH, sig, True,
         "real signature over the test sighash"),
        ("valid_second_key", key_2, SIGHASH_2, sig_2, True,
         "second test leaf, different seed and sighash"),
        ("forged_all_zero", key, SIGHASH, bytes(w.SIG_BYTES), False,
         "560 zero bytes"),
        ("flipped_byte", key, SIGHASH, flipped(sig, 0), False,
         "valid signature with byte 0 (first message chain) flipped"),
        ("flipped_checksum_chain_byte", key, SIGHASH,
         flipped(sig, w.SIG_BYTES - 1), False,
         "valid signature with its last byte (last checksum chain) flipped"),
        ("wrong_sighash", key, WRONG_SIGHASH, sig, False,
         "valid signature checked against a different sighash"),
        ("wrong_key", key_2, SIGHASH, sig, False,
         "valid signature checked against the second leaf's key"),
        ("wrong_public_seed", PUB_SEED_2 + key[w.N:], SIGHASH, sig, False,
         "right public key, wrong public seed in the 32-byte key"),
    ]
    out = []
    for name, k, sighash, s, expect, note in cases:
        observed = w.wots_verify(k[:w.N], k[w.N:],
                                 w.sighash_digest(k[:w.N], sighash), s)
        if observed != expect:
            raise SystemExit(
                f"case {name}: python reference says {observed}, "
                f"expected {expect}; refusing to write vectors")
        if (len(k), len(sighash), len(s)) != (32, 32, w.SIG_BYTES):
            raise SystemExit(f"case {name}: bad lengths "
                             f"{len(k)}/{len(sighash)}/{len(s)}")
        out.append({"name": name, "key_hex": k.hex(),
                    "sighash_hex": sighash.hex(), "sig_hex": s.hex(),
                    "expect": expect, "note": note})
    return out


def render_json(cases):
    return json.dumps({
        "warning": "TEST VECTORS ONLY: fixed published test inputs, not "
                   "keys. Never fund a leaf derived from these.",
        "construction": "Tesseract WOTS+ SHA-256, n=16, w=16, 35 chains "
                        "(32 message + 3 checksum), key = 16-byte public "
                        "seed || 16-byte public key, 560-byte signature "
                        "over the 16-byte sighash_digest of a 32-byte "
                        "sighash; see experiment/wots_btc.py",
        "generated_by": "core-patch/make_vectors.py",
        "test_only_inputs": {
            "secret_ascii": SECRET.decode(),
            "pub_seed_ascii": PUB_SEED.decode(),
            "secret_2_hex": SECRET_2.hex(),
            "pub_seed_2_ascii": PUB_SEED_2.decode(),
        },
        "cases": cases,
    }, indent=2) + "\n"


def render_header(cases):
    lines = [
        "// GENERATED by core-patch/make_vectors.py -- do not edit by hand.",
        "// TEST VECTORS ONLY: fixed published test inputs, not keys.",
        "// Source of truth: experiment/wots_btc.py (see wots_vectors.json).",
        "#pragma once",
        "",
        "struct WotsVector {",
        "    const char* name;",
        "    const char* key_hex;      // 32 bytes: public seed || public key",
        "    const char* sighash_hex;  // 32 bytes",
        "    const char* sig_hex;      // 560 bytes",
        "    bool expect;",
        "};",
        "",
        "inline constexpr WotsVector kWotsVectors[] = {",
    ]
    for c in cases:
        lines += [
            f"    // {c['note']}",
            "    {",
            f"        \"{c['name']}\",",
            f"        \"{c['key_hex']}\",",
            f"        \"{c['sighash_hex']}\",",
            f"        \"{c['sig_hex']}\",",
            f"        {'true' if c['expect'] else 'false'},",
            "    },",
        ]
    lines += ["};", ""]
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--json", default=str(HERE / "wots_vectors.json"))
    p.add_argument("--header", default=str(HERE / "wots_vectors.h"))
    args = p.parse_args()
    assert (len(SECRET), len(PUB_SEED), len(PUB_SEED_2)) == (32, 16, 16)
    cases = build_cases()
    Path(args.json).write_text(render_json(cases))
    Path(args.header).write_text(render_header(cases))
    print(json.dumps({"cases": [{"name": c["name"], "expect": c["expect"]}
                                for c in cases],
                      "json": args.json, "header": args.header}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
