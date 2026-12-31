#!/usr/bin/env python3
"""Writes tests/vectors/pact/openings.json: one opened PACT for each kind of old address.

The node's tests (pact_tests in the patch), tests/test_pact.py and the page's
tests (pact/test) all read it, so the three have to agree byte for byte."""
import json
from pathlib import Path

import pact as p
from wallet import H, public, push

OUT = Path(__file__).resolve().parent.parent / "tests/vectors/pact/openings.json"


def scripts(k, other):
    key, big = public(k), p.uncompressed(k)
    p2wpkh = b"\x00" + push(p.hash160(key))
    multi = b"\x52" + push(key) + push(public(other)) + b"\x52\xae"
    p2pkh = {x: b"\x76\xa9" + push(p.hash160(x)) + b"\x88\xac" for x in (key, big)}
    return {"P2PK, as Satoshi's coins": push(big) + b"\xac", "P2PK, short key": push(key) + b"\xac", "P2PKH": p2pkh[key],
            "P2PKH, uncompressed key": p2pkh[big], "P2SH-P2WPKH": b"\xa9" + push(p.hash160(p2wpkh)) + b"\x87", "P2WPKH": p2wpkh,
            "P2TR": b"\x51" + push(key[1:]), "P2WSH 2-of-2": b"\x00" + push(H(multi))}, multi


def main():
    k, other = H(b"pact vector key"), H(b"pact vector cosigner")
    every, multi = scripts(k, other)
    key, big = public(k), p.uncompressed(k)
    full, simple, msg = p.sign_full, p.sign_simple, p.signmessage
    cases = [
        ("P2PK, as Satoshi's coins", p.SIGNMESSAGE, lambda s, t: msg(k, t, 27)),
        ("P2PK, as Satoshi's coins", p.FULL, lambda s, t: full(k, s, t)),
        ("P2PK, short key", p.SIGNMESSAGE, lambda s, t: msg(k, t)),
        ("P2PK, short key", p.FULL, lambda s, t: full(k, s, t)),
        ("P2PKH", p.SIGNMESSAGE, lambda s, t: msg(k, t)),
        ("P2PKH", p.FULL, lambda s, t: full(k, s, t, key)),
        ("P2PKH, uncompressed key", p.SIGNMESSAGE, lambda s, t: msg(k, t, 27)),
        ("P2PKH, uncompressed key", p.FULL, lambda s, t: full(k, s, t, big)),
        ("P2SH-P2WPKH", p.SIGNMESSAGE, lambda s, t: msg(k, t, 35)),
        ("P2WPKH", p.SIGNMESSAGE, lambda s, t: msg(k, t, 39)),
        ("P2WPKH", p.SIMPLE, lambda s, t: simple(k, s, t)),
        ("P2TR", p.SIMPLE, lambda s, t: p.sign_taproot(k, s, t)),
        ("P2WSH 2-of-2", p.SIMPLE, lambda s, t: p.sign_multi([k, other], s, t, multi)),
    ]
    out = []
    for i, (name, kind, sign) in enumerate(cases):
        script, salt, height = every[name], H(b"pact vector salt %d" % i), 100 + i
        text = p.message("bitcoin-mainnet", script, salt)
        proof = sign(script, text)
        c = p.commitment(salt, proof)
        # What a calendar does: a nonce, a tree, a transaction (long enough for a two-byte length), a block.
        path = p.step(p.APPEND, H(b"nonce")[:16]) + p.SHA256 + p.step(p.PREPEND, H(b"left")) + p.SHA256
        path += p.step(p.PREPEND, b"\x01" * 150) + p.step(p.APPEND, bytes(4)) + p.SHA256 * 2 + p.step(p.APPEND, H(b"right")) + p.SHA256 * 2
        ots = p.write_ots(c, path, height)
        out.append({"name": f"{name}, {('signmessage', 'BIP 322 simple', 'BIP 322 full')[kind]}", "scriptPubKey": script.hex(),
                    "salt": salt.hex(), "message": text, "kind": kind, "proof": proof.hex(), "commitment": c.hex(), "height": height,
                    "path": path.hex(), "merkleRoot": p.follow(c, path).hex(), "recovery": p.recovery("bitcoin-mainnet", script, salt, kind, proof, ots),
                    "annex": p.annex(kind, script, proof, height, path).hex()})
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(f"{len(out)} openings")


if __name__ == "__main__":
    main()
