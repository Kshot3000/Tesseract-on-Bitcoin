#!/usr/bin/env python3
"""Time the node's SHRINCS check on this machine.

    python3 fork/bench.py --src WORK/src --out results/fork_bench.json"""
import argparse
import json
import platform
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PICK = {"first signature": "first", "ninth, two index bytes": "ninth", "last one": "depth_40", "fallback": "fallback"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    vectors = json.loads((ROOT / "tests/vectors/shrincs/bip363.json").read_text())
    lines = "\n".join(" ".join((PICK[v["name"]], v["pubkey"], v["message"], v["signature"])) for v in vectors if v["name"] in PICK)
    lib = a.src / "build/lib"
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["g++", "-std=c++20", "-O2", f"-I{a.src}/src", f"-I{a.src}/src/secp256k1/include", str(ROOT / "fork/bench_shrincs.cpp"),
                        str(lib / "libbitcoin_crypto.a"), str(a.src / "build/src/secp256k1/lib/libsecp256k1.a"), "-o", f"{d}/bench"], check=True)
        r = json.loads(subprocess.run([f"{d}/bench"], input=lines, capture_output=True, text=True, check=True).stdout)
    cpu = next((x.split(":")[1].strip() for x in open("/proc/cpuinfo") if x.startswith("model name")), platform.processor())
    a.out.write_text(json.dumps({"cpu": cpu, **r}, indent=1) + "\n")
    print(a.out.read_text())


if __name__ == "__main__":
    main()
