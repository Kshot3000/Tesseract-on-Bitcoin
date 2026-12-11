#!/usr/bin/env python3
"""Check that every model number in the paper is what the model prints.

Checks:
  1. results/blockspace.md and results/wots_reuse.md are exactly the models' output,
     and site/data.js is exactly scripts/site_data.py's output.
  2. Each table in docs/whitepaper.md between <!-- table:NAME --> and
     <!-- /table --> is exactly that model table.
  3. Each inline figure written as VALUE<!-- fig:KEY --> equals the model's
     figure KEY, and no figure key is unknown. Figures named forge_* and
     bench_* come from the measured runs in results/forge.md and results/bench.md.

    python3 scripts/check_paper.py          check, exit 1 on any mismatch
    python3 scripts/check_paper.py --write  regenerate the results files and paper tables
                                            (inline figures are never rewritten)
"""
import functools
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "model"))

import blockspace  # noqa: E402
import wots_reuse  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import site_data  # noqa: E402


def measured_figures():
    """Figures from the measured runs: forge (examples/forge.rs) and bench (examples/bench.rs)."""
    f = {}
    two = [r for r in site_data.forge_runs() if r["sigs"] == 2]
    ok = [r for r in two if r["accepted"]]
    f["forge_k2_runs"] = str(len(two))
    f["forge_k2_accepted"] = str(len(ok))
    f["forge_k2_timeouts"] = str(sum(r["timedOut"] for r in two))
    if ok:
        # The median over every run: a run stopped by the time limit counts as slower than all others.
        secs = sorted(r["seconds"] if r["accepted"] else float("inf") for r in two)
        med = secs[len(secs) // 2]
        f["forge_k2_median_s"] = f"{med:.1f}" if med != float("inf") else "over the limit"
        f["forge_k2_max_s"] = f"{max(r['seconds'] for r in ok):.1f}"
        f["forge_k2_max_log2"] = f"{max(r['log2'] for r in ok):.1f}"
        rates = sorted(r["rate"] for r in ok)
        f["forge_rate_m"] = f"{rates[len(rates) // 2] / 1e6:.1f}"
    b = {r["leaf"]: r for r in site_data.bench_rows()}
    slh_per_block = blockspace.per_block(blockspace.tx_weight([blockspace.p2mr_witness(blockspace.BY_KEY["slh128s"])]))
    for key, leaf in [("shake", "SLH-DSA-SHAKE-128s"), ("sha2", "SLH-DSA-SHA2-128s"), ("mldsa", "ML-DSA-44"),
                      ("wots16", "WOTS+ n=16"), ("schnorr", "Schnorr (BIP 340)")]:
        f[f"bench_{key}_verify"] = f"{b[leaf]['verify']:,.1f}"
    f["bench_shake_sign_s"] = f"{b['SLH-DSA-SHAKE-128s']['sign'] / 1e6:.2f}"
    f["bench_sha2_sign_s"] = f"{b['SLH-DSA-SHA2-128s']['sign'] / 1e6:.2f}"
    f["cpu_block_shake_s"] = f"{slh_per_block * b['SLH-DSA-SHAKE-128s']['verify'] / 1e6:.2f}"
    f["cpu_block_sha2_s"] = f"{slh_per_block * b['SLH-DSA-SHA2-128s']['verify'] / 1e6:.2f}"
    f["cpu_worst_crate_s"] = f"{blockspace.worst_case_sigops() * b['Schnorr (BIP 340)']['verify'] / 1e6:.1f}"
    return f

# A table block: the marker line, then any lines that are not another marker, then the end marker.
TABLE_RE = re.compile(r"<!-- table:(\w+) -->\n((?:(?!<!-- /?table)[^\n]*\n)*)<!-- /table -->")
FIG_RE = re.compile(r"([0-9][0-9,.]*)<!-- fig:(\w+) -->")


@functools.lru_cache(maxsize=1)
def model_outputs():
    reuse_rows = wots_reuse.run()
    tables = {name: fn() for name, fn in blockspace.TABLES.items()}
    tables["reuse"] = wots_reuse.table(reuse_rows)
    figs = dict(blockspace.figures())
    figs.update({f"reuse_{k}": v for k, v in wots_reuse.figures(reuse_rows).items()})
    figs.update(measured_figures())
    results = {
        ROOT / "results/blockspace.md": blockspace.render_all(),
        ROOT / "results/wots_reuse.md": wots_reuse.render(reuse_rows),
        ROOT / "site/data.js": site_data.render(reuse_rows),
    }
    return tables, figs, results


def check(paper_path, write=False):
    tables, figs, results = model_outputs()
    fails = []
    for path, want in results.items():
        if write:
            path.write_text(want)
        elif not path.exists() or path.read_text() != want:
            fails.append(f"{path.relative_to(ROOT)} is not the model's output; run with --write")

    text = paper_path.read_text()
    seen = set()

    def fix(m):
        name, body = m.group(1), m.group(2)
        seen.add(name)
        if name not in tables:
            fails.append(f"paper names unknown table {name!r}")
            return m.group(0)
        if body != tables[name] + "\n":
            fails.append(f"paper table {name!r} differs from the model")
        return f"<!-- table:{name} -->\n{tables[name]}\n<!-- /table -->"

    new_text = TABLE_RE.sub(fix, text)
    if write and new_text != text:
        paper_path.write_text(new_text)
        fails = [f for f in fails if not f.startswith("paper table")]
    missing = set(tables) - seen
    for name in sorted(missing):
        fails.append(f"paper does not show model table {name!r}")

    n_figs = 0
    for value, key in FIG_RE.findall(text):
        n_figs += 1
        if key not in figs:
            fails.append(f"paper cites unknown figure {key!r}")
        elif value.rstrip(".") != figs[key]:
            fails.append(f"figure {key}: paper says {value}, model says {figs[key]}")
    if "<!-- fig:" in FIG_RE.sub("", text):
        fails.append("a <!-- fig: --> marker has no number directly before it")
    return fails, len(seen), n_figs


def main(argv):
    write = argv[1:] == ["--write"]
    if argv[1:] and not write:
        print("usage: check_paper.py [--write]", file=sys.stderr)
        return 2
    fails, n_tables, n_figs = check(ROOT / "docs/whitepaper.md", write)
    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print(f"ok: {n_tables} tables and {n_figs} inline figures match the models")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
