#!/usr/bin/env python3
"""Check that every model number in the papers is what the models print.

Checks:
  1. results/blockspace.md and results/wots_reuse.md are exactly the models' output.
  2. Each table in docs/whitepaper.md (the fork) and docs/layer2-whitepaper.md
     between <!-- table:NAME --> and <!-- /table --> is exactly that model table.
     The fork's tables come from results/fork.json and fork_bench.json, the layer 2's
     from results/layer2.json: runs on patched nodes. No table may be missing.
  3. Each inline figure written as VALUE<!-- fig:KEY --> equals the model's
     figure KEY, and no figure key is unknown.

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
import fork  # noqa: E402
import layer2  # noqa: E402
import wots_reuse  # noqa: E402

FORK_PAPER = ROOT / "docs/whitepaper.md"
LAYER2_PAPER = ROOT / "docs/layer2-whitepaper.md"
# The tables each paper must show. Each may also show the other's.
MUST_SHOW = {
    FORK_PAPER: {*fork.TABLES, "migration"},
    LAYER2_PAPER: {*blockspace.TABLES, *layer2.TABLES, "reuse"},
}

# A table block: the marker line, then any lines that are not another marker, then the end marker.
TABLE_RE = re.compile(r"<!-- table:(\w+) -->\n((?:(?!<!-- /?table)[^\n]*\n)*)<!-- /table -->")
FIG_RE = re.compile(r"([0-9][0-9,.]*)<!-- fig:(\w+) -->")


@functools.lru_cache(maxsize=1)
def model_outputs():
    reuse_rows = wots_reuse.run()
    tables = {name: fn() for name, fn in blockspace.TABLES.items()}
    tables.update({name: fn() for name, fn in layer2.TABLES.items()})
    tables.update({name: fn() for name, fn in fork.TABLES.items()})
    tables["reuse"] = wots_reuse.table(reuse_rows)
    figs = dict(blockspace.figures())
    figs.update(layer2.figures())
    figs.update(fork.figures())
    figs.update({f"reuse_{k}": v for k, v in wots_reuse.figures(reuse_rows).items()})
    results = {
        ROOT / "results/blockspace.md": blockspace.render_all(),
        ROOT / "results/wots_reuse.md": wots_reuse.render(reuse_rows),
    }
    return tables, figs, results


def check(paper_path, write=False, must_show=None):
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
    missing = (MUST_SHOW[paper_path] if must_show is None else must_show) - seen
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
    bad = False
    for paper in MUST_SHOW:
        fails, n_tables, n_figs = check(paper, write)
        for f in fails:
            print(f"FAIL: {paper.name}: {f}")
        bad = bad or bool(fails)
        if not fails:
            print(f"ok: {paper.name}: {n_tables} tables and {n_figs} inline figures match the models")
    return int(bad)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
