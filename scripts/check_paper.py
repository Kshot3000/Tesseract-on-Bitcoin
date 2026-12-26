#!/usr/bin/env python3
"""Check that every model number in the paper is what the model prints.

Checks:
  1. results/blockspace.md and results/wots_reuse.md are exactly the models' output.
  2. Each table in docs/whitepaper.md between <!-- table:NAME --> and
     <!-- /table --> is exactly that model table.
     The layer2 tables come from results/layer2.json, the run on the patched node.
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
import layer2  # noqa: E402
import wots_reuse  # noqa: E402

# A table block: the marker line, then any lines that are not another marker, then the end marker.
TABLE_RE = re.compile(r"<!-- table:(\w+) -->\n((?:(?!<!-- /?table)[^\n]*\n)*)<!-- /table -->")
FIG_RE = re.compile(r"([0-9][0-9,.]*)<!-- fig:(\w+) -->")


@functools.lru_cache(maxsize=1)
def model_outputs():
    reuse_rows = wots_reuse.run()
    tables = {name: fn() for name, fn in blockspace.TABLES.items()}
    tables.update({name: fn() for name, fn in layer2.TABLES.items()})
    tables["reuse"] = wots_reuse.table(reuse_rows)
    figs = dict(blockspace.figures())
    figs.update(layer2.figures())
    figs.update({f"reuse_{k}": v for k, v in wots_reuse.figures(reuse_rows).items()})
    results = {
        ROOT / "results/blockspace.md": blockspace.render_all(),
        ROOT / "results/wots_reuse.md": wots_reuse.render(reuse_rows),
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
