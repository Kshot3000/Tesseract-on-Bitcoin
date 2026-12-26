#!/usr/bin/env python3
"""Build the white paper's page, paper/index.html, from docs/whitepaper.md.

    pip install markdown==3.11.5 latex2mathml==3.81.1
    python3 scripts/build_paper.py

The Markdown file is the only source. This script:
  * renders TeX ($...$) to MathML, so the page needs no math library;
  * turns claim labels such as **[Proven]** into coloured labels and counts the claim register;
  * replaces <!-- figure:NAME --> markers with the drawings in scripts/paper_figures.py;
  * writes the cover, the page of changes and the table of contents around the text.

scripts/render_paper.js prints the PDF from the built page. The method and the look are those of
the Cardano and Midnight paper (github.com/Kshot3000/Tesseract, scripts/build_paper.py).
"""

import html
import re
import sys
from pathlib import Path

import markdown
from latex2mathml.converter import convert as tex_to_mathml

import paper_figures
from paper_figures import layer2

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "whitepaper.md"
OUT = ROOT / "paper" / "index.html"
REPO = "https://github.com/Kshot3000/Tesseract-on-Bitcoin"
PROJECT = "https://tesseract.kshot.tech/"

# Bump when paper.css or paper.js change, so browsers fetch the new files.
ASSET_VERSION = "1"

LABELS = {
    "proven": "Proven",
    "cited": "Cited",
    "measured": "Measured",
    "estimate": "Estimate",
    "conjectured": "Conjectured",
    "gap": "Gap",
}


def protect_math(src):
    """Swap TeX for placeholders so Markdown cannot touch underscores or backslashes."""
    store = []

    def keep(tex, display):
        store.append(tex_to_mathml(tex.strip(), display="block" if display else "inline"))
        return f"MATHPH{len(store) - 1:04d}{'D' if display else 'I'}X"

    src = re.sub(r"\$\$(.+?)\$\$", lambda m: keep(m.group(1), True), src, flags=re.S)
    src = re.sub(r"(?<![\\$])\$([^$]+?)\$", lambda m: keep(m.group(1).replace("\n", " "), False), src)
    return src, store


def restore_math(body, store):
    body = re.sub(
        r"<p>MATHPH(\d{4})DX</p>",
        lambda m: f'<div class="math-display">{store[int(m.group(1))]}</div>',
        body,
    )
    return re.sub(r"MATHPH(\d{4})[DI]X", lambda m: store[int(m.group(1))], body)


def label_html(inner):
    """'Proven, classical ROM' -> label pill and note. None if inner is not a claim label."""
    text = html.unescape(re.sub(r"<[^>]+>", "", inner)).strip()
    first = re.split(r"[ ,]", text, maxsplit=1)[0]
    key = first.lower()
    if key not in LABELS:
        return None
    rest = text[len(first):].strip(" ,")
    note = f'<span class="lbl-note">{html.escape(rest)}</span>' if rest else ""
    return f'<span class="lbl {key}">{LABELS[key]}</span>{note}'


def style_labels(body):
    # **[Proven ...]** in running text.
    def strong(m):
        out = label_html(m.group(1))
        return f'<span class="claim">{out}</span>' if out else m.group(0)

    body = re.sub(r"<strong>\[([^\]<]+)\]</strong>", strong, body)

    # Labels inside a bold lead-in: **Completeness [Measured].**
    def lead(m):
        inner = m.group(1)

        def br(b):
            out = label_html(b.group(1))
            return f'</strong><span class="claim">{out}</span><strong>' if out else b.group(0)

        inner = re.sub(r"\s*\[([^\]<]+)\]", br, inner)
        return re.sub(r"<strong>[.\s]*</strong>", "", f"<strong>{inner}</strong>")

    body = re.sub(r"<strong>([^<]*?\[[^\]<]+\][^<]*)</strong>", lead, body)

    # [Measured] / [SPEC §5] in headings.
    def heading(m):
        tag, attrs, text = m.group(1), m.group(2), m.group(3)

        def br(b):
            inner = b.group(1)
            if inner.startswith("SPEC") or inner.startswith("PR"):
                return f'<span class="ref">{inner}</span>'
            out = label_html(inner)
            return f'<span class="claim">{out}</span>' if out else b.group(0)

        text = re.sub(r"\[([^\]]+)\]", br, text)
        return f"<{tag}{attrs}>{text}</{tag}>"

    body = re.sub(r"<(h[23])([^>]*)>(.*?)</\1>", heading, body)

    # Theorem-like paragraphs and proofs.
    body = re.sub(
        r"<p><strong>((?:Lemma|Theorem|Proposition|Conjecture) \d+[^<]*)</strong>",
        lambda m: '<p class="thm"><strong>' + m.group(1) + "</strong>",
        body,
    )
    body = re.sub(r"<p><em>(Proof[^<]*|Sketch\.|Proof for[^<]*)</em>", r'<p class="proof"><em>\1</em>', body)
    body = body.replace("∎", '<span class="qed" aria-label="end of proof">∎</span>')
    return body


def breaks(cell):
    """Let file names wrap after a slash or an underscore."""
    return re.sub(r"(?<!<)([/_])", r"\1<wbr>", cell)


def style_claim_register(body, heading_id="17-claims-register"):
    """Label cells of the claim register become pills; returns (body, counts)."""
    counts = {k: 0 for k in LABELS}
    m = re.search(rf'(<h2 id="{heading_id}">.*?</h2>\s*<table>)(.*?)(</table>)', body, re.S)
    if not m:
        sys.exit("claim register not found")
    table = m.group(2)

    def row(r):
        cells = re.findall(r"<td>(.*?)</td>", r.group(0), re.S)
        if len(cells) != 4:
            return r.group(0)
        num, claim, lab, where = cells
        plain = re.sub(r"<[^>]+>", "", lab).replace("[", "").replace("]", "")
        first = re.split(r"[ ,(/]", plain.strip(), maxsplit=1)[0].lower()
        if first not in counts:
            sys.exit(f"claim {num}: unknown label {plain!r}")
        counts[first] += 1
        rest = plain.strip()[len(first):].strip(" ,")
        note = f'<span class="lbl-note">{rest}</span>' if rest else ""
        return (
            f'<tr data-k="{first}"><td class="num">{num}</td><td>{claim}</td>'
            f'<td><span class="lbl {first}">{LABELS[first]}</span>{note}</td><td class="where">{breaks(where)}</td></tr>'
        )

    table = re.sub(r"<tr>\s*<td>.*?</tr>", row, table, flags=re.S)
    filters = "".join(
        f'<button type="button" class="chip" data-f="{k}" aria-pressed="false">{LABELS[k]} '
        f"<span>{n}</span></button>"
        for k, n in counts.items()
        if n
    )
    total = sum(counts.values())
    bar = "".join(
        f'<span class="t-{k}" style="flex:{n}" title="{LABELS[k]}: {n}"></span>' for k, n in counts.items() if n
    )
    lead = (
        '<div class="tally" role="img" aria-label="'
        + ", ".join(f"{n} {LABELS[k].lower()}" for k, n in counts.items() if n)
        + f'">{bar}</div>'
        f'<div class="filters" role="group" aria-label="Filter claims by label">'
        f'<button type="button" class="chip on" data-f="all" aria-pressed="true">All <span>{total}</span></button>'
        f"{filters}</div>"
    )
    new = m.group(1).replace("<table>", lead + '<div class="table-wrap"><table class="register tall" id="register">')
    body = body[: m.start()] + new + table + "</table></div>" + body[m.end():]
    return body, counts


def figures(body):
    numbers = {}

    def fig(m):
        name = m.group(1)
        if name not in paper_figures.FIGURES:
            sys.exit(f"unknown figure {name}")
        numbers[name] = len(numbers) + 2      # the cover is Fig. 1
        return paper_figures.render(name, numbers[name])
    body = re.sub(r"<!-- figure:(\w+) -->", fig, body)
    if set(numbers) != set(paper_figures.FIGURES):
        sys.exit(f"figures not used: {set(paper_figures.FIGURES) - set(numbers)}")
    return body


def ledger_html(src):
    """The '## Since draft x' table becomes the before-and-now page that follows the cover."""
    m = re.search(r"^## (Since draft [\d.]+)\n\n((?:\|.*\n)+)", src, re.M)
    if not m:
        sys.exit("no 'Since draft' table found")
    rows = [[c.strip() for c in line.strip().strip("|").split("|")] for line in m.group(2).splitlines()]
    head, body = rows[0], rows[2:]
    out = []
    for what, then, now, where in body:
        # A number leads the row; an unchanged row says so instead of showing progress.
        kind = "same" if then == now else "new"
        num = " num" if re.fullmatch(r"[\d,.]+", now) else ""
        link = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', where)
        out.append(
            f'<tr class="{kind}"><th scope="row">{html.escape(what)}</th>'
            f'<td class="then" data-l="{html.escape(head[1])}">{html.escape(then)}</td>'
            f'<td class="now{num}" data-l="{html.escape(head[2])}">{html.escape(now)}</td>'
            f'<td class="at">{link}</td></tr>'
        )
    cols = "".join(f'<th scope="col">{html.escape(c)}</th>' for c in head)
    return m.group(1), f'<table class="ledger"><thead><tr>{cols}</tr></thead><tbody>{"".join(out)}</tbody></table>'


def wrap_tables(body):
    """Tables scroll sideways on a phone. In print only long ones may split over two pages."""
    def wrap(m):
        tall = ' class="tall"' if m.group(1).count("<tr") > 13 else ""
        return f'<div class="table-wrap"><table{tall}>{m.group(1)}</table></div>'
    return re.sub(r'(?<!table-wrap">)<table>(.*?)</table>', wrap, body, flags=re.S)


def toc_html(tokens):
    def plain(name):
        return re.sub(r"\s*\[[^\]]*\]", "", html.unescape(name))
    items = []
    for t in tokens:
        if t["level"] != 2:
            continue
        name = plain(t["name"])
        num, _, rest = name.partition(" ")
        if not num.rstrip(".").isdigit():
            num, rest = "", name
        sub = "".join(
            f'<li><a href="#{c["id"]}">{html.escape(plain(c["name"]))}</a></li>'
            for c in t["children"]
        )
        items.append(
            f'<li><a href="#{t["id"]}"><span class="toc-n">{num.rstrip(".")}</span>{html.escape(rest)}</a>'
            + (f"<ol>{sub}</ol>" if sub else "")
            + "</li>"
        )
    return "<ol>" + "".join(items) + "</ol>"


def main():
    src = SRC.read_text(encoding="utf-8")
    title = re.search(r"^# (.+)$", src, re.M).group(1).strip()
    meta = re.search(r"^White paper, draft ([\d.]+), ([^.]+)\. (.+?)\n\n", src, re.M | re.S)
    version, date, status = meta.group(1), meta.group(2), " ".join(meta.group(3).split())
    abstract = re.search(r"^## Abstract\n\n(.+?)\n## ", src, re.M | re.S).group(1)

    # The body starts at section 1; cover, changes and abstract are laid out by the template.
    body_md, store = protect_math(src[src.index("## 1. "):])
    md = markdown.Markdown(extensions=["tables", "toc", "fenced_code", "sane_lists"],
                           extension_configs={"toc": {"toc_depth": "2-3"}})
    body = md.convert(body_md)
    tokens = md.toc_tokens
    body = restore_math(body, store)
    body, counts = style_claim_register(body)
    body = style_labels(body)
    body = figures(body)
    body = wrap_tables(body)
    body = re.sub(r"\b2\^([\d.]*\d)", r"2<sup>\1</sup>", body)

    since, ledger = ledger_html(src)
    words = len(re.sub(r"<[^>]+>", " ", body).split()) + len(abstract.split())
    total = sum(counts.values())
    stated = re.search(r"\| Labelled claims \| \d+ \| (\d+) \|", src).group(1)
    if int(stated) != total:
        sys.exit(f"the page of changes says {stated} claims, the register has {total}")
    n = layer2.figures()
    stats = [
        ("5,376", "payments in one Bitcoin transaction, on a patched test node", "#81-block-space-for-a-payment"),
        ("0", "keys that can spend the vault", "#51-reading-its-own-transaction"),
        (n["l2_refused"], "attempts to break the rules, all refused", "#82-what-was-tried-against-it"),
        ("2", "Bitcoin upgrades it still waits for", "#93-what-it-does-not-do"),
    ]
    page = TEMPLATE.format(
        title=html.escape(title),
        h1=html.escape(title).replace("post-quantum", "post&#8209;quantum").replace(": ", ":<br>", 1).replace("layer 2 with", "layer&nbsp;2<br>with"),
        desc=html.escape(DESC),
        repo=REPO, project=PROJECT, version=version, date=html.escape(date), status=html.escape(status),
        since=html.escape(since), ledger=ledger, abstract=markdown.markdown(abstract), toc=toc_html(tokens), body=body,
        minutes=round(words / 230), pdf=f"tesseract-bitcoin-whitepaper-draft-{version}.pdf", v=ASSET_VERSION,
        stats="".join(f'<a class="stat" href="{h}"><b>{v}</b><span>{t}</span></a>' for v, t, h in stats),
        legend="".join(f'<li><span class="lbl {k}">{LABELS[k]}</span></li>' for k in LABELS),
        bibtex=html.escape(
            "@misc{tesseractbitcoin2026,\n"
            f"  title  = {{{title}}},\n"
            "  author = {{Tesseract contributors}},\n"
            f"  note   = {{White paper, draft {version}. Research prototype, not audited}},\n"
            "  year   = {2026},\n"
            f"  url    = {{{REPO}}}\n"
            "}"
        ),
    )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(re.sub(r"[ \t]+\n", "\n", page), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: draft {version}, {total} claims {counts}, about {round(words / 230)} min")


DESC = ("Draft 0.2 of the Tesseract for Bitcoin white paper: a post-quantum layer 2 whose vault no key can spend, "
        "run on a patched Bitcoin Core test node. Research only: not audited, and not possible on Bitcoin today.")

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#b84a00">
<meta property="og:type" content="article">
<meta property="og:site_name" content="Tesseract">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{title}">
<meta name="twitter:description" content="{desc}">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32' fill='none' stroke='%23b84a00' stroke-width='2'%3E%3Crect x='3' y='3' width='26' height='26' rx='2'/%3E%3Crect x='10' y='10' width='12' height='12' rx='1'/%3E%3Cpath d='M3 3l7 7M29 3l-7 7M3 29l7-7M29 29l-7-7'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&family=Spectral:ital,wght@0,300;0,400;0,500;0,600;1,400&display=swap" rel="stylesheet">
<link rel="stylesheet" href="paper.css?v={v}">
<script>try{{var t=localStorage.getItem('tesseract-theme');if(t)document.documentElement.dataset.theme=t}}catch(e){{}}</script>
</head>
<body>
<a class="skip" href="#paper">Skip to the paper</a>
<div class="progress" aria-hidden="true"><span></span></div>
<header class="bar">
  <div class="bar-in">
    <a class="brand" href="{project}" aria-label="Tesseract project site">
      <svg viewBox="0 0 32 32" width="24" height="24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="3" y="3" width="26" height="26" rx="2"/><rect x="10" y="10" width="12" height="12" rx="1" class="bi"/><path d="M3 3l7 7M29 3l-7 7M3 29l7-7M29 29l-7-7" class="bi"/></svg>
      <span>Tesseract<span class="b-x"> for Bitcoin</span></span>
    </a>
    <span class="bar-title" aria-hidden="true">White paper <em>draft {version}</em></span>
    <span class="bar-sec" aria-live="off"></span>
    <nav class="bar-links" aria-label="Paper">
      <button type="button" class="toc-btn" aria-expanded="false" aria-controls="toc">Contents</button>
      <a href="{pdf}">PDF</a>
      <a href="{repo}">Code</a>
      <a href="{project}" class="nl-x">Project site</a>
      <button type="button" class="theme" aria-label="Switch colour theme" title="Theme"><span aria-hidden="true"></span></button>
    </nav>
  </div>
</header>

<main id="top">
<section class="cover-band"><div class="cover deep">
  <figure class="cover-fig"><canvas id="hero" role="img" aria-label="A tesseract, the four-dimensional cube, turning slowly. Drag to turn it."></canvas>
    <figcaption><b>Fig. 1.</b> A tesseract turning in four dimensions. Drag to turn it.</figcaption></figure>
  <div class="cover-text">
    <p class="kicker"><span>White paper</span><span>Draft {version}</span><span>{date}</span></p>
    <h1>{h1}</h1>
    <p class="dek">Payments signed with hashes alone, settled in batches by a vault that only its scripts can open. It runs from deposit to withdrawal on a patched Bitcoin node.</p>
    <p class="status"><b>Research prototype, not audited.</b> It cannot run on Bitcoin today. It needs two proposed upgrades, BIP 360 and OP_CAT, and neither has an activation date. Test coins only.</p>
    <div class="cover-cta">
      <a class="btn primary" href="#abstract">Read the paper <span aria-hidden="true">&darr;</span></a>
      <a class="btn" href="{pdf}">Download PDF</a>
      <a class="btn ghost" href="{project}">Project site</a>
    </div>
    <p class="meta">About {minutes} minutes to read &middot; <a href="{repo}/blob/main/docs/whitepaper.md">Source</a> &middot; <a href="#cite">Cite</a></p>
  </div>
  <div class="stats">{stats}</div>
</div></section>

<section class="since" id="since" aria-labelledby="since-h">
  <div class="since-in">
    <h2 id="since-h">{since}</h2>
    {ledger}
  </div>
</section>

<div class="layout">
  <aside class="toc" id="toc" aria-label="Contents">
    <p class="toc-h">Contents</p>
    <nav>{toc}</nav>
    <p class="toc-foot"><a href="{pdf}">PDF</a> &middot; <a href="{project}">Project site</a></p>
  </aside>
  <article class="paper" id="paper">
    <section class="abstract" id="abstract" aria-labelledby="abstract-h">
      <h2 id="abstract-h">Abstract</h2>
      {abstract}
    </section>
    <div class="legend" aria-label="Claim labels used in this paper">
      <p>Every claim carries a label:</p><ul>{legend}</ul>
    </div>
    {body}
    <section class="cite" id="cite" aria-labelledby="cite-h">
      <h2 id="cite-h">Cite this draft</h2>
      <pre><code>{bibtex}</code></pre>
      <button type="button" class="btn copy" data-copy="#cite pre">Copy BibTeX</button>
    </section>
  </article>
</div>
</main>

<footer class="foot">
  <div class="foot-in">
    <p><b>Tesseract for Bitcoin</b> is a research prototype. Not audited, not for real coins, and not a proposal from the Bitcoin project.</p>
    <p><a href="{project}">Project site</a> &middot; <a href="{repo}">Repository</a> &middot; <a href="{pdf}">PDF</a> &middot; <a href="#top">Back to top</a></p>
  </div>
</footer>
<script src="paper.js?v={v}" defer></script>
</body>
</html>
"""


if __name__ == "__main__":
    main()
