"""The white paper's figures, drawn as SVG. Colours and type come from paper/paper.css.

Numbers in the figures come from model/fork.py, so from the run on the nodes."""
import html
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "model"))
import fork  # noqa: E402

W = 740


def text(x, y, s, cls="d-t", anchor="start"):
    a = f' text-anchor="{anchor}"' if anchor != "start" else ""
    return f'<text x="{x:g}" y="{y:g}" class="{cls}"{a}>{html.escape(s)}</text>'


def lines(x, y, rows, cls="d-s", anchor="middle", step=15):
    return "".join(text(x, y + i * step, s, cls, anchor) for i, s in enumerate(rows))


def box(x, y, w, h, cls="", r=6):
    return f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{r}" class="box {cls}"/>'


def arrow(x1, y1, x2, y2, cls=""):
    """Straight arrow, horizontal or vertical."""
    dx, dy = (x2 > x1) - (x2 < x1), (y2 > y1) - (y2 < y1)
    head = f"M{x2 - 7 * dx - 4 * dy:g} {y2 - 7 * dy - 4 * dx:g}L{x2:g} {y2:g}L{x2 - 7 * dx + 4 * dy:g} {y2 - 7 * dy + 4 * dx:g}"
    return f'<path class="ln {cls}" d="M{x1:g} {y1:g}L{x2:g} {y2:g}"/><path class="ln {cls.replace(" d", "")}" d="{head}"/>'


def path(d, cls=""):
    return f'<path class="ln {cls}" d="{d}"/>'


def card(x, y, w, h, title, sub, cls=""):
    """A box with a bold title and small lines under it, centred."""
    top = y + h / 2 - (len(sub) * 15) / 2 + 5
    on = " d-i" if "f" in cls.split() else ""
    return box(x, y, w, h, cls) + text(x + w / 2, top, title, "d-b" + on, "middle") + lines(
        x + w / 2, top + 17, sub, "d-s" + on)


def stages():
    """What each stage changes, for new and old addresses."""
    x0, w, top = 196, 132, 78
    heads = [("Today", ""), ("Stage 1", "a safe address"), ("Stage 2", "no new exposure"), ("Stage 3", "old keys retire")]
    g = [path(f"M{x0} 50H728", "a")]
    for i, (h, sub) in enumerate(heads):
        x = x0 + i * w + 2
        g.append(text(x + 62, 22, h, "d-b", "middle") + text(x + 62, 39, sub, "d-s", "middle"))
        if i:
            g.append(path(f"M{x - 2} 44V56", "a"))
    rows = [("New address", "spend with SHRINCS", [("does not exist", "d"), ("works", "f"), ("works", "f"), ("works", "f")]),
            ("Old address", "receive coins", [("works", ""), ("works", ""), ("refused", "w"), ("refused", "w")]),
            ("Old address", "spend, curve signature", [("works", ""), ("works", ""), ("to new addresses", "a"), ("needs a rescue", "a")])]
    for r, (name, sub, cells) in enumerate(rows):
        y = top + r * 56
        g.append(text(12, y + 19, name, "d-b") + text(12, y + 36, sub, "d-s"))
        for i, (t, cls) in enumerate(cells):
            on = " d-i" if cls == "f" else " d-w" if cls == "w" else ""
            g.append(box(x0 + i * w + 2, y, 124, 44, cls) + text(x0 + i * w + 64, y + 27, t, "d-t" + on, "middle"))
    return svg(258, g)


def output():
    """Today's output beside the new one."""
    g = []
    for x, title, cls in ((12, "A Taproot address, today", "w"), (382, "The new address", "a")):
        g.append(box(x, 12, 346, 226, "") + text(x + 18, 38, title, "d-b"))
        g.append(box(x + 113, 54, 120, 34, cls) + text(x + 173, 75, "the coins", "d-t", "middle"))
    g.append(path("M185 90V108M102 126V108H268V126", ""))
    g.append(box(30, 128, 144, 44, "w") + lines(102, 146, ["a public key"], "d-t") + lines(102, 162, ["opens everything"], "d-s"))
    g.append(box(196, 128, 144, 44, "") + lines(268, 146, ["scripts"], "d-t") + lines(268, 162, ["the other way in"], "d-s"))
    g.append(arrow(102, 210, 102, 176, "w"))
    g.append(text(30, 227, "A quantum computer finds the private key.", "d-t d-w"))
    g.append(arrow(555, 90, 555, 124, "a"))
    g.append(box(455, 128, 200, 44, "f") + lines(555, 146, ["a hash of the script"], "d-t d-i") + lines(555, 162, ["the only way in"], "d-s d-i"))
    g.append(arrow(555, 210, 555, 176, "d"))
    g.append(text(555, 227, "It finds hashes, and no curve to work on.", "d-t", "middle"))
    return svg(250, g)


def sizes():
    """One payment under each signature."""
    rows = [[c.strip(" *") for c in r.strip("| ").split(" | ")] for r in fork.table_choice().splitlines()[2:]]
    rows = sorted(((r[0], int(r[4].replace(",", ""))) for r in rows), key=lambda r: r[1])
    top, x0, span = max(v for _, v in rows), 206, 460
    g = [text(12, 20, "Size of a payment, vB", "d-s")]
    for i, (name, v) in enumerate(rows):
        y, w, hot = 34 + i * 29, span * v / top, "SHRINCS" in name
        g.append(text(x0 - 12, y + 14, name, "d-t" if hot else "d-s", "end"))
        g.append(f'<path class="{"barf" if hot else "barm"}" d="M{x0} {y + 2}h{w - 3:.1f}a3 3 0 0 1 3 3v10a3 3 0 0 1 -3 3h{3 - w:.1f}z">'
                 f'<title>{html.escape(name)}: {v:,} vB</title></path>')
        g.append(text(x0 + w + 8, y + 14, f"{v:,}", "d-t"))
    g.append(f'<path class="ln" d="M{x0} 30V{36 + 29 * len(rows)}"/>')
    return svg(46 + 29 * len(rows), g)


def key():
    """The two halves of a SHRINCS key."""
    g = [box(310, 12, 120, 44, "f") + lines(370, 30, ["one key"], "d-t d-i") + lines(370, 46, ["48 bytes"], "d-s d-i")]
    g.append(path("M370 58V74M178 92V74H562V92", "a"))
    g.append(box(12, 92, 332, 172, "a") + text(30, 116, "Everyday: one-time keys in a row", "d-b"))
    for i, size in enumerate((548, 564, 580, 596)):
        x = 30 + i * 74
        g.append(box(x, 132, 62, 44, "", 4) + text(x + 31, 151, f"no. {i + 1}", "d-t", "middle") + text(x + 31, 167, f"{size} B", "d-s", "middle"))
        if i < 3:
            g.append(arrow(x + 63, 154, x + 73, 154, "a"))
    g.append(lines(30, 202, ["Each use costs 16 bytes more than the last.", "The wallet must remember the count: using one",
                             "twice can let a thief forge a signature."], "d-s", "start", 17))
    g.append(box(396, 92, 332, 172, "") + text(414, 116, "Fallback: works without memory", "d-b"))
    g.append(path("M562 136L468 176H656ZM468 176V182M656 176V182", ""))
    g.append(text(562, 166, "5,777 B", "d-t", "middle"))
    g.append(lines(414, 202, ["Always the same size, at any time.", "For a wallet restored from its seed words,",
                              "or whenever the count is in doubt."], "d-s", "start", 17))
    return svg(276, g)


def rescue():
    """Promise, wait, open; and why a thief comes too late."""
    y = 128
    g = [path(f"M12 {y}H728", "")]
    g.append(text(12, 24, "The owner", "d-b"))
    for x, w, t, sub, cls in ((12, 176, "1. Promise", ["a hash of the secret,", "locked to a new key"], "a"),
                              (226, 150, "2. Wait", ["1,008 blocks,", "about a week"], "d"),
                              (414, 176, "3. Open", ["show the secret, move", "the old coins"], "f")):
        g.append(card(x, 36, w, 68, t, sub, cls))
    g.append(arrow(190, 70, 222, 70, "a") + arrow(378, 70, 410, 70, "a"))
    g.append(text(604, 66, "The coins are in a", "d-s") + text(604, 81, "new address.", "d-s"))
    for x, t in ((100, "promise in a block"), (502, "secret first seen")):
        g.append(f'<circle cx="{x}" cy="{y}" r="5" fill="var(--accent)"/>' + path(f"M{x} 106V122", "a"))
        g.append(text(x, y + 22, t, "d-s", "middle"))
    g.append(path("M502 156V176", "w"))
    g.append(text(12, 196, "A thief with a quantum computer", "d-b"))
    g.append(card(414, 178, 176, 58, "Sees the secret", ["and promises it too"], "w"))
    g.append(arrow(592, 207, 614, 207, "w"))
    g.append(card(618, 178, 110, 58, "Refused", ["promised too late"], "w"))
    g.append(lines(12, 216, ["Before this moment it has the old private key,", "but not the secret behind the hash."], "d-s", "start"))
    return svg(250, g)


def svg(h, parts):
    return f'<svg viewBox="0 0 {W} {h}" role="img" aria-label="ALT">{"".join(parts)}</svg>'


FIGURES = {   # name: (drawing, title, caption, description for screen readers)
    "stages": (stages, "The three stages",
               "Nothing changes for anybody until stage 2, and an old coin can move in the ordinary way until stage 3.",
               "Table over time. The new address works from stage 1. Old addresses receive coins until stage 2. Old coins are spent with a "
               "curve signature: freely until stage 2, then only to new addresses, and from stage 3 only with a rescue."),
    "output": (output, "Where the key used to be",
               "Shor's algorithm turns a public key into its private key. A Taproot address is a public key, so its coins are exposed "
               "from the moment they arrive. The new address holds a hash.",
               "Two addresses side by side. Taproot can be opened with a public key, which a quantum computer breaks. The new address "
               "can only be opened by the script behind its hash."),
    "sizes": (sizes, "What each signature does to a payment",
              "One coin in, two out. The two orange bars are the two halves of SHRINCS. The SHRINCS sizes are what the node measured, the others "
              "come from the published sizes.",
              "Bar chart of payment sizes in vB; the same numbers are in the table above."),
    "key": (key, "One key, two ways to sign",
            "Both signatures belong to the same address. The node sees from the first byte which one it is.",
            "Diagram: one 48-byte key leads to two parts. Everyday signatures use one-time keys in a row and start at 548 bytes, 16 more "
            "each time. The fallback is always 5,777 bytes and needs no memory."),
    "rescue": (rescue, "A rescue, and a thief who comes too late",
               "A promise counts only if it is 1,008 blocks older than the moment the chain first showed the secret. The owner knew the secret before "
               "that moment. A thief learns it at that moment.",
               "Timeline. The owner puts a promise in a block, waits 1,008 blocks, then shows the secret and moves the coins. A thief sees "
               "the secret at that point and promises it too, but too late, and is refused."),
}


def render(name, number):
    draw, title, caption, alt = FIGURES[name]
    pic = draw().replace("ALT", html.escape(alt, quote=True))
    return (f'<figure class="fig" id="fig-{name}"><div class="fig-stage">{pic}</div>'
            f'<figcaption><b>Fig. {number}.</b> <span class="fig-title">{title}.</span> {caption}</figcaption></figure>')
