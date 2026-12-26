"""The white paper's figures, drawn as SVG. Colours and type come from paper/paper.css.

Numbers in the figures come from model/layer2.py, so from the run on the node."""
import html
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "model"))
import layer2  # noqa: E402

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


def life():
    """Life of a payment: the straight way on top, the two objections below."""
    g, y, h = [text(12, 22, "The way a payment goes", "d-s")], 36, 74
    xs = [(12, 96), (138, 118), (286, 118), (434, 144), (608, 120)]
    cards = [("Deposit", ["on Bitcoin"], ""), ("Pay", ["signed, given to", "the operator"], "d"),
             ("Batch", ["on Bitcoin,", "with a bond"], "a"), ("Wait", ["144 blocks: anyone", "can object"], ""),
             ("Final", ["withdrawals can", "be paid out"], "f")]
    for (x, w), (t, sub, cls) in zip(xs, cards):
        g.append(card(x, y, w, h, t, sub, cls))
    for (x, w), (x2, _) in zip(xs, xs[1:]):
        g.append(arrow(x + w + 4, y + h / 2, x2 - 4, y + h / 2, "a"))
    mid, up = 506, y + h
    g += [path(f"M{mid} {up}V136M190 136H{mid}M190 136V150M{mid} 136V150", "w")]
    g += [arrow(190, 140, 190, 158, "w"), arrow(mid, 140, mid, 158, "w")]
    g.append(text(12, 178, "Objections", "d-s"))
    g.append(card(95, 160, 190, 58, "A balance is wrong", ["Bitcoin runs 12 records again"], "w"))
    g.append(card(411, 160, 190, 58, "A signature is missing", ["anyone can demand it"], "w"))
    g += [arrow(190, 220, 190, 262, "w"), arrow(456, 220, 456, 262, "w"), path("M560 220V291H668", "")]
    g += [arrow(668, 291, 668, y + h + 4, "")]
    g.append(text(448, 246, "not shown in 36 blocks", "d-s", "end"))
    g.append(text(572, 283, "shown", "d-s"))
    g.append(card(95, 264, 406, 54, "The batch is dropped, and every later one", ["Its author loses the bond. Balances stay as they were."], "w"))
    return svg(334, g)


def mirror():
    g = []
    rows = ["version, lock time", "two inputs it spends", "their amounts", "outputs: the vault, then change"]
    for x, title, sub, cls in ((12, "The real transaction", "what Bitcoin sees", ""),
                               (478, "The description", "what the sender told the script", "a")):
        g.append(box(x, 12, 250, 176, cls))
        g.append(text(x + 16, 38, title, "d-b") + text(x + 16, 55, sub, "d-s"))
        for i, r in enumerate(rows):
            g.append(box(x + 16, 68 + i * 28, 218, 22, "", 4) + text(x + 26, 83 + i * 28, r, "d-s"))
    for x, m in ((137, "hash m"), (603, "hash m′")):
        g.append(arrow(x, 190, x, 222, "a") + box(x - 46, 224, 92, 30, "f") + text(x, 243, m, "d-t d-i", "middle"))
    g.append(arrow(185, 239, 274, 239, "a") + arrow(555, 239, 466, 239, "a"))
    g.append(box(278, 212, 184, 54, "a") + text(370, 235, "OP_CHECKSIG", "d-b", "middle")
             + text(370, 252, "are they the same?", "d-s", "middle"))
    g.append(lines(370, 92, ["The only key used is", "the number 1, which", "everybody knows."], "d-s"))
    g.append(arrow(320, 268, 320, 296, "") + arrow(420, 268, 420, 296, "w"))
    g.append(text(316, 314, "yes: the rules apply", "d-t d-g", "end") + text(424, 314, "no: refused", "d-t d-w"))
    return svg(328, g)


def state():
    g = []
    for i, (x, n, s) in enumerate(((12, "Vault, step 41", "state 41"), (262, "Vault, step 42", "state 42"),
                                   (512, "Vault, step 43", "state 43"))):
        g.append(box(x, 12, 216, 190, ""))
        g.append(text(x + 108, 34, n, "d-b", "middle"))
        g.append(path(f"M{x + 108} 78V94M{x + 58} 110V94H{x + 158}V110", "a"))
        g.append(box(x + 48, 48, 120, 30, "") + text(x + 108, 67, "root = address", "d-t", "middle"))
        g.append(box(x + 12, 112, 92, 50, "f") + lines(x + 58, 134, ["the scripts"], "d-t d-i") + lines(
            x + 58, 150, ["never change"], "d-s d-i"))
        g.append(box(x + 112, 112, 92, 50, "a") + lines(x + 158, 134, [s], "d-t") + lines(
            x + 158, 150, ["a hash"], "d-s"))
        g.append(text(x + 108, 187, ["5.0 bitcoin", "5.1 bitcoin", "5.1 bitcoin"][i], "d-s", "middle"))
        if i < 2:
            g.append(arrow(x + 218, 107, x + 248, 107, "a"))
    g.append(path("M120 204V222H370V206M370 222H620V206", "d"))
    g.append(text(245, 240, "a deposit adds 0.1", "d-s", "middle") + text(495, 240, "a batch changes balances only", "d-s", "middle"))
    return svg(254, g)


def fraud():
    g = [text(12, 24, "The batch on Bitcoin", "d-s")]
    x = 12
    states = [("state 0", ""), ("state 1", ""), ("state 2", "w"), ("state 3", "w")]
    for i, (s, cls) in enumerate(states):
        g.append(box(x, 38, 78, 40, cls) + text(x + 39, 62, s, "d-t", "middle"))
        if i < 3:
            for k in range(12):
                g.append(f'<rect x="{x + 94 + (k % 6) * 17:g}" y="{41 + (k // 6) * 19}" width="13" height="15" rx="2" '
                         f'class="box {"w" if i == 1 else "a"}"/>')
            g.append(text(x + 143, 94, "12 payments", "d-s", "middle"))
        x += 212
    g.append(path("M302 104V122", "w") + path("M206 122H512M206 122V128M512 122V128", "w"))
    g.append(arrow(359, 122, 359, 144, "w"))
    g.append(box(130, 146, 458, 86, "w"))
    g.append(text(148, 170, "One transaction runs these 12 again, inside Bitcoin", "d-b"))
    g.append(text(148, 192, "Starting from state 1, the balances come to", "d-t"))
    g.append(text(570, 192, "4,995,300 sats", "d-m", "end"))
    g.append(text(148, 214, "The batch says", "d-t") + text(570, 214, "13,995,300 sats", "d-m d-w", "end"))
    g.append(arrow(240, 234, 240, 262, "w") + arrow(478, 234, 478, 262, "w"))
    g.append(card(130, 264, 220, 56, "The batch falls", ["and every batch after it"], "w"))
    g.append(card(368, 264, 220, 56, "The bond is split", ["half to the finder, half to the miner"], ""))
    return svg(334, g)


def weights():
    rows = [[c.strip() for c in r.strip("| ").split(" | ")] for r in layer2.table_steps().splitlines()[2:]]
    rows = [(r[0], int(r[3].replace(",", ""))) for r in rows]
    top, x0, span = max(v for _, v in rows), 306, 360
    g = [text(12, 20, "Size on Bitcoin, vB", "d-s")]
    for i, (name, v) in enumerate(rows):
        y = 34 + i * 25
        w = max(3, span * v / top)
        hot = "5,376" in name or "false balance" in name
        g.append(text(x0 - 12, y + 13, name, "d-s" if not hot else "d-t", "end"))
        g.append(f'<path class="{"barf" if hot else "barm"}" d="M{x0} {y + 2}h{w - 3:.1f}a3 3 0 0 1 3 3v8a3 3 0 0 1 -3 3h{3 - w:.1f}z">'
                 f'<title>{html.escape(name)}: {v:,} vB</title></path>')
        g.append(text(x0 + w + 8, y + 13, f"{v:,}", "d-t"))
    g.append(f'<path class="ln" d="M{x0} 30V{36 + 25 * len(rows)}"/>')
    return svg(46 + 25 * len(rows), g)


def dots(x, y, n, cols, cell):
    """n dots in rows of cols, drawn as dotted lines."""
    d = ""
    while n > 0:
        k = min(n, cols)
        d += f"M{x:g} {y:g}h{(k - 1) * cell + .01:g}"
        n, y = n - k, y + cell
    return (f'<path d="{d}" fill="none" stroke="var(--accent)" stroke-width="2.7" stroke-linecap="round" '
            f'stroke-dasharray="0 {cell}"/>')


def capacity():
    b = layer2._batch(layer2.run())["vsize"]
    vb = layer2.payment_vb()
    g = [text(16, 40, "5,376", "d-n"), text(104, 40, "payments in the layer 2", "d-t"), dots(18, 60, 5376, 96, 4)]
    y = 40
    for name, scheme in (("payments, Schnorr, as today", 0), ("payments, WOTS+ opcode", 1), ("payments, ML-DSA-44", 3)):
        n = int(b // vb[layer2.RIVALS[scheme]])
        g.append(text(438, y, str(n), "d-n") + text(498, y, name, "d-t") + dots(440, y + 20, n, 72, 4))
        y += 86
    return svg(298, g)


def quantum():
    g = []
    for x, title, cls in ((12, "A Taproot output, today", "w"), (382, "The vault in this paper", "a")):
        g.append(box(x, 12, 346, 226, "") + text(x + 18, 38, title, "d-b"))
        g.append(box(x + 113, 54, 120, 34, cls) + text(x + 173, 75, "the coins", "d-t", "middle"))
    # today
    g.append(path("M185 90V108M102 126V108H268V126", ""))
    g.append(box(30, 128, 144, 44, "w") + lines(102, 146, ["a public key"], "d-t") + lines(102, 162, ["opens everything"], "d-s"))
    g.append(box(196, 128, 144, 44, "") + lines(268, 146, ["scripts"], "d-t") + lines(268, 162, ["the other way in"], "d-s"))
    g.append(arrow(102, 210, 102, 176, "w"))
    g.append(text(30, 227, "A quantum computer finds the private key.", "d-t d-w"))
    # vault
    g.append(path("M555 90V108M472 126V108H638V126", "a"))
    g.append(box(400, 128, 144, 44, "f") + lines(472, 146, ["scripts"], "d-t d-i") + lines(472, 162, ["the only way in"], "d-s d-i"))
    g.append(box(566, 128, 144, 44, "a") + lines(638, 146, ["the state"], "d-t") + lines(638, 162, ["can never run"], "d-s"))
    g.append(arrow(472, 210, 472, 176, "d"))
    g.append(text(400, 227, "It finds hashes, and no key to work on.", "d-t"))
    return svg(250, g)


def svg(h, parts):
    return f'<svg viewBox="0 0 {W} {h}" role="img" aria-label="ALT">{"".join(parts)}</svg>'


FIGURES = {   # name: (drawing, title, caption, description for screen readers)
    "life": (life, "From deposit to withdrawal",
             "Only the boxes with a solid border are on Bitcoin. If nobody objects for 144 blocks, about a day, the batch "
             "is final. Either objection can drop it, and then its author pays.",
             "Flow chart: deposit, pay, batch, wait 144 blocks, final. Two objections branch off the wait. A wrong balance is "
             "run again by Bitcoin and drops the batch. A missing signature is demanded: shown, the batch goes on; not shown in "
             "36 blocks, the batch is dropped and its author loses the bond."),
    "mirror": (mirror, "How a script sees its own transaction",
               "The sender describes the transaction to the script, and the script turns that into a signature. Bitcoin compares "
               "it with the real transaction. A false description gives another hash, and the spend fails.",
               "Diagram: the real transaction and the sender's description of it are each hashed. OP_CHECKSIG compares the two. "
               "Equal: the rules apply. Different: refused."),
    "state": (state, "A vault that remembers",
              "The address is a hash of two things: the scripts, which stay the same, and the state, which each step replaces. "
              "Each step moves the coins to the address of the next state. The amounts are examples.",
              "Three boxes in a row, steps 41 to 43 of the vault. Each shows a root made of the unchanging scripts and a "
              "changing state. A deposit adds 0.1 bitcoin, then a batch changes only balances."),
    "fraud": (fraud, "How a false balance falls",
              "Here account 1 gave itself 9,000,000 sats, as in the run of section 8. The proof repeats twelve payments and nothing else, so its size "
              "does not depend on the size of the batch. The sums are examples.",
              "Diagram: a batch as a chain of states with twelve payments between them. State 2 is false. One transaction runs "
              "its twelve payments again and gets another balance. The batch and all later ones fall, and the bond is split."),
    "weights": (weights, "What each step takes on Bitcoin",
                "Measured on the patched node. A full batch and a fraud proof are the two large ones. The rest are mostly the "
                "one-time signature of the coin that pays the fee, and the proof of where the vault came from.",
                "Bar chart of transaction sizes in vB; the same numbers are in the table above."),
    "capacity": (capacity, "The same block space, four ways",
                 "Each dot is a payment. All four groups take the same space on Bitcoin, that of one full batch. Layer 2: measured. The others: from the "
                 "sizes in section 11. Deposits, withdrawals and disputes are not counted.",
                 "Four groups of dots: 5,376 payments in the layer 2, and far fewer with today's signatures, a WOTS+ opcode and "
                 "ML-DSA-44; the numbers are in the table above."),
    "quantum": (quantum, "Where the key used to be",
                "Shor's algorithm turns a public key into its private key. A Taproot output is a public key, so it is exposed from the moment it exists. The vault's "
                "output holds none.",
                "Two outputs side by side. Today's Taproot output can be opened with a public key, which a quantum computer breaks. "
                "The vault can only be opened by its scripts and has no key."),
}


def render(name, number):
    draw, title, caption, alt = FIGURES[name]
    pic = draw().replace("ALT", html.escape(alt, quote=True))
    return (f'<figure class="fig" id="fig-{name}"><div class="fig-stage">{pic}</div>'
            f'<figcaption><b>Fig. {number}.</b> <span class="fig-title">{title}.</span> {caption}</figcaption></figure>')
