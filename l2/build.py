"""Builds the transactions. Everything here is untrusted by the contract."""
from dataclasses import dataclass

import keys
from contract import (ANSWERED, BATCH, ESCROW, GROUP, KEY_DEPTH, REC, RECORD_DEPTH, SLOT_DEPTH, STATE, ZERO, le,
                      wallet_leaf)
from state import NOTHING, Acct, View, data_tree, i4, message, place, record
from tx import H, H2, Tx, challenge, spk, tapleaf

RBF = 0xFFFFFFFD
START_TIME = 500_000_000    # a lock time in 1985: always past, free to vary


@dataclass
class Coin:
    txid: bytes
    vout: int
    amount: int
    key: int
    pk: bytes


def pick_salt(contract, body):
    """A last byte that keeps the state leaf's first byte off zero."""
    for k in range(256):
        h = H(body + bytes([k]))
        leaf = contract.state_leaf(h)
        if leaf[0]:
            return bytes([k]), h, leaf
    raise RuntimeError("no salt")


def bits_of(sig, m, prefix="w"):
    """Witness items for C.one_time: chain values and digits as bits."""
    out = {}
    for i, (s, d) in enumerate(zip(sig, keys.digits(m), strict=True)):
        out[f"{prefix}{i}"] = s
        out |= {f"{prefix}{i}.{k}": (d >> k) & 1 for k in range(4)}
    return out


def path(prefix, nodes):
    return {f"{prefix}{k}": s for k, s in enumerate(nodes)}


class Second:
    """Input 1: a coin of ours, or an escrow."""


@dataclass
class Pay(Second):
    wallet: object
    coin: Coin

    @property
    def leaf(self):
        return bytes(wallet_leaf(self.coin.pk).code)

    @property
    def program(self):
        return tapleaf(self.leaf)

    @property
    def outpoint(self):
        return self.coin.txid, self.coin.vout

    @property
    def amount(self):
        return self.coin.amount

    def items(self, m, common):
        a = wallet_leaf(self.coin.pk)
        w = a.witness({"m": m} | bits_of(self.wallet.sign(self.coin.key, m), m) | common)
        return w + [self.leaf, b"\xc1"]


@dataclass
class Escrow(Second):
    contract: object
    data: dict            # its fields
    txid: bytes
    amount: int
    free: bool = True
    ctx: dict = None      # set by the transaction builder
    vout: int = 1

    outpoint = property(lambda self: (self.txid, self.vout))
    leaf = property(lambda self: bytes(self.contract.escrow.code))

    @property
    def hash(self):
        return H(b"".join(self.data[k] for k, _ in ESCROW))

    @property
    def program(self):
        return self.contract.escrow_program(self.hash)

    def items(self, m, common):
        c, a = self.ctx, self.contract.escrow
        w = dict(self.data, ecode=self.contract.escrow_root, X=c["X"], a0=le(c["a0"], 8), oa=le(c["a0n"], 8),
                 a1=le(self.amount, 8), ra=le(c["ra"], 8), rp=c["rp"], **common)
        w |= {"i." + k: v for k, v in c["old"].items()} | {"o." + k: v for k, v in c["new"].items()}
        w["free"] = int(self.free)
        if not self.free:
            w |= {"ofn": i4(c["new"]["fn"]), "enn": i4(self.data["en"])}
        path_ = self.contract.escrow_paths[0]
        return a.witness(w) + [self.leaf, b"\xc1" + b"".join(path_ + [self.contract.state_leaf(self.hash)])]


def ledger_tx(view, leaf, values, change, outs, second, seq1=RBF, amount=None):
    """The transaction that takes ``view`` one step on through ``leaf``.

    values: named witness items of the leaf's own. change: new state fields.
    outs: (sats, program) after output 0."""
    c, a = view.contract, view.contract.leaves[leaf]
    names = set().union(*a.hints)
    old, new = view.s, {**view.s, **change}
    body = b"".join(new[k] for k, _ in STATE[:-1])
    salt, h, nl = pick_salt(c, body)
    new["salt"] = salt
    amount = view.amount if amount is None else amount
    h_old = view.hash(old)
    P, GP = view.last, view.before_last
    w = dict(old, code=c.root, X=view.x, nsalt=salt, nl0=nl[:1], nl1=nl[1:], pv=P[:5], gp=P[5:41], prest=P[41:])
    if P[5:41] != view.gid:
        w |= {"g1": GP[:4], "g2": GP[5:41], "g3": GP[42:82], "g4": GP[83:96], "ghs": view.past, "g5": GP[131:]}
    tx = Tx([(view.x, 0, RBF), (*second.outpoint, seq1)],
            [(amount, spk(c.program(h)))] + [(v, spk(p)) for v, p in outs], START_TIME)
    spent = [(view.amount, spk(c.program(h_old))), (second.amount, spk(second.program))]
    lone = {"lt": None, "a0": le(view.amount, 8), "a1": le(second.amount, 8), "i1": second.program,
            "op1": second.outpoint[0] + le(second.outpoint[1]), "q1": le(seq1)}
    last_out = {"ca": le(outs[-1][0], 8), "cp": outs[-1][1], "ra": le(outs[-1][0], 8), "rp": outs[-1][1]}
    leaves = [tapleaf(c.scripts[leaf]), tapleaf(second.leaf)]
    while True:                                    # vary the lock time until both digests fit the trick
        ms = [tx.sighash(i, spent, leaves[i]) for i in (0, 1)]
        es = [challenge(m) for m in ms]
        if all(1 <= e[31] <= 126 for e in es):
            break
        tx.locktime += 1
    lone["lt"] = le(tx.locktime)

    def common(i):
        return {"e31": es[i][:31], "eb": es[i][31:]}
    w = {k: v for k, v in (w | lone | last_out).items() if k in names} | {"tl": leaves[0]} | common(0) | values
    control = b"\xc1" + b"".join(c.paths[leaf] + [c.state_leaf(h_old)])
    tx.wit[0] = a.witness(w) + [c.scripts[leaf], control]
    extra = common(1)
    if isinstance(second, Escrow):
        second.ctx = {"X": view.x, "a0": view.amount, "a0n": amount, "ra": outs[0][0], "rp": outs[0][1],
                      "old": old, "new": new}
        extra |= {"lt": le(tx.locktime), "op1": lone["op1"], "q1": le(seq1), "tl": leaves[1]}
    tx.wit[1] = second.items(ms[1], extra)
    tx.spent = spent
    return tx


def slot_hints(view, n):
    size = 1 << SLOT_DEPTH
    return {"sq": n // size, "si": n % size} | path("sp", view.slots.path(n % size))


def batch_hints(view, n):
    return view.batches[n].fields() | slot_hints(view, n)


def escrow_out(view, n, kind, refund, x):
    c = view.contract
    data = {"gid": view.gid, "lc": c.root, "ex": x, "en": le(n), "refund": refund, "kind": bytes([kind])}
    body = b"".join(data[k] for k, _ in ESCROW[:-1])
    salt, h, leaf = pick_salt(c, body)
    return c.escrow_program(h), {"refund": refund, "esalt": salt, "el0": leaf[:1], "el1": leaf[1:]}


def genesis(contract, view_gid, seed_amount, second_in, out_change):
    """Unsigned first transaction: two inputs, an empty ledger, change."""
    s = View.first_state(view_gid)
    salt, h, _ = pick_salt(contract, b"".join(s[k] for k, _ in STATE[:-1]))
    txid, n = view_gid[:32], i4(view_gid[32:])
    return Tx([(txid, n, RBF), (*second_in, RBF)],
              [(seed_amount, spk(contract.program(h)))] + out_change)


# ------------------------------------------------------------------ actions
def commit(view, groups, pay, refund, change_program, fee):
    c, p = view.contract, view.contract.p
    n = view.n("tn") + 1
    w = {}
    for g, (recs, post) in enumerate(groups):
        w |= {f"r{g}": recs, f"s{g}": post}
    size = 1 << SLOT_DEPTH
    slot = n % size
    data = data_tree(view.s["ts"], groups)
    body = {"bx": view.x, "bp": view.s["ts"], "bd": data.root, "bn": groups[-1][1], "bc": view.s["dc"],
            "bt": ZERO[RECORD_DEPTH], "bo": le(0)}
    leaf = H(b"".join(body[k] for k, _ in BATCH))
    after = view.slots.copy()
    after.set(slot, leaf)
    bond = p.bond + p.fee
    prog, esc = escrow_out(view, n, 0, refund, view.x)
    w |= esc | slot_hints(view, n) | {"oldslot": view.slots.node(0, slot), "tnn": n - 1, "fnn": view.n("fn")}
    return ledger_tx(view, f"commit{len(groups)}", w, {"ts": groups[-1][1], "tn": le(n), "pend": after.root},
                     [(bond, prog), (pay.amount - bond - fee, change_program)], pay)


def deposit(view, key, exit_program, amount, pay, change_program, fee):
    i = view.n("dc")
    after = view.dep_tree.copy()
    after.set(i, Acct(key, exit_program, 0, amount, 0).leaf())
    w = {"key": key, "prog": exit_program, "amt": amount, "dcn": i, "v0": view.amount}
    return ledger_tx(view, "deposit", w | path("dp", view.dep_tree.path(i)), {"dep": after.root, "dc": le(i + 1)},
                     [(pay.amount - amount - fee, change_program)], pay, amount=view.amount + amount)


def bond_of(view, b, free):
    return Escrow(view.contract, b.escrow, b.txid, view.contract.p.bond + view.contract.p.fee, free)


def stake_of(view, d, free=True):
    return Escrow(view.contract, d.escrow, d.txid, view.contract.p.price, free)


def edited(view, b, g, k, leaf, opened):
    """Root of the waiting batches after a change to one record's demand."""
    asked = b.asked.copy()
    asked.set(place(g, k), leaf)
    f = b.fields() | {"bt": asked.root, "bo": le(len(b.demands) + opened)}
    after = view.slots.copy()
    after.set(b.n % (1 << SLOT_DEPTH), H(b"".join(f[k] for k, _ in BATCH)))
    return after.root


def finalize(view, wait=None):
    n = view.n("fn") + 1
    b = view.batches[n]
    w = batch_hints(view, n) | {"fnn": n - 1, "tnn": view.n("tn"),
                                "cv": b.raw[:5], "crest": b.raw[41:]}
    return ledger_tx(view, "finalize", w, {"fn": le(n), "fs": b.new},
                     [(view.contract.p.bond, b.escrow["refund"])], bond_of(view, b, False),
                     seq1=view.contract.p.window if wait is None else wait)


def fraud(view, n, g, reward_program):
    b = view.batches[n]
    acc = view.at_group(n, g)
    recs, post = b.groups[g]
    w = batch_hints(view, n) | {"j": n, "fnn": view.n("fn"), "tnn": view.n("tn"), "bcn": b.dc,
                                "root": acc.tree.root, "next": acc.next, "post": post}
    w |= path("gp", b.data.path(g)) | {f"gb{k}": (g >> k) & 1 for k in range(b.data.depth)}
    for i in range(GROUP):
        rec = recs[REC * i:REC * (i + 1)]
        h = {}
        acc.step(rec, view.deposits, b.dc, h, f"{i}.")
        t = h.pop(f"{i}.dp", None)
        if t is not None:
            h |= path(f"{i}.dp", view.dep_tree.path(t))
        w |= h | {f"rec{i}": rec}
    ch = {"tn": le(n - 1), "ts": b.prev, "sl": b.bx}
    return ledger_tx(view, "fraud", w, ch, [(view.contract.p.bond // 2, reward_program)], bond_of(view, b, True))


def _split(b, g, k):
    recs, raw = b.groups[g][0], b.record(g, k)
    return {"gs": b.starts(g), "g": g, "k": k, "pre": recs[:REC * k], "raw": raw, "rest": recs[REC * (k + 1):],
            "f4": raw[:4], "f8": raw[4:], "bon": len(b.demands)} | path("tp", b.asked.path(place(g, k)))


def demand(view, n, g, k, pay, refund, change_program, fee):
    b, price = view.batches[n], view.contract.p.price
    prog, esc = escrow_out(view, n, 1, refund, view.x)
    w = batch_hints(view, n) | _split(b, g, k) | esc | path("gp", b.data.path(g))
    w |= {"j": n, "fnn": view.n("fn"), "tnn": view.n("tn"), "post": b.groups[g][1]}
    root = edited(view, b, g, k, H(b.what(g, k) + view.x), 1)
    return ledger_tx(view, "demand", w, {"pend": root}, [(price, prog), (pay.amount - price - fee, change_program)], pay)


def answer(view, n, g, k, signature, key_path, reward_program, fee):
    """signature: chain values by the sender's key number ``nonce``."""
    b = view.batches[n]
    d, acc, s = b.demands[g, k], view.at_group(n, g), _split(b, g, k)
    frm = i4(s["f4"])
    who = acc.by[frm]
    m = message(view.gid, s["raw"], who.nonce)
    w = batch_hints(view, n) | s | {"j": n, "fnn": view.n("fn"), "tnn": view.n("tn"), "dx": d.x,
                                    "cv": d.raw[:5], "crest": d.raw[41:], "root": acc.tree.root,
                                    "next4": le(acc.next), "from": frm, "ks": who.key + who.exit, "sn": who.nonce,
                                    "sb": who.balance, "se": who.out, "exit": who.exit}
    for i in range(GROUP - 1):
        w[f"u{i}"] = int(i < k)
        if i < k:
            w |= {f"ef{i}": s["pre"][REC * i:][:4], f"er{i}": s["pre"][REC * i:][4:REC]}
    w |= path("ap", acc.tree.path(frm)) | path("kp", key_path) | bits_of(signature, m)
    stake = stake_of(view, d)
    return ledger_tx(view, "answer", w, {"pend": edited(view, b, g, k, ANSWERED, -1), "cl": d.x},
                     [(stake.amount - fee, reward_program)], stake)


def timeout(view, n, g, k, reward_program, fee, wait=None):
    b = view.batches[n]
    d, i = b.demands[g, k], place(g, k)
    w = batch_hints(view, n) | {"j": n, "fnn": view.n("fn"), "tnn": view.n("tn"), "what": b.what(g, k), "dx": d.x,
                                "cv": d.raw[:5], "crest": d.raw[41:]}
    w |= path("tp", b.asked.path(i)) | {f"tb{h}": (i >> h) & 1 for h in range(RECORD_DEPTH)}
    stake = stake_of(view, d)
    ch = {"tn": le(n - 1), "ts": b.prev, "sl": b.bx, "cl": d.x}
    return ledger_tx(view, "timeout", w, ch, [(stake.amount - fee, reward_program)], stake,
                     seq1=view.contract.p.answer if wait is None else wait)


def claim(view, i, pay, change_program, fee):
    a, was = view.final.by[i], view.paid.get(i, 0)
    after = view.paid_tree.copy()
    after.set(i, le(a.out) + bytes(28))
    w = {"idx": i, "root": view.final.tree.root, "next4": le(view.final.next), "key": a.key, "prog": a.exit,
         "nb": le(a.nonce) + le(a.balance), "ex": a.out, "was": was, "v0": view.amount}
    w |= path("ap", view.final.tree.path(i)) | path("pp", view.paid_tree.path(i))
    return ledger_tx(view, "claim", w, {"paid": after.root},
                     [(a.out - was, a.exit), (pay.amount - fee, change_program)], pay, amount=view.amount - (a.out - was))


def touch(view, second, out):
    return ledger_tx(view, "touch", {}, {}, [out], second)


# ------------------------------------------------------------- the operator
class Operator:
    """Collects signed records and packs them into batches."""

    def __init__(self, view):
        self.view, self.queue, self.signatures = view, [], {}

    def submit(self, rec, nonce, signature, key_path):
        """Check a signed record the way the answer leaf will."""
        frm = i4(rec[:4])
        acc = self.view.tip.by.get(frm)
        leaf = keys.recover(signature, message(self.view.gid, rec, nonce))
        for k, s in enumerate(key_path):
            leaf = H(s + leaf) if nonce >> k & 1 else H(leaf + s)
        if acc is None or leaf != acc.key or len(key_path) != KEY_DEPTH:
            raise ValueError("not signed by the sender")
        self.signatures[rec, nonce] = signature, key_path
        self.queue.append((rec, nonce))

    def pack(self, size=None):
        """[(records, state after)] for the next batch.

        Two rules keep every signature answerable: an account sends once in a
        group, and only if it was open when the group began."""
        acc = self.view.tip.copy()
        dc = self.view.n("dc")
        todo = [(record(0, i, 0), None) for i in range(acc.next, dc)] + self.queue
        groups, self.queue = [], []
        while todo:
            recs, sent, known, rest = [], set(), set(acc.by), []
            for rec, nonce in todo:
                f = i4(rec[:4])
                ok = f == 0 or (f in known and f not in sent and acc.by[f].nonce == nonce)
                if len(recs) < GROUP and ok and acc.step(rec, self.view.deposits, dc):
                    recs.append(rec)
                    sent.add(f)
                else:
                    rest.append((rec, nonce))
            if not recs:
                self.queue = rest
                break
            recs += [NOTHING] * (GROUP - len(recs))
            groups.append((b"".join(recs), acc.commitment()))
            todo = rest
            if size and len(groups) == size:
                self.queue = [r for r in rest if r[1] is not None]
                break
        size = size or next(m for m in sorted(self.view.contract.p.groups) if m >= len(groups))
        blank = (NOTHING * GROUP, groups[-1][1] if groups else acc.commitment())
        return groups + [blank] * (size - len(groups))
