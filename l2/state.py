"""The rules in plain Python, and the ledger as anyone can rebuild it.

``View`` reads nothing but Bitcoin transactions. The operator, the users and
the watchers each run their own, and ``View.fault`` is how a watcher knows
that a batch is false. The contract enforces the same rules in script.
"""
from dataclasses import dataclass, field

from contract import (ANSWERED, BATCH, DEPTH, GROUP, GROUP_DEPTH, KEY_DEPTH, REC, RECORD_DEPTH, SLOT_DEPTH,
                      STATE, Z, ZERO, le)
from tx import H, H2

CAP = 2**31 - 1
ACCOUNTS = 1 << DEPTH
KEYS = 1 << KEY_DEPTH


def i4(b):
    return int.from_bytes(b, "little")


def record(frm, to, amount):
    return le(frm) + le(to) + le(amount)


NOTHING = record(0, 0, 0)


class Tree:
    """Sparse Merkle tree. Absent leaves are 32 zero bytes."""

    def __init__(self, depth, nodes=None):
        self.depth, self.nodes = depth, dict(nodes or {})

    def copy(self):
        return Tree(self.depth, self.nodes)

    def node(self, level, i):
        return self.nodes.get((level, i), ZERO[level])

    @property
    def root(self):
        return self.node(self.depth, 0)

    def set(self, i, leaf):
        self.nodes[0, i] = leaf
        for lv in range(self.depth):
            i >>= 1
            self.nodes[lv + 1, i] = H(self.node(lv, 2 * i) + self.node(lv, 2 * i + 1))

    def path(self, i):
        return [self.node(lv, (i >> lv) ^ 1) for lv in range(self.depth)]


@dataclass
class Acct:
    key: bytes      # root of 1,024 one-time keys
    exit: bytes     # P2MR program that withdrawals pay
    nonce: int = 0
    balance: int = 0
    out: int = 0    # withdrawn in total, ever

    def leaf(self):
        return H(self.key + self.exit + le(self.nonce) + le(self.balance) + le(self.out))


class Accounts:
    """Accounts tree plus the number of the next deposit to take in."""

    def __init__(self):
        self.tree, self.by, self.next = Tree(DEPTH), {}, 1

    def copy(self):
        c = Accounts()
        c.tree = self.tree.copy()
        c.by = {i: Acct(**vars(a)) for i, a in self.by.items()}
        c.next = self.next
        return c

    def commitment(self):
        return H(self.tree.root + le(self.next))

    def step(self, rec, deposits, dc, w=None, p=""):
        """Apply one record. Invalid ones change nothing. Returns whether it
        counted. With w, also collect what the fraud leaf needs to re-run it."""
        w = {} if w is None else w
        f, t, a = i4(rec[:4]), i4(rec[4:8]), i4(rec[8:])

        def put(**kw):
            w.update({p + k.replace("_", ""): v for k, v in kw.items()})

        def path(name, tree, i):
            w.update({f"{p}{name}{k}": s for k, s in enumerate(tree.path(i))})

        for at, lim in ((3, 1), (2, 16), (7, 1), (6, 16), (11, 128)):
            if rec[at] >= lim:
                put(ok=0, open=0, w1=0, w2=1, pre=rec[:at], byte=rec[at:at + 1], post=rec[at + 1:], bv=rec[at])
                return False
        if f == 0:
            if t == self.next and t < dc and a == 0:
                put(ok=0, open=1, leaf=deposits[t].leaf())
                path("np", self.tree, t)
                w[p + "dp"] = t      # filled in by the caller, who has the deposit tree
                self.by[t] = Acct(**vars(deposits[t]))
                self.tree.set(t, self.by[t].leaf())
                self.next += 1
                return True
            put(ok=0, open=0, w1=1, w2=1, yt=t, ya=rec[8:])
            return False
        if f == t:
            put(ok=0, open=0, w1=1, w2=0, x=rec[:4], xa=rec[8:])
            return False
        s, r = self.by.get(f), self.by.get(t)
        if s is None or (t and r is None):
            put(ok=0, open=0, w1=0, w2=0, vf=f, vt=t, va=a, missing=1, who=int(s is not None))
            path("vp", self.tree, t if s is not None else f)
            return False
        if s.nonce >= KEYS or s.balance < a or (t == 0 and s.out + a > CAP):
            put(ok=0, open=0, w1=0, w2=0, vf=f, vt=t, va=a, missing=0,
                vk=s.key + s.exit, vn=s.nonce, vb=s.balance, ve=s.out)
            path("vp", self.tree, f)
            return False
        put(ok=1, f=f, t=t, a=a, ks=s.key + s.exit, ns=s.nonce, bs=s.balance, es=s.out)
        path("sp", self.tree, f)
        s.nonce, s.balance, s.out = s.nonce + 1, s.balance - a, s.out + (a if t == 0 else 0)
        self.tree.set(f, s.leaf())
        if t:
            put(kr=r.key + r.exit, nr=r.nonce, br=r.balance, er=r.out)
            path("rp", self.tree, t)
            r.balance += a
            self.tree.set(t, r.leaf())
        return True


def message(gid, rec, nonce):
    """What an account signs: this ledger, this record, this position."""
    return H(gid + rec + le(nonce))


def data_tree(prev, groups):
    """Tree over the groups. groups: [(records, state after)]."""
    t = Tree(GROUP_DEPTH)
    for g, (recs, post) in enumerate(groups):
        t.set(g, H(prev + recs + post))
        prev = post
    return t


@dataclass
class Batch:
    n: int
    bx: bytes
    prev: bytes
    groups: list            # [(144 bytes, 32 bytes)]
    dc: int
    txid: bytes
    raw: bytes              # its transaction, without witness
    escrow: dict
    before: Accounts        # honest accounts before it
    data: Tree = None
    after: Accounts = None  # honest accounts after it
    bad: int = None         # first group whose posted state is wrong
    asked: Tree = field(default_factory=lambda: Tree(RECORD_DEPTH))
    demands: dict = field(default_factory=dict)    # open ones, by (group, position)

    @property
    def new(self):
        return self.groups[-1][1]

    def fields(self):
        return {"bx": self.bx, "bp": self.prev, "bd": self.data.root, "bn": self.new, "bc": le(self.dc),
                "bt": self.asked.root, "bo": le(len(self.demands))}

    def leaf(self):
        f = self.fields()
        return H(b"".join(f[k] for k, _ in BATCH))

    def starts(self, g):
        return self.groups[g - 1][1] if g else self.prev

    def record(self, g, k):
        return self.groups[g][0][REC * k:REC * (k + 1)]

    def what(self, g, k):
        return H(self.starts(g) + self.groups[g][0] + le(k))


def place(g, k):
    """A record's leaf in its batch's tree of demands."""
    return 16 * g + k


@dataclass
class Demand:
    x: bytes
    txid: bytes
    raw: bytes
    escrow: dict


@dataclass
class View:
    contract: object
    gid: bytes
    s: dict = field(default_factory=dict)      # current state, raw fields
    amount: int = 0
    last: bytes = b""                          # newest ledger transaction, no witness
    before_last: bytes = b""
    past: bytes = b""                          # state hash of the one before
    slots: Tree = field(default_factory=lambda: Tree(SLOT_DEPTH))
    deposits: dict = field(default_factory=dict)
    dep_tree: Tree = field(default_factory=lambda: Tree(DEPTH))
    paid: dict = field(default_factory=dict)
    paid_tree: Tree = field(default_factory=lambda: Tree(DEPTH))
    batches: dict = field(default_factory=dict)
    final: Accounts = field(default_factory=Accounts)
    log: list = field(default_factory=list)

    # ---------------------------------------------------------------- state
    @staticmethod
    def first_state(gid):
        empty = Accounts().commitment()
        return {"gid": gid, "fs": empty, "fn": le(0), "ts": empty, "tn": le(0), "pend": ZERO[SLOT_DEPTH],
                "dep": ZERO[DEPTH], "dc": le(1), "paid": ZERO[DEPTH], "sl": Z, "cl": Z,
                "salt": b"\0"}

    @staticmethod
    def hash(s):
        return H(b"".join(s[k] for k, _ in STATE))

    @property
    def x(self):
        return H2(self.last)

    @property
    def tip(self):
        """Honest accounts after every waiting batch."""
        n = i4(self.s["tn"])
        return self.batches[n].after if n in self.batches else self.final

    def n(self, name):
        return i4(self.s[name])

    def start(self, tx):
        """Read the first ledger transaction."""
        t0, n0, _ = tx.vin[0]
        s = next(dict(self.first_state(t0 + le(n0)), salt=bytes([k])) for k in range(256)
                 if self.contract.state_leaf(self.hash(dict(self.first_state(t0 + le(n0)), salt=bytes([k]))))[0])
        if t0 + le(n0) != self.gid or len(tx.vin) != 2:
            raise ValueError("not the first transaction of this ledger")
        if tx.vout[0][1][2:] != self.contract.program(self.hash(s)):
            raise ValueError("output 0 is not an empty ledger")
        self.s, self.amount, self.last = s, tx.vout[0][0], tx.ser(False)
        return self

    # ------------------------------------------------- reading a transaction
    def decode(self, tx):
        """Leaf name and named witness items of the ledger input."""
        *items, script, _ = tx.wit[0]
        name = next(n for n, c in self.contract.scripts.items() if c == script)
        hints = self.contract.leaves[name].hints
        vals = {}
        for names, v in zip(hints, reversed(items), strict=True):
            for k in names:
                vals.setdefault(k, v)
        return name, vals

    def apply(self, tx):
        """Follow one confirmed transaction that spends the ledger."""
        t0, n0, _ = tx.vin[0]
        if (t0, n0) != (self.x, 0):
            raise ValueError("does not spend the ledger")
        name, w = self.decode(tx)
        s, x = dict(self.s, salt=w["nsalt"]), self.x
        raw, txid = tx.ser(False), tx.txid()
        note = {}
        if name.startswith("commit"):
            n = self.n("tn") + 1
            m = int(name[6:])
            groups = [(w[f"r{g}"], w[f"s{g}"]) for g in range(m)]
            b = Batch(n, x, s["ts"], groups, self.n("dc"), txid, raw, None, self.tip)
            b.data = data_tree(b.prev, groups)
            b.escrow = self._escrow(w, x, n, 0)
            self._check(b)
            self.batches[n] = b
            s |= {"ts": b.new, "tn": le(n), "pend": self._slot(b)}
            note = {"n": n, "bad": b.bad}
        elif name == "deposit":
            i, amt = self.n("dc"), tx.vout[0][0] - self.amount
            self.deposits[i] = Acct(w["key"], w["prog"], 0, amt, 0)
            self.dep_tree.set(i, self.deposits[i].leaf())
            s |= {"dep": self.dep_tree.root, "dc": le(i + 1)}
            note = {"account": i, "amount": amt}
        elif name == "finalize":
            b = self.batches.pop(self.n("fn") + 1)
            s |= {"fn": le(b.n), "fs": b.new}
            self.final = b.after
            note = {"n": b.n}
        elif name in ("fraud", "timeout"):
            j = i4(w["j"])
            b = self.batches[j]
            for n in [n for n in self.batches if n >= j]:
                del self.batches[n]
            s |= {"tn": le(j - 1), "ts": b.prev, "sl": b.bx}
            if name == "timeout":
                s["cl"] = w["dx"]
            note = {"n": j}
        elif name == "demand":
            j, g, k = i4(w["j"]), i4(w["g"]), i4(w["k"])
            b = self.batches[j]
            b.demands[g, k] = Demand(x, txid, raw, self._escrow(w, x, j, 1))
            b.asked.set(place(g, k), H(b.what(g, k) + x))
            s["pend"] = self._slot(b)
            note = {"n": j, "group": g, "k": k}
        elif name == "answer":
            j, g, k = i4(w["j"]), i4(w["g"]), i4(w["k"])
            b = self.batches[j]
            del b.demands[g, k]
            b.asked.set(place(g, k), ANSWERED)
            s |= {"pend": self._slot(b), "cl": w["dx"]}
            note = {"n": j, "group": g, "k": k}
        elif name == "claim":
            i = i4(w["idx"])
            self.paid[i] = self.final.by[i].out
            self.paid_tree.set(i, le(self.paid[i]) + bytes(28))
            s |= {"paid": self.paid_tree.root}
            note = {"account": i, "amount": self.amount - tx.vout[0][0]}
        self.past, self.before_last = self.hash(self.s), self.last
        self.s, self.amount, self.last = s, tx.vout[0][0], raw
        if tx.vout[0][1][2:] != self.contract.program(self.hash(s)):
            raise AssertionError(f"model and contract disagree after {name}")
        self.log.append((name, note))
        return name, note

    def _slot(self, b):
        self.slots.set(b.n % (1 << SLOT_DEPTH), b.leaf())
        return self.slots.root

    def _escrow(self, w, x, n, kind):
        return {"gid": self.gid, "lc": self.contract.root, "ex": x, "en": le(n), "refund": w["refund"],
                "kind": bytes([kind]), "esalt": w["esalt"]}

    # ------------------------------------------------------------- watching
    def _check(self, b):
        """Re-run a batch from Bitcoin's copy of it."""
        acc = b.before.copy()
        for g, (recs, post) in enumerate(b.groups):
            for i in range(GROUP):
                acc.step(recs[REC * i:REC * (i + 1)], self.deposits, b.dc)
            if b.bad is None and acc.commitment() != post:
                b.bad = g
        b.after = acc

    def at_group(self, n, g):
        """Honest accounts before group g of batch n."""
        b = self.batches[n]
        acc = b.before.copy()
        for recs, _ in b.groups[:g]:
            for i in range(GROUP):
                acc.step(recs[REC * i:REC * (i + 1)], self.deposits, b.dc)
        return acc

    def fault(self):
        """(batch, group) of the first false state, or None."""
        for n in sorted(self.batches):
            if self.batches[n].bad is not None:
                return n, self.batches[n].bad
        return None

    def transfers(self, n):
        """(group, position, record) of everything that needs a signature."""
        for g, (recs, _) in enumerate(self.batches[n].groups):
            for i in range(GROUP):
                r = recs[REC * i:REC * (i + 1)]
                if i4(r[:4]):
                    yield g, i, r
