"""The whole life of the ledger, thefts included, on any chain in chain.py."""
import copy
import time
from functools import lru_cache

import build as b
import keys
from chain import Purse, Refused, Watcher, open_ledger, sign_all
from contract import GROUP, REC, STATE, Contract, Params, Z, le
from state import NOTHING, i4, message, record
from tx import H, Tx, spk

FEE = 30_000
USERS = 12


@lru_cache(maxsize=None)
def account_keys(i):
    return keys.Account(H(b"account" + bytes([i])))


class Story:
    def __init__(self, chain, params=Params(window=10, answer=4), say=print, users=USERS):
        self.chain, self.say = chain, say
        self.c = Contract(params)
        self.steps, self.refusals = [], []
        self.op = Purse(chain, H(b"operator"))
        self.watch_purse = Purse(chain, H(b"watcher"))
        self.purses = [Purse(chain, H(b"user" + bytes([i]))) for i in range(users)]
        self.accounts = [account_keys(i) for i in range(users)]
        self.thief = Purse(chain, H(b"thief"))
        self.op.receive(40_000_000)
        self.op.receive(1_000_000)
        self.view, first = open_ledger(chain, self.c, self.op, FEE)
        self.record("Create the vault", first, FEE)
        self.watcher = Watcher(chain, self.c, first.ser())
        self.operator = b.Operator(self.view)
        self.exits = {}

    # ------------------------------------------------------------- plumbing
    def record(self, label, tx, fee):
        self.steps.append({"label": label, "txid": tx.txid()[::-1].hex(), "weight": tx.weight(),
                           "vsize": -(-tx.weight() // 4), "fee": fee, "witness": tx.witness_size(0),
                           "height": self.chain.height})
        self.say(f"  {label}: {tx.weight():,} WU")

    def send(self, label, tx):
        fee = self.chain.send(tx)
        out = self.view.apply(tx)
        for p in [self.op, self.watch_purse, *self.purses]:
            p.notice(tx)
        seen = self.watcher.follow()
        if seen.s != self.view.s or seen.amount != self.view.amount:
            raise AssertionError("the watcher sees another state")
        self.record(label, tx, fee)
        return out

    def coin(self, sats=1_000_000):
        """A fresh coin for an attacker: a one-time key can sign only one try."""
        self.thief.receive(sats)
        return b.Pay(self.thief.wallet, self.thief.coins.pop())

    def refused(self, label, make):
        """An attack that is well formed in every way but the rule it breaks.

        It must fail in the mempool and in a block made by a willing miner."""
        tx = make()
        why = []
        for gate in (self.chain.test, self.chain.force):
            try:
                gate(tx)
            except Refused as e:
                why.append(str(e))
            else:
                raise AssertionError(f"accepted: {label}")
        self.refusals.append({"label": label, "mempool": why[0], "block": why[1]})

    # -------------------------------------------------------------- actions
    def open_accounts(self, sats=5_000_000):
        for i, (acc, purse) in enumerate(zip(self.accounts, self.purses)):
            self.exits[i + 1] = purse.address()
            purse.receive(sats + 1_000_000)
            tx = b.deposit(self.view, acc.root, self.exits[i + 1], sats, purse.pay(sats + FEE), purse.address(), FEE)
            self.send(f"Deposit, account {i + 1}", tx)

    def pay(self, frm, to, sats, nonce=None):
        acc = self.accounts[frm - 1]
        waiting = sum(1 for r, _ in self.operator.queue if i4(r[:4]) == frm)
        nonce = self.view.tip.by[frm].nonce + waiting if nonce is None else nonce
        rec = record(frm, to, sats)
        self.operator.submit(rec, nonce, acc.sign(nonce, message(self.view.gid, rec, nonce)), acc.path(nonce))
        return rec, nonce

    def commit(self, label, groups, purse=None):
        purse = purse or self.op
        need = self.c.p.bond + self.c.p.fee + FEE + 1_000
        tx = b.commit(self.view, groups, purse.pay(need), purse.address(), purse.address(), 2 * FEE)
        return self.send(label, tx)[1]["n"]

    def demand(self, n, g, k, purse=None):
        purse = purse or self.watch_purse
        tx = b.demand(self.view, n, g, k, purse.pay(self.c.p.price + FEE), purse.address(), purse.address(), FEE)
        self.send("Demand a signature", tx)

    def answer(self, n, g, k):
        rec = self.view.batches[n].record(g, k)
        nonce = self.view.at_group(n, g).by[i4(rec[:4])].nonce
        sig = self.operator.signatures[rec, nonce]
        self.send("Answer with the signature", b.answer(self.view, n, g, k, *sig, self.op.address(), FEE))

    def finalize(self, label="Finalise a batch"):
        self.send(label, b.finalize(self.view))

    def finalize_all(self):
        self.chain.mine(self.c.p.window)
        while self.view.batches:
            self.finalize()

    def false_batch(self, change, recs=NOTHING * GROUP, label="False batch"):
        """A batch whose posted state is what ``change`` made of the truth."""
        acc = self.view.tip.copy()
        for i in range(GROUP):
            acc.step(recs[REC * i:REC * (i + 1)], self.view.deposits, self.view.n("dc"))
        change(acc)
        post = acc.commitment()
        return self.commit(label, [(recs, post)] + [(NOTHING * GROUP, post)] * 3)


def grab(acc, i, sats):
    acc.by[i].balance += sats
    acc.tree.set(i, acc.by[i].leaf())


def run(chain, say=print, big=True, params=Params(window=10, answer=4)):
    t0 = time.time()
    s = Story(chain, params, say)
    v, p = s.view, s.c.p
    s.watch_purse.receive(3_000_000)

    say("Deposits")
    s.open_accounts()
    s.commit("Batch: open 12 accounts", s.operator.pack())
    attacks_on_vault(s)

    say("Payments")
    groups = max(p.groups) if big else 4
    for r in range(groups):
        for i in range(1, USERS + 1):
            s.pay(i, i % USERS + 1, 1_000 + r)
    s.commit(f"Batch: {groups * GROUP:,} payments", s.operator.pack(groups))
    n = v.n("tn")
    where = n, groups // 2, 7
    s.demand(*where)
    attacks_on_answer(s, *where)
    s.answer(*where)
    s.refused("demand the same signature again", lambda: demand_again(s, *where))

    say("Withdrawal")
    s.finalize_all()
    s.pay(3, 0, 1_234_567)
    s.commit("Batch: a withdrawal", s.operator.pack())
    s.refused("prove a true batch false", lambda: b.fraud(v, v.n("tn"), 0, s.thief.address()))
    s.refused("finalise before the window ends", lambda: b.finalize(v))
    s.refused("finalise early and name a shorter wait", lambda: b.finalize(v, 0))
    s.finalize_all()
    attacks_on_claim(s)
    before = s.purses[2].total
    s.send("Pay the withdrawal", b.claim(v, 3, s.op.pay(FEE + 1_000), s.op.address(), FEE))
    assert s.purses[2].total - before == 1_234_567
    s.refused("claim the same withdrawal twice", lambda: claim_again(s, 3, 1_234_567))

    say("A false balance")
    full = b"".join(record(i, i % USERS + 1, 1) for i in range(1, USERS + 1))     # the most a proof has to re-run
    s.false_batch(lambda acc: grab(acc, 1, 9_000_000), full, "False batch: account 1 gives itself 9,000,000 sats")
    innocent = v.batches[s.commit("Honest batch built on the false one", empty(v))]
    fault = s.watcher.follow().fault()
    assert fault == (v.n("tn") - 1, 0)
    s.refused("prove fraud by starting from another state", lambda: b.fraud(v, fault[0], 1, s.watch_purse.address()))
    s.send("Prove the fraud", b.fraud(s.watcher.view, *fault, s.watch_purse.address()))
    assert not v.batches

    say("A theft that adds up")
    theft = record(5, 1, 4_000_000)
    n = s.false_batch(lambda acc: None, theft + NOTHING * (GROUP - 1), label="Batch: unsigned payment from account 5")
    assert s.watcher.follow().fault() is None and next(v.transfers(n)) == (0, 0, theft)
    s.chain.mine(p.window)
    s.demand(n, 0, 0)
    old = v.batches[n]
    s.refused("finalise while a demand is open", lambda: b.finalize(v))
    s.refused("call time on a demand too early", lambda: b.timeout(v, n, 0, 0, s.watch_purse.address(), FEE))
    s.refused("the same, naming a shorter wait", lambda: b.timeout(v, n, 0, 0, s.watch_purse.address(), FEE, 0))
    s.chain.mine(p.answer)
    s.send("No answer: drop the batch", b.timeout(v, n, 0, 0, s.watch_purse.address(), FEE))
    bond = b.bond_of(v, old, True)
    s.refused("keep the whole bond of a dropped batch",
              lambda: b.touch(v, bond, (bond.amount - FEE, s.watch_purse.address())))
    s.send("Collect half its bond", b.touch(v, bond, (p.bond // 2, s.watch_purse.address())))
    assert v.tip.by[5].balance == s.watcher.view.tip.by[5].balance and v.tip.by[5].nonce == (groups if big else 4)

    say("The operator is gone")
    user = s.purses[8]
    user.receive(p.bond + p.fee + 3 * FEE)
    s.pay(9, 0, 2_000_000)
    s.commit("Batch posted by a user, with their own withdrawal", s.operator.pack(), user)
    s.finalize_all()
    s.send("Pay it", b.claim(v, 9, user.pay(FEE + 1_000), user.address(), FEE))

    say("The honest batch that fell with the false one")
    s.commit("Batch: nothing in it", empty(v))
    late = b.bond_of(v, innocent, False)
    s.refused("take back its bond before that number is final",
              lambda: b.touch(v, late, (p.bond, innocent.escrow["refund"])))
    s.finalize_all()
    s.refused("send its bond to somebody else", lambda: b.touch(v, late, (p.bond, s.thief.address())))
    s.send("Its author gets the bond back", b.touch(v, late, (p.bond, innocent.escrow["refund"])))

    owed = sum(a.balance + a.out - v.paid.get(i, 0) for i, a in v.final.by.items())
    assert v.amount == owed + 1_000, "the vault holds exactly what it owes, plus the 1,000 sats it began with"
    say(f"{len(s.steps)} transactions, {len(s.refusals)} attacks refused, {time.time() - t0:.0f} s")
    return s


def empty(v):
    return [(NOTHING * GROUP, v.s["ts"])] * 4


# ----------------------------------------------------------------- attacks
def attacks_on_vault(s):
    """Every one is rebuilt from scratch, so its signature message is right."""
    v, op = s.view, s.thief

    def touch(change=None, amount=None):
        c = s.coin()
        return b.ledger_tx(v, "touch", {}, change or {}, [(c.amount - FEE, op.address())], c, amount=amount)
    s.refused("take 100,000 sats out of the vault", lambda: touch(amount=v.amount - 100_000))
    s.refused("take 1 sat out of the vault", lambda: touch(amount=v.amount - 1))
    for name, size in STATE[:-1]:
        s.refused(f"rewrite the state: {name}", lambda name=name, size=size: touch({name: H(name.encode()).ljust(36, b"x")[:size]}))
    s.refused("deposit less than the account is credited", lambda: short_deposit(s))
    batch = v.batches[v.n("tn")]
    bond = b.bond_of(v, batch, True)
    s.refused("take the bond of a waiting batch", lambda: b.touch(v, bond, (s.c.p.bond // 2, op.address())))
    early = b.bond_of(v, batch, False)
    s.refused("take back a bond before the batch is final", lambda: b.touch(v, early, (s.c.p.bond, batch.escrow["refund"])))
    s.refused("free a bond with another ledger", lambda: other_ledger(s, batch))
    s.refused("spend the vault with a copy of the ledger", lambda: fake_ledger(s))
    s.refused("finalise with an old lookalike of the bond", lambda: fake_clock(s))
    s.refused("post a batch without a bond", lambda: no_bond(s))


def short_deposit(s):
    from state import Acct
    v, c = s.view, s.coin(2_000_000)
    acc = s.accounts[0]
    after = v.dep_tree.copy()
    i = v.n("dc")
    after.set(i, Acct(acc.root, Z, 0, 1_000_000, 0).leaf())
    w = {"key": acc.root, "prog": Z, "amt": 1_000_000, "dcn": i, "v0": v.amount}
    return b.ledger_tx(v, "deposit", w | b.path("dp", v.dep_tree.path(i)), {"dep": after.root, "dc": le(i + 1)},
                       [(c.amount - 10_000 - FEE, s.thief.address())], c, amount=v.amount + 10_000)


def fake_ledger(s):
    """An outsider pays an output that carries the vault's code, its identity
    and any state they like, then uses it as the ledger to free a bond."""
    v = copy.copy(s.view)
    batch, c = v.batches[v.n("tn")], v.contract
    state = dict(v.s, tn=le(0), sl=batch.bx)
    state["salt"], h, _ = b.pick_salt(c, b"".join(state[k] for k, _ in STATE[:-1]))
    pays = [s.coin(), s.coin()]
    tx = sign_all(Tx([(*p.outpoint, b.RBF) for p in pays],
                     [(50_000, spk(c.program(h))), (2_000_000 - 50_000 - FEE, spk(s.thief.address()))]), pays)
    s.chain.send(tx)
    v.s, v.amount, v.last = state, 50_000, tx.ser(False)
    v.before_last, v.past = s.view.last, s.view.hash(s.view.s)
    bond = b.bond_of(v, batch, True)
    return b.touch(v, bond, (s.c.p.bond // 2, s.thief.address()))


def other_ledger(s, batch):
    """A thief opens a real ledger of their own, lets a batch of the same
    number become final in it, and shows that to the victim's bond."""
    s.thief.receive(8_000_000)
    s.thief.receive(1_000_000)
    s.thief.coins = s.thief.coins[-2:]
    v, _ = open_ledger(s.chain, s.c, s.thief, FEE)

    def send(tx):
        s.chain.send(tx)
        v.apply(tx)
        s.thief.notice(tx)
    while v.n("fn") < batch.n:
        need = s.c.p.bond + s.c.p.fee + FEE + 1_000
        send(b.commit(v, empty(v), s.thief.pay(need), s.thief.address(), s.thief.address(), FEE))
        s.chain.mine(s.c.p.window)
        send(b.finalize(v))
    return b.touch(v, b.bond_of(s.view, batch, False), (s.c.p.bond, batch.escrow["refund"]))


def fake_clock(s):
    v = s.view
    batch = v.batches[v.n("fn") + 1]
    twin = b.Escrow(v.contract, batch.escrow, None, s.c.p.bond + s.c.p.fee, False)
    twin.txid, twin.vout = s.chain.fund(twin.program, twin.amount)
    s.chain.mine(s.c.p.window)
    w = b.batch_hints(v, batch.n) | {"fnn": batch.n - 1, "tnn": v.n("tn"),
                                     "cv": batch.raw[:5], "crest": batch.raw[41:]}
    return b.ledger_tx(v, "finalize", w, {"fn": le(batch.n), "fs": batch.new},
                       [(s.c.p.bond, batch.escrow["refund"])], twin, seq1=s.c.p.window)


def no_bond(s):
    """A batch whose bond goes to its author's own address instead."""
    v, c, real = s.view, s.coin(6_000_000), b.escrow_out
    b.escrow_out = lambda *a: (s.thief.address(), real(*a)[1])
    try:
        return b.commit(v, empty(v), c, s.thief.address(), s.thief.address(), FEE)
    finally:
        b.escrow_out = real


def attacks_on_answer(s, n, g, k):
    v = s.view
    rec = v.batches[n].record(g, k)
    frm = i4(rec[:4])
    nonce = v.at_group(n, g).by[frm].nonce
    sig, path = s.operator.signatures[rec, nonce]

    def answer(sig, path):
        return lambda: b.answer(v, n, g, k, sig, path, s.thief.address(), FEE)
    s.refused("answer with one chain value changed", answer([H(sig[0])] + sig[1:], path))
    other = next(x for x in s.operator.signatures if i4(x[0][:4]) == frm and x[1] != nonce)
    s.refused("answer with the sender's signature on another payment", answer(*s.operator.signatures[other]))
    thief = s.accounts[frm % len(s.accounts)]
    mine = keys._sign(thief.seed, nonce, message(v.gid, rec, nonce))
    s.refused("answer with somebody else's key", answer(mine, thief.path(nonce)))


def demand_again(s, n, g, k):
    return b.demand(s.view, n, g, k, s.coin(), s.thief.address(), s.thief.address(), FEE)


def attacks_on_claim(s):
    v = s.view

    def claim(change):
        w = copy.copy(v)
        w.final = v.final.copy()
        change(w)
        return b.claim(w, 3, s.coin(), s.thief.address(), FEE)
    s.refused("claim one sat more than was withdrawn", lambda: claim(lambda w: setattr(w.final.by[3], "out", 1_234_568)))
    s.refused("claim to another address", lambda: claim(lambda w: setattr(w.final.by[3], "exit", s.thief.address())))


def claim_again(s, i, sats):
    v = copy.copy(s.view)
    v.paid, v.paid_tree = {}, type(s.view.paid_tree)(s.view.paid_tree.depth)
    return b.claim(v, i, s.coin(), s.thief.address(), FEE)

