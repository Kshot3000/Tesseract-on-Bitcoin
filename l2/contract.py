"""The contract: tapscript leaves that hold the vault and enforce the rules.

Two proposed upgrades are assumed and nothing else: BIP 360 (P2MR outputs)
and BIP 347 (OP_CAT). There is no key anywhere that can spend the vault.

How a script sees its own transaction. OP_CHECKSIG with the public key G and
the public nonce G accepts exactly one signature, s = e + 1, where e hashes
the transaction. Its private key is the number 1, known to all, so the check
authorises nobody. It only forces the message the script built from its
witness to be the real transaction ("CAT and Schnorr tricks", Poelstra 2021).

How state is kept. A P2MR program is a bare Merkle root, so a script can
compute one with hashes alone. Every contract output is

    TapBranch(code root, TapLeaf(OP_RETURN <hash of the state>))

The code half never changes, the state half does. A leaf opens the old state
from the program it is spending and forces output 0 to carry the new one.

TapBranch sorts its two halves. The code root is ground to start with a zero
byte and every new state leaf must not, so the order is fixed and nobody can
create a state that can never be spent.
"""
from dataclasses import dataclass
from functools import lru_cache

from script import Asm, num, push
from tx import G, H, tag, tapbranch, tapleaf, tree

DEPTH = 20           # accounts, deposits, paid totals
SLOT_DEPTH = 12      # waiting batches: 4,096
GROUP_DEPTH = 9      # groups in a batch: up to 512
RECORD_DEPTH = 13    # records in a batch: group * 16 + position
KEY_DEPTH = 10       # one-time keys per account: 1,024
CHAINS = 67          # hash chains in a one-time signature
GROUP = 12           # records in a group
REC = 12             # bytes in a record: from, to, amount
Z = bytes(32)
ANSWERED = b"\x01" + bytes(31)

ZERO = [Z]
for _ in range(max(DEPTH, SLOT_DEPTH)):
    ZERO.append(H(ZERO[-1] + ZERO[-1]))

# The ledger state, in the order it is hashed.
STATE = [
    ("gid", 36),    # outpoint the first ledger transaction spent: the ledger's identity
    ("fs", 32),     # final state: H(accounts root, next deposit)
    ("fn", 4),      # number of the last final batch
    ("ts", 32),     # state after the newest batch
    ("tn", 4),      # its number
    ("pend", 32),   # tree of waiting batches, slot = number mod 4096
    ("dep", 32),    # tree of deposits, never edited, only added to
    ("dc", 4),      # next deposit number
    ("paid", 32),   # tree of totals already paid out, by account
    ("sl", 32),     # transaction the last reverted batch spent
    ("cl", 32),     # transaction the last closed demand spent
    ("salt", 1),    # keeps the state leaf's first byte off zero
]
BATCH = [
    ("bx", 32),     # transaction it spent
    ("bp", 32),     # state it starts from
    ("bd", 32),     # tree of its groups
    ("bn", 32),     # state it claims to end in
    ("bc", 4),      # deposits it may take in: numbers below this
    ("bt", 32),     # tree of demands, one place for each record
    ("bo", 4),      # demands still open
]
ESCROW = [("gid", 36), ("lc", 32), ("ex", 32), ("en", 4), ("refund", 32), ("kind", 1), ("esalt", 1)]


@dataclass(frozen=True)
class Params:
    window: int = 144          # blocks to dispute a batch
    answer: int = 36           # blocks to answer a demand
    bond: int = 5_000_000      # sats a batch's author locks
    price: int = 200_000       # sats a demand locks, to whoever answers it
    fee: int = 50_000          # sats inside each escrow for its own last fee
    min_deposit: int = 10_000
    min_claim: int = 1_000
    groups: tuple = (4, 64, 448)   # commit leaves, by number of groups


def le(n, size=4):
    return n.to_bytes(size, "little")


def hx(b):
    return "0x" + b.hex()


class C(Asm):
    # ------------------------------------------------------- small pieces
    def size(self, n):
        """The top item has n bytes."""
        return self.do(f"SIZE #{n} EQUALVERIFY")

    def take(self, name, size):
        return self.do(f"?{name}").size(size)

    def take_num(self, name):
        """A witness number in its one canonical form, never negative."""
        return self.do(f"?{name} DUP DUP ABS EQUALVERIFY")

    def enc4(self):
        """Number at the top (0 or more) to 4 bytes. Fails from 2^31 on."""
        for _ in range(4):
            self.do("SIZE #4 LESSTHAN").branch(lambda: self.do("0x00 CAT =_"), lambda: self.do("=_"))
        return self.do("SIZE #4 EQUALVERIFY")

    def dec(self, raw, name, hint=None):
        """The number behind the 4-byte item raw, which stays."""
        self.take_num(hint or name)
        self.st[-1] = name
        return self.do(f"${name}").enc4().do(f"${raw} EQUALVERIFY")

    def enc1(self):
        """Number 0..255 at the top to one byte."""
        def high():
            self.do("#128 SUB DUP NOT")
            self.branch(lambda: self.do("DROP 0x80 =_"), lambda: self.do("NEGATE =_"))

        def low():
            self.do("DUP NOT")
            self.branch(lambda: self.do("DROP 0x00 =_"), lambda: self.do("=_"))
        return self.do("DUP #127 GREATERTHAN").branch(high, low)

    def branch(self, then, other=None, neg=False):
        super().branch(then, other, neg)
        return self

    def bits(self, name, depth):
        """Consume a number below 2^depth, leave its bits on the altstack."""
        self.do(f"@{name} =ix")
        for k in reversed(range(depth)):
            self.do(f"DUP #{1 << k} GREATERTHANOREQUAL")
            self.branch(lambda: self.do(f"#{1 << k} SUB =ix #1 =bit"), lambda: self.do("#0 =bit"))
            self.do("TOALTSTACK")
        return self.do("NOT VERIFY")

    def climb(self, prefix, depth):
        """[leaf] to [root], sides from the altstack."""
        for k in range(depth):
            self.do(f"=x ?{prefix}{k} =s FROMALTSTACK").join()
        return self

    def join(self):
        """[x, side, bit] to the parent. Bit 1: x is the right child."""
        def order(op):
            self.do(op)
            self.st[-2:] = ["left", "right"]
        return self.branch(lambda: order("@x"), lambda: order("")).do("CAT SHA256")

    def climb2(self, prefix, depth):
        """[old leaf, new leaf] to [old root, new root] along one path."""
        self.do("=n")
        self.st[-2] = "o"
        for k in range(depth):
            self.do(f"?{prefix}{k} =s FROMALTSTACK")
            self.branch(
                lambda: self.do("$s @n CAT SHA256 =n @s @o CAT SHA256 =o @n"),
                lambda: self.do("@n $s CAT SHA256 =n @o @s CAT SHA256 =o @n"))
        return self

    # ------------------------------------------------------ contract outputs
    def program(self, code, new=None):
        """[H(state)] to the P2MR program. new: prefix of the hints that
        prove the state leaf does not start with a zero byte."""
        self.do(f"=h {hx(tag('TapLeaf'))} DUP CAT 0xc0226a20 CAT @h CAT SHA256 =leaf")
        if new:
            self.take(new + "0", 1).do("DUP 0x00 EQUAL NOT VERIFY")
            self.do(f"?{new}1 CAT $leaf EQUALVERIFY")
        self.do(f"{hx(tag('TapBranch'))} DUP CAT {code} CAT @leaf CAT SHA256")
        return self

    def open(self, fields, pre=""):
        """Fields from the witness, sizes checked, then their joint hash."""
        for name, size in fields:
            self.take(pre + name, size)
        self.do(f"${pre}{fields[0][0]}")
        for name, _ in fields[1:]:
            self.do(f"${pre}{name} CAT")
        return self.do("SHA256")

    def open_ledger(self):
        """Leaves the state's fields, code, X and p0 (the spent program)."""
        self.open(STATE)
        self.st[-1] = "h0"
        self.take("code", 32).take("X", 32)
        return self.do("@h0").program("$code").do("=p0")

    def close_ledger(self, **new):
        """Program of the next state: old fields, with the named changes."""
        self.do("$gid")
        for name, _ in STATE[1:-1]:
            self.do(f"${new.get(name, name)} CAT")
        self.take("nsalt", 1).do("CAT SHA256")
        return self.program("$code", new="nl").do("=p1")

    def lineage(self):
        """The spent output descends from the outpoint gid, step by step.

        Its transaction P must have spent gid first, or have spent output 0
        of a transaction GP that carried this same code. In the second case
        this contract ran in P and checked P's own past the same way."""
        self.take("pv", 5).take("gp", 36)
        self.do("@pv $gp CAT ?prest CAT SHA256 SHA256 $X EQUALVERIFY $gp $gid EQUAL")

        def older():
            self.take("g1", 4).do("0x02 CAT").take("g2", 36).do("CAT 0x00 CAT").take("g3", 40)
            self.do("CAT 0x00 CAT").take("g4", 13).do("CAT 0x225220 CAT ?ghs").program("$code")
            self.do("CAT ?g5 CAT SHA256 SHA256 0x00000000 CAT @gp EQUALVERIFY")
        return self.branch(lambda: self.drop("gp"), older)

    def ledger(self):
        return self.open_ledger().lineage()

    # -------------------------------------------------------- the transaction
    def transaction(self, index, a0, p0, a1, p1, outs, op1=None, seq1=None):
        """Force the real transaction to be the one described.

        Two inputs, both P2MR, input 0 spending X:0. Every output is P2MR."""
        def item(src, size):
            if src.startswith("?"):
                self.take(src[1:], size)
            else:
                self.do(src)
        self.do(f"{hx(tag('TapSighash'))} DUP CAT 0x000002000000 CAT").take("lt", 4).do("CAT")
        self.do("$X 0x00000000 CAT")
        item(op1 or "?op1", 36)
        self.do("CAT SHA256 CAT")
        item(a0, 8)
        item(a1, 8)
        self.do("CAT SHA256 CAT")
        self.do(f"0x225220 {p0} CAT 0x225220 CAT")
        item(p1, 32)
        self.do("CAT SHA256 CAT 0xfdffffff")
        item(seq1 or "?q1", 4)
        self.do("CAT SHA256 CAT")
        for i, (amt, prog) in enumerate(outs):
            item(amt, 8)
            if i:
                self.do("CAT")
            self.do("0x225220 CAT")
            item(prog, 32)
            self.do("CAT")
        self.do(f"SHA256 CAT 0x02{le(index).hex()} CAT").take("tl", 32)
        self.do("CAT 0x00ffffffff CAT SHA256 =m")
        return self.trick()

    def trick(self):
        """[m] must be this transaction's signature message."""
        self.do(f"{hx(tag('BIP0340/challenge'))} DUP CAT {hx(G)} DUP CAT CAT @m CAT SHA256 =e")
        self.do(f"?e31 ?eb $e31 $eb CAT @e EQUALVERIFY {hx(G)} =g $g @e31")
        return self.do("CAT @eb 1ADD CAT @g CHECKSIGVERIFY")

    def finish(self):
        assert not self.alt
        while len(self.st) > 1:
            self.do("2DROP")
        if self.st:
            self.do("DROP")
        return self.do("#1")

    # ------------------------------------------------------- waiting batches
    def slot(self, n):
        """Bits of (number n) mod 4096 on the altstack."""
        self.take_num("sq").take_num("si")
        self.do("$sq" + " DUP ADD" * SLOT_DEPTH + f" $si ADD ${n} NUMEQUALVERIFY")
        self.drop("sq")
        return self.bits("si", SLOT_DEPTH)

    def open_batch(self, n):
        """Fields of waiting batch n."""
        self.slot(n).open(BATCH)
        return self.climb("sp", SLOT_DEPTH).do("$pend EQUALVERIFY")

    def edit_batch(self, n, **new):
        """Batch n, already on the stack, with some fields changed: npend."""
        for changed in ({}, new):
            self.do("$bx")
            for name, _ in BATCH[1:]:
                self.do(f"${changed.get(name, name)} CAT")
            self.do("SHA256")
            self.st[-1] = "new" if changed else "old"
        self.slot(n).do("@old @new").climb2("sp", SLOT_DEPTH)
        return self.do("=npend $pend @o EQUALVERIFY")

    def waiting(self, n):
        """Numbers fnn, tnn; fn < n <= tn."""
        self.dec("fn", "fnn").dec("tn", "tnn")
        return self.do(f"${n} @fnn GREATERTHAN VERIFY ${n} @tnn LESSTHANOREQUAL VERIFY")

    def born_of(self, x):
        """Outpoint 1 of the one transaction that spent output 0 of x."""
        self.take("cv", 5)
        return self.do(f"${x} CAT 0x00000000 CAT ?crest CAT SHA256 SHA256 0x01000000 CAT =op1")

    def escrow(self, code, n, kind):
        """Program of a bond (kind 0) or a demand's stake (kind 1)."""
        self.do(f"$gid $code CAT $X CAT ${n} CAT").take("refund", 32).do(f"CAT {hx(bytes([kind]))} CAT")
        self.take("esalt", 1).do("CAT SHA256")
        return self.program(hx(code), new="el").do("=pe")

    # ------------------------------------------------------------ signatures
    def one_time(self, msg):
        """Key that signed msg (32 bytes), from the signature in the witness.

        67 chains. Each digit arrives as four bits; a zero bit costs the
        hashes that the signer did not do."""
        self.do("#0 =sum")
        for i in range(CHAINS):
            self.do(f"#0 =d ?w{i} =c")
            for k in (3, 2, 1, 0):
                self.do(f"?w{i}.{k}")
                self.branch(lambda: self.do(f"@d #{1 << k} ADD =d @c"),
                            lambda: self.do("SHA256 " * (1 << k) + "=c"))
            self.do("=pk" if i == 0 else "@pk @c CAT SHA256 =pk")
            if i < 64:
                self.do("@sum $d ADD =sum @d =d")
                if i % 2 == 0:
                    self.do("DUP ADD DUP ADD DUP ADD DUP ADD =hi")
                else:
                    self.do("@hi ADD").enc1().do("=byte")
                    self.do("=acc" if i == 1 else "@acc @byte CAT =acc")
            else:
                self.do("@d =cs" if i == 64 else "@cs DUP ADD DUP ADD DUP ADD DUP ADD @d ADD =cs")
        self.do("@cs @sum ADD #960 NUMEQUALVERIFY")
        return self.do(f"@acc ${msg} EQUALVERIFY @pk")


# ----------------------------------------------------------- ledger leaves
def account(a, p):
    """Leaf of an open account from named pieces: key and exit program,
    nonce, balance, total withdrawn."""
    a.do(f"$k{p} ${p}n").enc4().do(f"CAT ${p}b").enc4().do(f"CAT ${p}e").enc4().do("CAT SHA256")


def take_account(a, p):
    a.take("k" + p, 64).take_num(p + "n").take_num(p + "b").take_num(p + "e")


def leaf_commit(groups, bond, bond_code):
    """Post a batch: all its records and roots, hashed here."""
    a = C().ledger()
    a.do("$ts =prev")
    for i in range(groups):
        a.do(f"?r{i}").size(GROUP * REC).do("CAT =pr").do(f"?s{i}").size(32).do("=prev @pr $prev CAT SHA256")
        n = i
        while n & 1:
            a.do("=x FROMALTSTACK @x CAT SHA256")
            n >>= 1
        a.do("TOALTSTACK")
    levels = [k for k in reversed(range(GROUP_DEPTH + 1)) if groups >> k & 1]
    level = levels.pop()
    a.do("FROMALTSTACK")
    while level < GROUP_DEPTH:
        if levels and levels[-1] == level:
            levels.pop()
            a.do("=x FROMALTSTACK @x CAT SHA256")
        else:
            a.do(f"{hx(ZERO[level])} CAT SHA256")
        level += 1
    a.do("=data").dec("tn", "tnn").dec("fn", "fnn")
    a.do("@tnn 1ADD =nn $nn @fnn SUB #4096 LESSTHANOREQUAL VERIFY").slot("nn").do("@nn").enc4().do("=nt")
    a.take("oldslot", 32).do("$X $ts CAT @data CAT $prev CAT $dc CAT")
    a.do(f"{hx(ZERO[RECORD_DEPTH] + bytes(4))} CAT SHA256")
    a.climb2("sp", SLOT_DEPTH).do("=npend $pend @o EQUALVERIFY")
    a.escrow(bond_code, "nt", 0)
    a.close_ledger(ts="prev", tn="nt", pend="npend")
    keep_amount(a)
    a.transaction(0, "$a0", "$p0", "?a1", "?i1",
                  [("$a0", "$p1"), (hx(le(bond, 8)), "$pe"), ("?ca", "?cp")])
    return a.finish()


def keep_amount(a):
    """The vault's amount, to be repeated unchanged in output 0."""
    a.take("a0", 8)


def leaf_deposit(minimum):
    """Lock coins and open account number dc."""
    a = C().ledger()
    a.take("key", 32).take("prog", 32).take_num("amt")
    a.do(f"$amt #{minimum} GREATERTHANOREQUAL VERIFY $amt").enc4().do("=amt4")
    a.dec("dc", "dcn").do("$dcn 1ADD").enc4().do("=ndc")
    a.bits("dcn", DEPTH)
    a.do(f"{hx(Z)} @key @prog CAT 0x00000000 CAT @amt4 CAT 0x00000000 CAT SHA256")
    a.climb2("dp", DEPTH).do("=ndep $dep @o EQUALVERIFY")
    a.close_ledger(dep="ndep", dc="ndc")
    a.take_num("v0").do("$v0").enc4().do("0x00000000 CAT =a0 @v0 @amt ADD").enc4().do("0x00000000 CAT =a0n")
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0n", "$p1"), ("?ca", "?cp")])
    return a.finish()


def leaf_finalize(window):
    """The oldest waiting batch becomes final once its bond is old enough."""
    a = C().ledger()
    a.dec("fn", "fnn").dec("tn", "tnn")
    a.do("@fnn 1ADD =n $n @tnn LESSTHANOREQUAL VERIFY")
    a.open_batch("n").do("$bo 0x00000000 EQUALVERIFY").born_of("bx").do("@n").enc4().do("=nfn")
    a.close_ledger(fn="nfn", fs="bn")
    keep_amount(a)
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0", "$p1"), ("?ra", "?rp")],
                  op1="$op1", seq1=hx(le(window)))
    return a.finish()


def revert(a, j, **more):
    """Fields after batch j and all later ones are dropped."""
    a.do(f"${j} 1SUB").enc4().do("=ntn")
    a.close_ledger(tn="ntn", ts="bp", sl="bx", **more)
    keep_amount(a)


def execute(a, i):
    """Record i on (root, next). An invalid record changes nothing."""
    p = f"{i}."
    a.do(f"?{p}ok")

    def transfer():
        a.take_num(p + "f").take_num(p + "t").take_num(p + "a").do(f"=amt @{p}t =to @{p}f =from @amt")
        a.do("$from").enc4().do("$to").enc4().do("CAT $amt").enc4().do(f"CAT @rec{i} EQUALVERIFY")
        a.do("$from $to NUMNOTEQUAL VERIFY")
        a.take(p + "ks", 64).take_num(p + "ns").take_num(p + "bs").take_num(p + "es")
        a.st[-4:] = ["ks", "sn", "sb", "se"]
        a.do(f"$sn #{(1 << KEY_DEPTH)} LESSTHAN VERIFY $sb $amt GREATERTHANOREQUAL VERIFY")
        a.do("$from =fi").bits("fi", DEPTH)
        account(a, "s")
        a.do("=old @sn 1ADD =sn @sb $amt SUB =sb @se $to NOT")
        a.branch(lambda: a.do("$amt ADD =se"), lambda: a.do("=se"))
        account(a, "s")
        a.do("=new @old @new")
        a.climb2(p + "sp", DEPTH).do("=mid @o @root EQUALVERIFY")
        a.do("@mid =root").drop("ks", "sn", "sb", "se")
        a.do("$to")

        def credit():
            a.take(p + "kr", 64).take_num(p + "nr").take_num(p + "br").take_num(p + "er")
            a.st[-4:] = ["kr", "rn", "rb", "re"]
            a.do("$to =ti").bits("ti", DEPTH)
            account(a, "r")
            a.do("=old @rb $amt ADD =rb")
            account(a, "r")
            a.do("=new @old @new")
            a.climb2(p + "rp", DEPTH).do("=mid @o @root EQUALVERIFY")
            a.do("@mid =root").drop("kr", "rn", "rb", "re")
        a.do("0NOTEQUAL").branch(credit, lambda: a.do("@root"))
        a.drop("amt", "from", "to")
        a.do("@root")

    def other():
        a.do(f"?{p}open")

        def deposit():
            a.do("$next $bcn LESSTHAN VERIFY")
            a.do("0x00000000 $next").enc4().do(f"CAT 0x00000000 CAT @rec{i} EQUALVERIFY")
            a.take(p + "leaf", 32).do("=leaf $next =ni").bits("ni", DEPTH)
            a.do("$leaf").climb(p + "dp", DEPTH).do("$dep EQUALVERIFY")
            a.do("$next =ni").bits("ni", DEPTH)
            a.do(f"{hx(Z)} @leaf").climb2(p + "np", DEPTH).do("=mid @o @root EQUALVERIFY")
            a.do("@mid =root @next 1ADD =next @root")
        a.branch(deposit, lambda: invalid(a, i, p))
    a.branch(transfer, other)


def invalid(a, i, p):
    """Show that record i breaks a rule, so that it counts for nothing."""
    def whole():
        a.take_num(p + "vf").do("=from").take_num(p + "vt").do("=to").take_num(p + "va").do("=amt")
        a.do("$from").enc4().do("$to").enc4().do("CAT $amt").enc4().do(f"CAT @rec{i} EQUALVERIFY")

    def system():
        # from = 0, and it is not the deposit that comes next
        a.take_num(p + "yt").do("=to").take(p + "ya", 4).do("=x 0x00000000 $to").enc4()
        a.do(f"CAT $x CAT @rec{i} EQUALVERIFY")
        a.do("@to $next NUMNOTEQUAL $next $bcn GREATERTHANOREQUAL BOOLOR @x 0x00000000 EQUAL NOT BOOLOR VERIFY")

    def same():
        # to itself
        a.take(p + "x", 4).do("=x $x $x CAT").take(p + "xa", 4).do(f"CAT @rec{i} EQUALVERIFY")
        a.do("@x 0x00000000 EQUAL NOT VERIFY")

    def high():
        # an account number of 2^20 or more, or an amount of 2^31 or more
        a.do(f"?{p}pre =pre").take(p + "byte", 1).do(f"=byte $pre $byte CAT ?{p}post CAT @rec{i} EQUALVERIFY")
        a.do("@pre SIZE =at @pre DROP $at #11 NUMEQUAL")
        a.branch(lambda: a.do("#128 =lim"),
                 lambda: a.do("$at #2 NUMEQUAL $at #6 NUMEQUAL BOOLOR").branch(
                     lambda: a.do("#16 =lim"),
                     lambda: a.do("$at #3 NUMEQUAL $at #7 NUMEQUAL BOOLOR VERIFY #1 =lim")))
        a.drop("at")
        a.take_num(p + "bv").do("=bv $bv").enc1().do("@byte EQUALVERIFY @bv @lim GREATERTHANOREQUAL VERIFY")

    def account_rule():
        whole()
        a.do(f"$from 0NOTEQUAL VERIFY ?{p}missing")

        def missing():
            # no such sender, or no such receiver
            a.do(f"?{p}who")
            a.branch(lambda: a.do("$to 0NOTEQUAL VERIFY $to =wi"), lambda: a.do("$from =wi"))
            a.bits("wi", DEPTH).do(hx(Z) + " =wl")

        def refused():
            # too little money, no keys left, or too much withdrawn in total
            a.take(p + "vk", 64).take_num(p + "vn").take_num(p + "vb").take_num(p + "ve")
            a.st[-4:] = ["ks", "sn", "sb", "se"]
            a.do(f"$sn #{1 << KEY_DEPTH} GREATERTHANOREQUAL $sb $amt LESSTHAN BOOLOR =bad $to NOT")
            a.branch(lambda: a.do("#2147483647 $se SUB $amt LESSTHAN =over"), lambda: a.do("#0 =over"))
            a.do("@over @bad BOOLOR VERIFY")
            account(a, "s")
            a.do("=wl").drop("ks", "sn", "sb", "se")
            a.do("$from =wi").bits("wi", DEPTH)
        a.branch(missing, refused)
        a.climb(p + "vp", DEPTH).do("$root EQUALVERIFY").drop("from", "to", "amt")

    a.do(f"?{p}w1")
    a.branch(lambda: a.do(f"?{p}w2").branch(system, same),
             lambda: a.do(f"?{p}w2").branch(high, account_rule))
    a.do("@next @root")


def leaf_fraud():
    """Re-run one group. If it does not end where the batch says, the batch
    and every later one is dropped. The bond in input 1 is then free."""
    a = C().ledger()
    a.take_num("j").waiting("j").open_batch("j")
    a.take("root", 32).take_num("next").do("$root $next").enc4().do("CAT SHA256 =recs")
    for i in range(GROUP):
        a.take(f"rec{i}", REC).do(f"@recs $rec{i} CAT =recs")
    a.take("post", 32).do("@recs $post CAT SHA256")
    free_climb(a)
    a.dec("bc", "bcn")
    a.do("@next @root")
    for i in range(GROUP):
        execute(a, i)
    a.do("@root @next").enc4().do("CAT SHA256 @post EQUAL NOT VERIFY")
    revert(a, "j")
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0", "$p1"), ("?ra", "?rp")])
    return a.finish()


def free_climb(a):
    """[group leaf] is somewhere in the open batch's data."""
    for k in range(GROUP_DEPTH):
        a.do(f"=x ?gp{k} =s ?gb{k}").join()
    a.do("$bd EQUALVERIFY")


def the_record(a):
    """Record k of group g, from the witness. Leaves gs, k, pre, raw and what,
    a hash of which record is meant and of all that is needed to judge it."""
    a.take("gs", 32).take_num("k").do("?pre SIZE =szp")
    a.do("$k DUP ADD DUP ADD DUP DUP ADD ADD @szp EQUALVERIFY")      # 12 k bytes come before it
    a.take("raw", REC).do("$pre $raw CAT ?rest CAT").size(GROUP * REC).do("=recs")
    a.do("$gs $recs CAT $k").enc4().do("CAT SHA256 =what")


def place(a):
    """Bits of the record's own place in the batch's tree of demands."""
    a.do("$g" + " DUP ADD" * 4 + " $k ADD =at").bits("at", RECORD_DEPTH)


def leaf_demand(price, stake_code):
    """Ask for the signature of one record in a waiting batch. Each record can
    be asked about once, and nobody can stand in the way: a demand made by
    somebody else asks for the same signature."""
    a = C().ledger()
    a.take_num("j").waiting("j").open(BATCH).drop("_")
    the_record(a)
    a.do("$gs @recs CAT").take("post", 32).do("CAT SHA256 =gl").take_num("g").do("$g =gi").bits("gi", GROUP_DEPTH)
    a.do("@gl").climb("gp", GROUP_DEPTH).do("$bd EQUALVERIFY")
    a.take("f4", 4).do("$f4 ?f8 CAT @raw EQUALVERIFY @f4 0x00000000 EQUAL NOT VERIFY")
    place(a)
    a.do(f"{hx(Z)} @what $X CAT SHA256").climb2("tp", RECORD_DEPTH).do("=nbt $bt @o EQUALVERIFY")
    a.dec("bo", "bon").do("@bon 1ADD").enc4().do("=nbo")
    a.edit_batch("j", bt="nbt", bo="nbo").do("@j").enc4().do("=j4")
    a.escrow(stake_code, "j4", 1)
    a.close_ledger(pend="npend")
    keep_amount(a)
    a.transaction(0, "$a0", "$p0", "?a1", "?i1",
                  [("$a0", "$p1"), (hx(le(price, 8)), "$pe"), ("?ca", "?cp")])
    return a.finish()


def leaf_answer():
    """Show the signature. The stake, which must be input 1, is then free."""
    a = C().ledger()
    a.take_num("j").waiting("j").open(BATCH).drop("_")
    the_record(a)
    a.drop("recs").take_num("g").take("dx", 32)
    place(a)
    a.do(f"@what $dx CAT SHA256 {hx(ANSWERED)}").climb2("tp", RECORD_DEPTH).do("=nbt $bt @o EQUALVERIFY")
    a.dec("bo", "bon").do("@bon 1SUB").enc4().do("=nbo").edit_batch("j", bt="nbt", bo="nbo")
    # the sender may appear only once in its group up to here
    a.take("f4", 4).do("$f4 ?f8 CAT $raw EQUALVERIFY #0 =seen")
    for i in range(GROUP - 1):
        a.do(f"?u{i}")
        a.branch(lambda: a.take(f"ef{i}", 4).do(f"DUP $f4 EQUAL NOT VERIFY @seen @ef{i} CAT")
                 .take(f"er{i}", 8).do("CAT =seen"),
                 lambda: a.do("@seen"))
    a.do("@seen @pre EQUALVERIFY")
    a.take("root", 32).take("next4", 4).do("$root @next4 CAT SHA256 @gs EQUALVERIFY")
    a.dec("f4", "from")
    take_account(a, "s")
    a.do("@from =fi").bits("fi", DEPTH)
    account(a, "s")
    a.climb("ap", DEPTH).do("@root EQUALVERIFY")
    a.do("$gid @raw CAT $sn").enc4().do("CAT SHA256 =msg")
    a.one_time("msg").do("=leaf @sn =fi").bits("fi", KEY_DEPTH).do("@leaf").climb("kp", KEY_DEPTH)
    a.take("exit", 32).do("CAT @ks EQUALVERIFY")
    a.born_of("dx").close_ledger(pend="npend", cl="dx")
    keep_amount(a)
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0", "$p1"), ("?ra", "?rp")], op1="$op1")
    return a.finish()


def leaf_timeout(wait):
    """No answer in time: the batch goes. Its bond is free from here on."""
    a = C().ledger()
    a.take_num("j").waiting("j").open_batch("j")
    a.take("what", 32).take("dx", 32).do("@what $dx CAT SHA256")
    for k in range(RECORD_DEPTH):
        a.do(f"=x ?tp{k} =s ?tb{k}").join()
    a.do("$bt EQUALVERIFY").born_of("dx")
    revert(a, "j", cl="dx")
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0", "$p1"), ("?ra", "?rp")],
                  op1="$op1", seq1=hx(le(wait)))
    return a.finish()


def leaf_claim(minimum):
    """Pay an account what it withdrew in final batches, less what it got."""
    a = C().ledger()
    a.take_num("idx").take("root", 32).take("next4", 4).do("$root @next4 CAT SHA256 $fs EQUALVERIFY")
    a.take("key", 32).take("prog", 32).take("nb", 8).take_num("ex")
    a.do("$idx =wi").bits("wi", DEPTH)
    a.do("@key $prog CAT @nb CAT $ex").enc4().do("CAT SHA256").climb("ap", DEPTH).do("@root EQUALVERIFY")
    a.take_num("was").do("@idx =wi").bits("wi", DEPTH)
    pad = hx(bytes(28))
    a.do("$was").enc4().do(f"{pad} CAT $ex").enc4().do(f"{pad} CAT")
    a.climb2("pp", DEPTH).do("=npaid $paid @o EQUALVERIFY")
    a.do(f"@ex @was SUB =pay $pay #{minimum} GREATERTHANOREQUAL VERIFY")
    a.close_ledger(paid="npaid")
    a.take_num("v0").do("$v0").enc4().do("0x00000000 CAT =a0 @v0 $pay SUB DUP #0 GREATERTHANOREQUAL VERIFY")
    a.enc4().do("0x00000000 CAT =a0n @pay").enc4().do("0x00000000 CAT =apay")
    a.transaction(0, "$a0", "$p0", "?a1", "?i1",
                  [("$a0n", "$p1"), ("$apay", "$prog"), ("?ca", "?cp")])
    return a.finish()


def leaf_touch():
    """Changes nothing. Lets an escrow see the ledger when no other step is due."""
    a = C().ledger()
    a.close_ledger()
    keep_amount(a)
    a.transaction(0, "$a0", "$p0", "?a1", "?i1", [("$a0", "$p1"), ("?ra", "?rp")])
    return a.finish()


def leaf_escrow(p):
    """Bonds and demand stakes. Always input 1, beside the ledger it names.

    A bond is released by the revert of its batch: half to whoever sends the
    transaction, half to the miner. A stake is released by the close of its
    demand, to whoever closed it. Either goes back to its author once a batch
    of its number is final: a bond because the batch was right, a stake
    because the batch it was about is gone."""
    a = C()
    a.open(ESCROW).do("=he").take("ecode", 32).do("@he").program("$ecode").do("=pe").drop("ecode")
    a.take("X", 32)
    a.open(STATE, "i.").program("$lc").do("=p0 $i.gid @gid EQUALVERIFY")
    a.open(STATE, "o.").program("@lc").do("=p1")
    a.take("ra", 8).take("rp", 32).do("?free")

    def released():
        a.do("$kind 0x00 EQUAL").branch(
            lambda: a.do(f"$o.sl $ex EQUALVERIFY $ra {hx(le(p.bond // 2, 8))} EQUALVERIFY"),
            lambda: a.do("$o.cl $ex EQUALVERIFY"))

    def returned():
        a.dec("o.fn", "ofn").dec("en", "enn").do("@enn @ofn LESSTHANOREQUAL VERIFY $rp $refund EQUALVERIFY")
        a.do("$kind 0x00 EQUAL").branch(
            lambda: a.do(f"{hx(le(p.bond, 8))} =sats"), lambda: a.do(f"{hx(le(p.price - p.fee, 8))} =sats"))
        a.do("$ra @sats EQUALVERIFY")
    a.branch(released, returned)
    a.transaction(1, "?a0", "$p0", "?a1", "$pe", [("?oa", "$p1"), ("$ra", "$rp")])
    return a.finish()


# ------------------------------------------------------------- the code tree
def grind(scripts):
    """Add an unspendable leaf so that the tree's root starts with a zero byte."""
    hashes = [tapleaf(s) for s in scripts]
    for n in range(1 << 20):
        dud = b"\x6a" + push(n.to_bytes(4, "little"))
        root, paths = tree(hashes + [tapleaf(dud)])
        if root[0] == 0:
            return root, paths[:-1]
    raise RuntimeError("no salt found")


class Contract:
    def __init__(self, params=Params()):
        self.p = p = params
        self.escrow = leaf_escrow(p)
        self.escrow_root, self.escrow_paths = grind([bytes(self.escrow.code)])
        self.leaves = {f"commit{g}": leaf_commit(g, p.bond + p.fee, self.escrow_root) for g in p.groups}
        self.leaves |= {
            "deposit": leaf_deposit(p.min_deposit), "finalize": leaf_finalize(p.window),
            "fraud": leaf_fraud(), "demand": leaf_demand(p.price, self.escrow_root),
            "answer": leaf_answer(), "timeout": leaf_timeout(p.answer),
            "claim": leaf_claim(p.min_claim), "touch": leaf_touch(),
        }
        self.names = list(self.leaves)
        self.scripts = {n: bytes(a.code) for n, a in self.leaves.items()}
        self.root, paths = grind([self.scripts[n] for n in self.names])
        self.paths = dict(zip(self.names, paths))

    @staticmethod
    def state_leaf(h):
        return tapleaf(b"\x6a\x20" + h)

    def program(self, h):
        return tapbranch(self.root, self.state_leaf(h))

    def escrow_program(self, h):
        return tapbranch(self.escrow_root, self.state_leaf(h))


def wallet_leaf(pk):
    """A Bitcoin output for one hash-based key: OP_CAT is enough to check it."""
    a = C()
    a.take("m", 32).one_time("m").do(f"{hx(pk)} EQUALVERIFY")
    a.trick()
    return a.finish()


@lru_cache(maxsize=4)
def contract(params=Params()):
    return Contract(params)
