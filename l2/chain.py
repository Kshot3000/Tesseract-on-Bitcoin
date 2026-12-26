"""Two places to run the contract: a simulator and a real, patched node."""
import json
import re
import subprocess

from build import START_TIME, Coin, Pay, genesis
from contract import le, wallet_leaf
from keys import Journal, Wallet
from script import ScriptError, run
from state import View
from tx import H, Tx, challenge, schnorr_verify, spk, tapbranch, tapleaf


class Refused(Exception):
    pass


def short(reason):
    """Core's reason without the transaction ids, which differ every run."""
    m = re.search(r"\((Script failed|[A-Z])[^)]*\), input \d+", reason)
    return m[0].replace("(", "", 1).replace(")", "", 1) if m else re.sub(r" [0-9a-f]{64}", "", reason)


def check_input(tx, i, spent, stats=None):
    """BIP 360 script path spend, run by the interpreter."""
    program = spent[i][1]
    if program[:2] != b"\x52\x20" or len(program) != 34:
        raise Refused("not a P2MR output")
    *items, script, control = tx.wit[i]
    if len(control) % 32 != 1 or control[0] != 0xC1:
        raise Refused("control block")
    k = leaf = tapleaf(script)
    for j in range(1, len(control), 32):
        k = tapbranch(k, control[j:j + 32])
    if k != program[2:]:
        raise Refused("witness program mismatch")
    m = tx.sighash(i, spent, leaf)
    try:
        run(script, items, lambda sig, key: schnorr_verify(sig, key, m), stats)
    except ScriptError as e:
        raise Refused(f"input {i}: {e}") from None


class Sim:
    """A chain with one block producer and no forks."""

    name = "simulator"

    def __init__(self):
        self.coins, self.height, self.blocks = {}, 200, {}

    def mine(self, n=1):
        self.height += n

    def fund(self, program, amount):
        txid = H(b"coin" + le(len(self.coins)) + le(self.height))
        self.coins[txid, 0] = (amount, spk(program), self.height)
        return txid, 0

    def test(self, tx):
        spent = []
        for t, n, seq in tx.vin:
            if (t, n) not in self.coins:
                raise Refused("missing or spent input")
            amt, s, born = self.coins[t, n]
            # BIP 68: the next block is height + 1
            if tx.version >= 2 and not seq >> 31 and self.height + 1 - born < (seq & 0xFFFF):
                raise Refused("non-BIP68-final")
            spent.append((amt, s))
        fee = sum(a for a, _ in spent) - sum(a for a, _ in tx.vout)
        if fee < 0 or any(a < 0 for a, _ in tx.vout):
            raise Refused("outputs exceed inputs")
        for i in range(len(tx.vin)):
            check_input(tx, i, spent)
        return fee

    def send(self, tx):
        fee = self.test(tx)
        for t, n, _ in tx.vin:
            del self.coins[t, n]
        for n, (a, s) in enumerate(tx.vout):
            self.coins[tx.txid(), n] = (a, s, self.height + 1)
        self.height += 1
        self.blocks[self.height] = [tx.ser()]
        return fee

    force = test       # a block producer cannot get past the script either

    def spends(self, height, txid):
        """Raw transactions of a block whose first input spends txid:0."""
        return [r for r in self.blocks.get(height, []) if r[7:43] == txid + bytes(4)]


class Node:
    """Bitcoin Core with core-patch/ applied, on regtest."""

    name = "Bitcoin Core regtest"

    def __init__(self, cli, datadir, port):
        self.base = [cli, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        self.wallet = False

    def rpc(self, *args, wallet=False):
        cmd = self.base + (["-rpcwallet=miner"] if wallet else []) + ["-stdin", args[0]]
        text = "\n".join(a if isinstance(a, str) else json.dumps(a) for a in args[1:])
        r = subprocess.run(cmd, input=text, capture_output=True, text=True)
        if r.returncode:
            raise Refused(short((r.stderr or r.stdout).strip().splitlines()[-1]))
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return r.stdout.strip()

    def setup(self):
        self.rpc("createwallet", "miner")
        self.addr = self.rpc("getnewaddress", "", "bech32m", wallet=True)
        self.mine(120)

    @property
    def height(self):
        return self.rpc("getblockcount")

    def mine(self, n=1):
        self.rpc("generatetoaddress", n, self.addr)

    def fund(self, program, amount):
        address = self.rpc("decodescript", spk(program).hex())["address"]
        txid = self.rpc("sendtoaddress", address, f"{amount / 1e8:.8f}", wallet=True)
        self.mine()
        raw = self.rpc("getrawtransaction", txid, True, self.rpc("getblockhash", self.height))
        n = next(o["n"] for o in raw["vout"] if o["scriptPubKey"]["hex"] == spk(program).hex())
        return bytes.fromhex(txid)[::-1], n

    def test(self, tx):
        r = self.rpc("testmempoolaccept", [tx.ser().hex()], 0)[0]
        if not r["allowed"]:
            raise Refused(short(r.get("reject-details") or r["reject-reason"]))
        return round(r["fees"]["base"] * 1e8)

    def send(self, tx):
        fee = self.test(tx)
        self.rpc("sendrawtransaction", tx.ser().hex(), 0)
        self.mine()
        return fee

    def force(self, tx):
        """Ask a block producer to include it anyway: consensus only."""
        self.rpc("generateblock", self.addr, [tx.ser().hex()])


    def spends(self, height, txid):
        out, want = [], txid[::-1].hex()
        for t in self.rpc("getblock", self.rpc("getblockhash", height), 2)["tx"]:
            v = t["vin"][0]
            if v.get("txid") == want and v["vout"] == 0:
                out.append(bytes.fromhex(t["hex"]))
                want = t["txid"]
        return out


class Watcher:
    """Follows the ledger from blocks alone. Knows no key and asks nobody."""

    def __init__(self, chain, contract, first):
        self.chain, self.height = chain, chain.height
        tx = Tx.parse(first)
        self.view = View(contract, tx.vin[0][0] + le(tx.vin[0][1])).start(tx)

    def follow(self):
        while self.height < self.chain.height:
            self.height += 1
            for raw in self.chain.spends(self.height, self.view.x):
                self.view.apply(Tx.parse(raw))
        return self.view


class Purse:
    """A wallet of P2MR coins, each behind its own one-time key."""

    def __init__(self, chain, seed, journal=None):
        self.chain, self.wallet, self.coins, self.known = chain, Wallet(seed, journal or Journal()), [], {}

    def address(self):
        i, pk = self.wallet.new_key()
        program = tapleaf(bytes(wallet_leaf(pk).code))
        self.known[program] = i, pk
        return program

    def receive(self, amount):
        program = self.address()
        txid, n = self.chain.fund(program, amount)
        self.coins.append(Coin(txid, n, amount, *self.known[program]))
        return self.coins[-1]

    def notice(self, tx):
        """Pick up what a confirmed transaction paid or took."""
        used = {(t, n) for t, n, _ in tx.vin}
        self.coins = [c for c in self.coins if (c.txid, c.vout) not in used]
        for n, (amt, s) in enumerate(tx.vout):
            if s[2:] in self.known:
                self.coins.append(Coin(tx.txid(), n, amt, *self.known[s[2:]]))

    def pay(self, at_least=0):
        c = min((c for c in self.coins if c.amount >= at_least), key=lambda c: c.amount)
        return Pay(self.wallet, c)

    @property
    def total(self):
        return sum(c.amount for c in self.coins)


def sign_all(tx, pays):
    """Sign plain wallet inputs (used once, for the first ledger transaction)."""
    spent = [(p.amount, spk(p.program)) for p in pays]
    leaves = [tapleaf(p.leaf) for p in pays]
    tx.locktime = START_TIME
    while True:
        ms = [tx.sighash(i, spent, leaves[i]) for i in range(len(pays))]
        es = [challenge(m) for m in ms]
        if all(1 <= e[31] <= 126 for e in es):
            break
        tx.locktime += 1
    for i, p in enumerate(pays):
        tx.wit[i] = p.items(ms[i], {"e31": es[i][:31], "eb": es[i][31:]})
    tx.spent = spent
    return tx


def open_ledger(chain, contract, purse, fee, floor=1_000):
    """Create the vault. Returns its view and the transaction."""
    a, b = purse.coins[0], purse.coins[1]
    pays = [Pay(purse.wallet, a), Pay(purse.wallet, b)]
    gid = a.txid + le(a.vout)
    change = [(a.amount + b.amount - floor - fee, spk(purse.address()))]
    tx: Tx = sign_all(genesis(contract, gid, floor, (b.txid, b.vout), change), pays)
    chain.send(tx)
    purse.notice(tx)
    return View(contract, gid).start(tx), tx
