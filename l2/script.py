"""Tapscript: an assembler that tracks the stack by name, and an interpreter.

``Asm`` writes a script while keeping a model of the stack, so the contract
is written against names instead of depths:

    a.do("$root ?sib CAT SHA256 =node")

* ``$x``  copy the item named x to the top       (DUP / OVER / PICK)
* ``@x``  move the item named x to the top       (SWAP / ROT / ROLL)
* ``?x``  bring the next witness item to the top and name it x
* ``=x``  name the top item x
* ``#n``  push a number, ``0x..`` push bytes, anything else is an opcode

Witness items wait under the working stack in the order the script asks for
them, so the next one is always just below the named items. In a branch, both
sides must take the same number of witness items; the shorter side is padded
and drops the padding, and ``Asm.witness`` fills it with empty items.

``run`` executes a script under BIP 342's rules for the opcodes used here,
with BIP 347's OP_CAT. Bitcoin Core is the authority: ``l2/regtest.py`` sends
the same transactions to a patched node. The interpreter lets CI test the
contract without one.
"""
import hashlib
from collections import Counter

OPS = {
    "PUSHDATA1": 0x4C, "PUSHDATA2": 0x4D, "1NEGATE": 0x4F,
    "IF": 0x63, "NOTIF": 0x64, "ELSE": 0x67, "ENDIF": 0x68, "VERIFY": 0x69, "RETURN": 0x6A,
    "TOALTSTACK": 0x6B, "FROMALTSTACK": 0x6C, "2DROP": 0x6D, "2DUP": 0x6E, "DROP": 0x75,
    "DUP": 0x76, "NIP": 0x77, "OVER": 0x78, "PICK": 0x79, "ROLL": 0x7A, "ROT": 0x7B,
    "SWAP": 0x7C, "TUCK": 0x7D, "CAT": 0x7E, "SIZE": 0x82, "EQUAL": 0x87, "EQUALVERIFY": 0x88,
    "1ADD": 0x8B, "1SUB": 0x8C, "NEGATE": 0x8F, "ABS": 0x90, "NOT": 0x91, "0NOTEQUAL": 0x92,
    "ADD": 0x93, "SUB": 0x94, "BOOLAND": 0x9A, "BOOLOR": 0x9B, "NUMEQUAL": 0x9C,
    "NUMEQUALVERIFY": 0x9D, "NUMNOTEQUAL": 0x9E, "LESSTHAN": 0x9F, "GREATERTHAN": 0xA0,
    "LESSTHANOREQUAL": 0xA1, "GREATERTHANOREQUAL": 0xA2, "WITHIN": 0xA5, "SHA256": 0xA8,
    "CHECKSIG": 0xAC, "CHECKSIGVERIFY": 0xAD,
}
NAMES = {v: k for k, v in OPS.items()}
# opcode -> (items taken, items left), for the assembler's stack model
EFFECT = {
    "VERIFY": (1, 0), "2DROP": (2, 0), "DROP": (1, 0), "CAT": (2, 1), "EQUAL": (2, 1),
    "EQUALVERIFY": (2, 0), "1ADD": (1, 1), "1SUB": (1, 1), "NEGATE": (1, 1), "ABS": (1, 1),
    "NOT": (1, 1), "0NOTEQUAL": (1, 1), "ADD": (2, 1), "SUB": (2, 1), "BOOLAND": (2, 1),
    "BOOLOR": (2, 1), "NUMEQUAL": (2, 1), "NUMEQUALVERIFY": (2, 0), "NUMNOTEQUAL": (2, 1),
    "LESSTHAN": (2, 1), "GREATERTHAN": (2, 1), "LESSTHANOREQUAL": (2, 1),
    "GREATERTHANOREQUAL": (2, 1), "WITHIN": (3, 1), "SHA256": (1, 1), "CHECKSIG": (2, 1),
    "CHECKSIGVERIFY": (2, 0),
}
MAX_ITEM = 520
MAX_STACK = 1000


def num(n):
    """Minimal script number."""
    if n == 0:
        return b""
    out, a = bytearray(), abs(n)
    while a:
        out.append(a & 255)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if n < 0 else 0)
    elif n < 0:
        out[-1] |= 0x80
    return bytes(out)


def push(b):
    """Minimal push of b."""
    if b == b"":
        return b"\x00"
    if len(b) == 1 and 1 <= b[0] <= 16:
        return bytes([0x50 + b[0]])
    if b == b"\x81":
        return b"\x4f"
    if len(b) <= 75:
        return bytes([len(b)]) + b
    if len(b) <= 255:
        return b"\x4c" + bytes([len(b)]) + b
    if len(b) <= MAX_ITEM:
        return b"\x4d" + len(b).to_bytes(2, "little") + b
    raise ValueError("push over 520 bytes")


class Asm:
    def __init__(self):
        self.code = bytearray()
        self.st = []       # names of the working items, top last
        self.alt = []
        self.hints = []    # per witness position, the set of names it can have

    # -- stack model
    def _depth(self, name):
        for i, n in enumerate(reversed(self.st)):
            if n == name:
                return i
        raise KeyError(f"{name} not on stack {self.st}")

    def _raw(self, op):
        self.code.append(OPS[op])

    def _bring(self, d):
        """ROLL the item at depth d to the top (code only)."""
        if d == 1:
            self._raw("SWAP")
        elif d == 2:
            self._raw("ROT")
        elif d:
            self.code += push(num(d))
            self._raw("ROLL")

    def do(self, text):
        for t in text.split():
            c, rest = t[0], t[1:]
            if c == "$":
                d = self._depth(rest)
                if d == 0:
                    self._raw("DUP")
                elif d == 1:
                    self._raw("OVER")
                else:
                    self.code += push(num(d))
                    self._raw("PICK")
                self.st.append(rest)
            elif c == "@":
                d = self._depth(rest)
                self._bring(d)
                self.st.append(self.st.pop(-1 - d))
            elif c == "?":
                self._bring(len(self.st))
                self.hints.append({rest})
                self.st.append(rest)
            elif c == "=":
                self.st[-1] = rest
            elif c == "#":
                self.code += push(num(int(rest)))
                self.st.append("#")
            elif t.startswith("0x"):
                self.code += push(bytes.fromhex(rest[1:]))
                self.st.append("0x")
            elif t == "TOALTSTACK":
                self._raw(t)
                self.alt.append(self.st.pop())
            elif t == "FROMALTSTACK":
                self._raw(t)
                self.st.append(self.alt.pop())
            elif t == "DUP":
                self._raw(t)
                self.st.append(self.st[-1])
            elif t == "SWAP":
                self._raw(t)
                self.st[-1], self.st[-2] = self.st[-2], self.st[-1]
            elif t == "SIZE":
                self._raw(t)
                self.st.append("size")
            else:
                n_in, n_out = EFFECT[t]
                if len(self.st) < n_in:
                    raise IndexError(f"{t} would reach into the witness items")
                self._raw(t)
                if n_in:
                    del self.st[-n_in:]
                self.st += ["_"] * n_out
        return self

    def drop(self, *names):
        for n in names:
            self.do(f"@{n} DROP")
        return self

    def branch(self, then, other, neg=False):
        """IF then ELSE other ENDIF, on the condition at the top."""
        self.st.pop()
        st0, alt0, h0, outer = list(self.st), list(self.alt), self.hints, self.code
        arms = []
        for f in (then, other):
            self.st, self.alt, self.hints, self.code = list(st0), list(alt0), [], bytearray()
            if f:
                f()
            arms.append((self.st, self.alt, self.hints, self.code))
        n = max(len(a[2]) for a in arms)
        out = []
        for st, alt, hints, code in arms:
            self.st, self.code = st, code
            for _ in range(n - len(hints)):   # unused witness items on this side
                hints.append(set())
                self._bring(len(self.st))
                self._raw("DROP")
            out.append(self.code)
        if arms[0][0] != arms[1][0] or arms[0][1] != arms[1][1]:
            raise ValueError(f"branches differ:\n {arms[0][0]}\n {arms[1][0]}")
        self.code, self.hints, self.st, self.alt = outer, h0, arms[0][0], arms[0][1]
        self._raw("NOTIF" if neg else "IF")
        self.code += out[0]
        if out[1]:
            self._raw("ELSE")
            self.code += out[1]
        self._raw("ENDIF")
        self.hints += [frozenset(a | b) for a, b in zip(arms[0][2], arms[1][2])]

    def witness(self, values):
        """Initial stack (bottom first) for named values. Unknown names fail."""
        left = dict(values)
        places = Counter(n for names in self.hints for n in names)
        twice = [n for n in left if places[n] > 1]
        if twice:
            raise ValueError(f"names used for two witness items: {twice[:8]}")
        out = []
        for names in self.hints:
            hit = [n for n in names if n in left]
            if len(hit) > 1:
                raise ValueError(f"two branches filled: {hit}")
            if not hit and not isinstance(names, frozenset):   # frozenset: inside a branch
                raise KeyError(f"no value for {names}")
            v = left.pop(hit[0]) if hit else b""
            out.append(num(v) if isinstance(v, int) else v)
        if left:
            raise KeyError(f"values with no place in the script: {sorted(left)[:8]}")
        return out[::-1]


# ------------------------------------------------------------ interpreter
class ScriptError(Exception):
    pass


def _int(b, size=4):
    if len(b) > size:
        raise ScriptError("number over 4 bytes")
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(v & ~(0x80 << (8 * (len(b) - 1))))
    if (b[-1] & 0x7F) == 0 and not (len(b) > 1 and b[-2] & 0x80):
        raise ScriptError("non-minimal number")   # policy (MINIMALDATA)
    return v


def _truth(b):
    return any(b[:-1]) or (len(b) > 0 and b[-1] not in (0, 0x80))


def parse(code):
    """Yield (opcode, data or None)."""
    i = 0
    while i < len(code):
        op = code[i]
        i += 1
        if op <= 0x4D:
            n = op
            if op == 0x4C:
                n, i = code[i], i + 1
            elif op == 0x4D:
                n, i = int.from_bytes(code[i:i + 2], "little"), i + 2
            if i + n > len(code):
                raise ScriptError("push past the end")
            yield op, bytes(code[i:i + n])
            i += n
        else:
            yield op, None


def run(code, witness, checksig, stats=None):
    """Run a leaf. Returns None on success, raises ScriptError otherwise."""
    st, alt, cond, peak = list(witness), [], [], 0
    if any(len(x) > MAX_ITEM for x in st) or len(st) > MAX_STACK:
        raise ScriptError("initial stack over the limits")
    sha = hashlib.sha256

    def pop():
        if not st:
            raise ScriptError("stack empty")
        return st.pop()

    for op, data in parse(code):
        live = all(cond)
        if data is not None:
            if live:
                if len(data) > MAX_ITEM:
                    raise ScriptError("push over 520 bytes")
                st.append(data)
        elif op in (0x63, 0x64):
            v = False
            if live:
                b = pop()
                if b not in (b"", b"\x01"):
                    raise ScriptError("IF argument not minimal")
                v = (b == b"\x01") == (op == 0x63)
            cond.append(v)
        elif op == 0x67:
            if not cond:
                raise ScriptError("ELSE without IF")
            cond[-1] = not cond[-1]
        elif op == 0x68:
            if not cond:
                raise ScriptError("ENDIF without IF")
            cond.pop()
        elif not live:
            pass
        elif op == 0x4F:
            st.append(b"\x81")
        elif 0x51 <= op <= 0x60:
            st.append(bytes([op - 0x50]))
        else:
            name = NAMES.get(op)
            if name is None:
                raise ScriptError(f"opcode {op:#x} not used here")
            if name == "TOALTSTACK":
                alt.append(pop())
            elif name == "FROMALTSTACK":
                if not alt:
                    raise ScriptError("altstack empty")
                st.append(alt.pop())
            elif name == "DROP":
                pop()
            elif name == "2DROP":
                pop(), pop()
            elif name == "DUP":
                x = pop()
                st += [x, x]
            elif name == "OVER":
                if len(st) < 2:
                    raise ScriptError("stack empty")
                st.append(st[-2])
            elif name in ("PICK", "ROLL"):
                n = _int(pop())
                if n < 0 or n >= len(st):
                    raise ScriptError(f"{name} out of range")
                st.append(st[-1 - n] if name == "PICK" else st.pop(-1 - n))
            elif name in ("SWAP", "ROT"):
                n = 2 if name == "SWAP" else 3
                if len(st) < n:
                    raise ScriptError("stack empty")
                st.append(st.pop(-n))
            elif name == "CAT":
                b, x = pop(), pop()
                if len(x) + len(b) > MAX_ITEM:
                    raise ScriptError("CAT over 520 bytes")
                st.append(x + b)
            elif name == "SIZE":
                if not st:
                    raise ScriptError("stack empty")
                st.append(num(len(st[-1])))
            elif name == "SHA256":
                st.append(sha(pop()).digest())
            elif name in ("EQUAL", "EQUALVERIFY"):
                r = pop() == pop()
                if name == "EQUAL":
                    st.append(b"\x01" if r else b"")
                elif not r:
                    raise ScriptError("EQUALVERIFY")
            elif name == "VERIFY":
                if not _truth(pop()):
                    raise ScriptError("VERIFY")
            elif name == "RETURN":
                raise ScriptError("RETURN")
            elif name in ("1ADD", "1SUB", "NEGATE", "ABS", "NOT", "0NOTEQUAL"):
                x = _int(pop())
                st.append(num({"1ADD": x + 1, "1SUB": x - 1, "NEGATE": -x, "ABS": abs(x),
                               "NOT": int(x == 0), "0NOTEQUAL": int(x != 0)}[name]))
            elif name == "WITHIN":
                hi, lo, x = _int(pop()), _int(pop()), _int(pop())
                st.append(num(int(lo <= x < hi)))
            elif name in ("CHECKSIG", "CHECKSIGVERIFY"):
                key, sig = pop(), pop()
                if not sig:
                    if name == "CHECKSIGVERIFY":
                        raise ScriptError("empty signature")
                    st.append(b"")
                    continue
                if not checksig(sig, key):
                    raise ScriptError("invalid Schnorr signature")
                if name == "CHECKSIG":
                    st.append(b"\x01")
            else:
                b, x = _int(pop()), _int(pop())
                r = {"ADD": x + b, "SUB": x - b, "BOOLAND": int(x != 0 and b != 0),
                     "BOOLOR": int(x != 0 or b != 0), "NUMEQUAL": int(x == b),
                     "NUMEQUALVERIFY": int(x == b), "NUMNOTEQUAL": int(x != b),
                     "LESSTHAN": int(x < b), "GREATERTHAN": int(x > b),
                     "LESSTHANOREQUAL": int(x <= b), "GREATERTHANOREQUAL": int(x >= b)}[name]
                if name == "NUMEQUALVERIFY":
                    if not r:
                        raise ScriptError("NUMEQUALVERIFY")
                else:
                    st.append(num(r))
        if len(st) + len(alt) > MAX_STACK:
            raise ScriptError("over 1000 stack items")
        peak = max(peak, len(st) + len(alt))
    if cond:
        raise ScriptError("IF without ENDIF")
    if len(st) != 1 or not _truth(st[0]):
        raise ScriptError(f"final stack not a single true ({len(st)} items)")
    if stats is not None:
        stats["peak"] = peak
