#!/usr/bin/env python3
"""Real-node test for the patched-Core WOTS+ opcode (issue #3, slice 1).

Runs the patched ``bitcoind`` twice, sequentially, as two isolated regtest
nodes (no listening socket, no DNS seeding, no discovery, no peers):

* Node A, pre-activation (``-testactivationheight=wots@100000``): a forged
  all-zero WOTS+ spend must behave exactly like stock Core -- refused by
  mempool policy (the 272/288-byte signature halves exceed stock's 80-byte
  standard tapscript stack-item limit, so bad-witness-nonstandard fires
  before script evaluation), then accepted by consensus
  when mined directly with ``generateblock``. That is the stock boundary
  the patch must not move before its activation height.
* Node B, active (``-testactivationheight=wots@1``): a valid WOTS+ spend
  must be allowed by ``testmempoolaccept``, relay through
  ``sendrawtransaction``, and confirm. Then, each on its own fresh funded
  leaf, five bad spends must be refused both by the mempool and by a
  ``generateblock`` consensus attempt: forged all-zero signature,
  tampered output amount (signed, then mutated), a signature replayed
  from another leaf/sighash, a malformed signature split (271+288 bytes),
  and an empty signature (both pushes empty, which the opcode defines as
  pushing false).

The opcode under test redefines 0x50 (OP_SUCCESS80) in tapscript behind
SCRIPT_VERIFY_WOTS, regtest only: stack ``sig_lo(272) sig_hi(288) key(32)``
-> bool, both pushes empty -> false, malformed sizes -> "Malformed WOTS+
signature or key", a signature that does not verify -> "Invalid WOTS+
signature", validation-weight budget 50, SIGHASH_DEFAULT.

Expectations are checked as substrings of the script error, not as whole
RPC strings: Core wraps script errors ("mempool-script-verify-flag-failed
(...)" from the mempool, "TestBlockValidity failed:
block-script-verify-flag-failed (...) ..." from ``generateblock``, plus
``bitcoin-cli``'s own error-code framing), and those wrappers are Core's
to change. The exact observed strings are recorded verbatim in the output
either way.

A mismatch does not abort the run: it is recorded, the remaining cases
still run, the markdown and JSON are still written, and the process exits
nonzero. Only infrastructure failures (a node that will not start, a
wallet RPC that fails) abort, with exit code 2 and no results file, so a
results file never describes a run that did not happen.

One-time discipline: every leaf is signed through
``experiment/wots_btc.OneTimeSigner`` at most once. The tampered case
signs the original transaction and then mutates an output; the wrong-leaf
case replays the valid case's signature bytes and signs nothing new; the
forged and empty cases never sign at all.

Secrets: the workdir must be outside the repository (enforced) and empty
or new (enforced, so no stale chain or state can leak into a run). Wallet
keys live only in the node datadirs under it; WOTS+ leaf secrets are held
in memory only and never written anywhere -- only OneTimeSigner's
used-leaf markers touch disk, under the workdir.

    python3 core-patch/test_patched_node.py \
        --bitcoind /path/to/bitcoind --cli /path/to/bitcoin-cli \
        --workdir /tmp/wots-patched-node-run \
        --out results/patched_node.md

Test coins only. This tests a regtest prototype of a soft-fork opcode; it
is not evidence about Bitcoin mainnet, where 0x50 remains OP_SUCCESS.

Python 3.10+, standard library only.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiment"))
import wots_btc as w  # noqa: E402

ERR_INVALID = "Invalid WOTS+ signature"
ERR_MALFORMED = "Malformed WOTS+ signature or key"
ERR_EVAL_FALSE = ("Script evaluated without error but finished with a "
                  "false/empty top stack element")
ERR_OP_SUCCESS = "bad-witness-nonstandard"  # stock 80-byte tapscript item limit, pre-activation

FUND_BTC = 0.01
FEE_SATS = 2000  # comfortably above min relay for a ~300-vbyte spend
RPC_TIMEOUT = 300  # slow shared-CPU container: mining 101 blocks can take minutes
STARTUP_TIMEOUT = 180


class InfrastructureError(RuntimeError):
    """A node/wallet failure that means the run did not happen."""


class Checks:
    """Expectation bookkeeping: record every check, never abort on one."""

    def __init__(self):
        self.items = []

    def check(self, name, ok, detail=""):
        self.items.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    @property
    def passed(self):
        return all(c["ok"] for c in self.items)


class Node:
    """One isolated regtest bitcoind, driven through bitcoin-cli."""

    def __init__(self, label, bitcoind, cli, workdir, rpcport, p2pport,
                 activation_height):
        self.label = label
        self.bitcoind = bitcoind
        self.cli = cli
        self.datadir = Path(workdir) / f"node-{label}"
        self.state = Path(workdir) / f"leaf-state-{label}"
        self.rpcport = rpcport
        self.p2pport = p2pport
        self.activation_height = activation_height
        self.wallet = "wots-test"
        self.proc = None
        self._log = None

    # -- lifecycle ------------------------------------------------------
    def start(self):
        self.datadir.mkdir(parents=True, mode=0o700)
        self.state.mkdir(parents=True, mode=0o700)
        self._log = open(self.datadir / "console.log", "wb")
        args = [
            self.bitcoind, "-regtest", f"-datadir={self.datadir}",
            f"-rpcport={self.rpcport}", f"-port={self.p2pport}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            "-listen=0", "-dnsseed=0", "-discover=0", "-dns=0",
            "-listenonion=0", "-server=1", "-txindex=1",
            "-fallbackfee=0.0002", "-printtoconsole=1",
            f"-testactivationheight=wots@{self.activation_height}",
        ]
        self.proc = subprocess.Popen(args, stdout=self._log,
                                     stderr=subprocess.STDOUT)
        deadline = time.monotonic() + STARTUP_TIMEOUT
        last = ""
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise InfrastructureError(
                    f"node {self.label} exited during startup "
                    f"(code {self.proc.returncode}); console log tail:\n"
                    f"{self._log_tail()}")
            attempt = self.rpc_attempt("getblockchaininfo", timeout=5)
            if attempt["ok"]:
                return self
            last = attempt["error"]
            time.sleep(0.5)
        # __exit__ will not run if __enter__ raises: do not leak the node.
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
        raise InfrastructureError(
            f"node {self.label} did not answer RPC within "
            f"{STARTUP_TIMEOUT}s (last error: {last}); console log tail:\n"
            f"{self._log_tail()}")

    def _log_tail(self, lines=30):
        try:
            text = (self.datadir / "console.log").read_text(errors="replace")
            return "\n".join(text.splitlines()[-lines:])
        except OSError as e:
            return f"<no console log: {e}>"

    def stop(self):
        if self.proc is None or self.proc.poll() is not None:
            return
        self.rpc_attempt("stop", timeout=10)
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        finally:
            if self._log:
                self._log.close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- RPC ------------------------------------------------------------
    def rpc_attempt(self, *args, wallet=False, timeout=RPC_TIMEOUT):
        """Run one RPC; return {ok, returncode, result|error} verbatim.

        ``error`` is bitcoin-cli's stderr exactly as printed (error code
        line, message, and all), because the exact string is part of the
        observation.
        """
        cmd = [self.cli, "-regtest", f"-datadir={self.datadir}",
               f"-rpcport={self.rpcport}"]
        if wallet:
            cmd.append(f"-rpcwallet={self.wallet}")
        cmd += [a if isinstance(a, str) else json.dumps(a) for a in args]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"ok": False, "returncode": None,
                    "error": f"{args[0]} timed out after {timeout}s"}
        if r.returncode != 0:
            return {"ok": False, "returncode": r.returncode,
                    "error": (r.stderr.strip() or r.stdout.strip())}
        out = r.stdout.strip()
        try:
            return {"ok": True, "returncode": 0, "result": json.loads(out)}
        except json.JSONDecodeError:
            return {"ok": True, "returncode": 0, "result": out}

    def rpc(self, *args, wallet=False, timeout=RPC_TIMEOUT):
        attempt = self.rpc_attempt(*args, wallet=wallet, timeout=timeout)
        if not attempt["ok"]:
            raise InfrastructureError(f"node {self.label}: {args[0]} "
                                      f"failed: {attempt['error']}")
        return attempt["result"]

    # -- wallet / chain helpers ------------------------------------------
    def setup_wallet_and_mine(self, blocks=101):
        self.rpc("createwallet", self.wallet)
        self.mine(blocks)

    def mine(self, n=1):
        return self.rpc("generatetoaddress", n, self.new_address())

    def new_address(self):
        return self.rpc("getnewaddress", "", "bech32m", wallet=True)

    def script_of(self, address):
        return bytes.fromhex(
            self.rpc("getaddressinfo", address, wallet=True)["scriptPubKey"])

    def height(self):
        return self.rpc("getblockcount")

    def deployment_wots(self):
        """The wots entry of getdeploymentinfo, or None if not reported."""
        attempt = self.rpc_attempt("getdeploymentinfo")
        if not attempt["ok"]:
            return None
        return attempt["result"].get("deployments", {}).get("wots")

    def describe(self):
        info = self.rpc("getblockchaininfo")
        return {
            "label": self.label,
            "activation_height": self.activation_height,
            "rpcport": self.rpcport,
            "subversion": self.rpc("getnetworkinfo")["subversion"],
            "chain": info["chain"],
            "height_after_setup": info["blocks"],
            "peers": self.rpc("getconnectioncount"),
            "deployment_wots": self.deployment_wots(),
        }


# ------------------------------------------------------------------ leaves
def new_funded_leaf(node):
    """A fresh WOTS+ leaf, funded with confirmed regtest coins."""
    signer = w.OneTimeSigner.generate(node.state)
    script = w.pq_leaf_script(signer.leaf_key)
    spk, control = w.taproot_output(script)
    address = node.rpc("decodescript", spk.hex())["address"]
    fund_txid = node.rpc("sendtoaddress", address, FUND_BTC, wallet=True)
    node.mine(1)
    tx = node.rpc("getrawtransaction", fund_txid, True)
    for o in tx["vout"]:
        if o["scriptPubKey"]["hex"] == spk.hex():
            return {"signer": signer, "script": script, "spk": spk,
                    "control": control, "fund_txid": fund_txid,
                    "vout": o["n"], "value": round(o["value"] * 100_000_000)}
    raise InfrastructureError(f"funded leaf output not found in {fund_txid}")


def spend_tx(node, leaf, witness):
    """1-input/2-output spend of a leaf, outputs to fresh wallet addresses."""
    total, fee = leaf["value"], FEE_SATS
    a = (total - fee) * 3 // 5
    return {
        "version": 2, "locktime": 0,
        "inputs": [{"txid": leaf["fund_txid"], "vout": leaf["vout"],
                    "sequence": 0xFFFFFFFD, "witness": witness}],
        "outputs": [
            {"value": a, "script": node.script_of(node.new_address())},
            {"value": total - fee - a,
             "script": node.script_of(node.new_address())},
        ],
    }


def sign_leaf_tx(leaf, tx):
    """The leaf's one signature, over this transaction's tapscript sighash."""
    sighash = w.tap_sighash(tx, 0, [(leaf["value"], leaf["spk"])],
                            leaf_hash=w.tapleaf_hash(leaf["script"]))
    return leaf["signer"].sign_sighash(sighash)


def witness_for(leaf, sig_lo, sig_hi):
    return [sig_lo, sig_hi, leaf["script"], leaf["control"]]


# ------------------------------------------------------------- observations
def observe(node, leaf, raw):
    d = node.rpc("decoderawtransaction", raw.hex())
    tx = w.parse_tx(raw)
    ok, why = w.validate_pq_spend(raw, 0, [(leaf["value"], leaf["spk"])])
    return {
        "txid": d["txid"], "size": d["size"], "vsize": d["vsize"],
        "weight": d["weight"],
        "witness_bytes": w.witness_bytes(tx["inputs"][0]["witness"]),
        "witness_element_sizes": [len(x) for x in tx["inputs"][0]["witness"]],
        "funding_txid": leaf["fund_txid"],
        "python_validator_ok": ok, "python_validator": why,
    }


def mempool_verdict(node, raw):
    accept = node.rpc("testmempoolaccept", [raw.hex()])[0]
    verdict = {"allowed": bool(accept["allowed"])}
    for key in ("reject-reason", "reject-details", "vsize"):
        if key in accept:
            verdict[key] = accept[key]
    if "fees" in accept:
        verdict["fees"] = accept["fees"]
    return verdict


def generateblock_attempt(node, raw):
    """Consensus attempt: mine the raw tx directly, no mempool policy."""
    before = node.height()
    attempt = node.rpc_attempt("generateblock", node.new_address(),
                               [raw.hex()])
    out = {"accepted": attempt["ok"], "height_before": before,
           "height_after": node.height()}
    if attempt["ok"]:
        out["block_hash"] = attempt["result"].get("hash")
    else:
        out["error"] = attempt["error"]
        out["returncode"] = attempt["returncode"]
    return out


def confirmations(node, txid):
    attempt = node.rpc_attempt("getrawtransaction", txid, True)
    if not attempt["ok"]:
        return None
    return attempt["result"].get("confirmations")


def expect_rejection(checks, node, case, raw, expected_error):
    """Mempool and consensus must both refuse, with the expected script error."""
    case["mempool"] = mempool_verdict(node, raw)
    case["generateblock"] = generateblock_attempt(node, raw)
    case["confirmations"] = confirmations(node, case["txid"])
    name = case["case"]
    checks.check(f"{name}: python validator rejects",
                 not case["python_validator_ok"], case["python_validator"])
    checks.check(f"{name}: mempool rejects",
                 not case["mempool"]["allowed"],
                 case["mempool"].get("reject-reason", ""))
    checks.check(
        f"{name}: mempool error is {expected_error!r}",
        expected_error in case["mempool"].get("reject-reason", ""),
        case["mempool"].get("reject-reason", "<no reject-reason>"))
    checks.check(f"{name}: generateblock rejects",
                 not case["generateblock"]["accepted"],
                 case["generateblock"].get("error", "<accepted>"))
    checks.check(
        f"{name}: generateblock error is {expected_error!r}",
        expected_error in case["generateblock"].get("error", ""),
        case["generateblock"].get("error", "<no error>"))
    checks.check(
        f"{name}: rejected block did not advance the chain",
        case["generateblock"]["height_before"]
        == case["generateblock"]["height_after"],
        f"{case['generateblock']['height_before']} -> "
        f"{case['generateblock']['height_after']}")
    return case


# -------------------------------------------------------------------- cases
def run_pre_activation(node, checks):
    """Node A: before activation the forged spend is stock OP_SUCCESS."""
    leaf = new_funded_leaf(node)
    tx = spend_tx(node, leaf, witness_for(
        leaf, bytes(w.SIG_SPLIT), bytes(w.SIG_BYTES - w.SIG_SPLIT)))
    raw = w.serialize_tx(tx)
    case = {"case": "pre_activation_forged_all_zero", "node": node.label,
            "description": "all-zero signature, wots@100000, never signed",
            **observe(node, leaf, raw)}
    case["mempool"] = mempool_verdict(node, raw)
    case["generateblock"] = generateblock_attempt(node, raw)
    case["confirmations"] = confirmations(node, case["txid"])
    name = case["case"]
    checks.check(f"{name}: python validator rejects",
                 not case["python_validator_ok"], case["python_validator"])
    checks.check(f"{name}: mempool rejects as nonstandard witness (stock policy)",
                 not case["mempool"]["allowed"]
                 and ERR_OP_SUCCESS in case["mempool"].get("reject-reason", ""),
                 case["mempool"].get("reject-reason", "<allowed>"))
    checks.check(f"{name}: stock consensus accepts the forged block",
                 case["generateblock"]["accepted"],
                 case["generateblock"].get("error", "accepted"))
    checks.check(f"{name}: forged spend confirmed",
                 (case["confirmations"] or 0) >= 1,
                 f"confirmations={case['confirmations']}")
    return [case]


def run_active(node, checks):
    """Node B: valid spend relays and confirms; five bad spends refused."""
    cases = []

    # Valid spend. Its signature bytes are kept (in memory only) for the
    # wrong-leaf replay below; they are never written to the results.
    leaf = new_funded_leaf(node)
    tx = spend_tx(node, leaf, [])
    valid_sig = sign_leaf_tx(leaf, tx)
    tx["inputs"][0]["witness"] = witness_for(
        leaf, valid_sig[:w.SIG_SPLIT], valid_sig[w.SIG_SPLIT:])
    raw = w.serialize_tx(tx)
    case = {"case": "active_valid", "node": node.label,
            "description": "real WOTS+ signature over the BIP 342 "
                           "tapscript sighash, SIGHASH_DEFAULT",
            **observe(node, leaf, raw)}
    case["mempool"] = mempool_verdict(node, raw)
    if case["mempool"]["allowed"]:
        send = node.rpc_attempt("sendrawtransaction", raw.hex())
        case["sendrawtransaction"] = (
            {"accepted": True, "txid": send["result"]} if send["ok"]
            else {"accepted": False, "error": send["error"]})
        if send["ok"]:
            node.mine(1)
    else:
        case["sendrawtransaction"] = {"accepted": False,
                                      "error": "not attempted: mempool "
                                               "refused the valid spend"}
    case["confirmations"] = confirmations(node, case["txid"])
    checks.check("active_valid: python validator accepts",
                 case["python_validator_ok"], case["python_validator"])
    checks.check("active_valid: mempool allows", case["mempool"]["allowed"],
                 case["mempool"].get("reject-reason", "allowed"))
    checks.check("active_valid: sendrawtransaction accepts",
                 case["sendrawtransaction"]["accepted"],
                 case["sendrawtransaction"].get("error", "accepted"))
    checks.check("active_valid: confirmed",
                 (case["confirmations"] or 0) >= 1,
                 f"confirmations={case['confirmations']}")
    cases.append(case)

    def bad(name, description, build, expected_error):
        leaf = new_funded_leaf(node)
        raw = build(leaf)
        case = {"case": name, "node": node.label,
                "description": description, **observe(node, leaf, raw)}
        cases.append(expect_rejection(checks, node, case, raw,
                                      expected_error))

    def forged(leaf):
        return w.serialize_tx(spend_tx(node, leaf, witness_for(
            leaf, bytes(w.SIG_SPLIT), bytes(w.SIG_BYTES - w.SIG_SPLIT))))

    def tampered(leaf):
        tx = spend_tx(node, leaf, [])
        sig = sign_leaf_tx(leaf, tx)          # the leaf's one signature
        tx["outputs"][0]["value"] -= 1000     # then move the money
        tx["inputs"][0]["witness"] = witness_for(
            leaf, sig[:w.SIG_SPLIT], sig[w.SIG_SPLIT:])
        return w.serialize_tx(tx)

    def wrong_leaf(leaf):
        # The valid case's signature, replayed against a different leaf
        # key and a different sighash. Nothing is signed here.
        return w.serialize_tx(spend_tx(node, leaf, witness_for(
            leaf, valid_sig[:w.SIG_SPLIT], valid_sig[w.SIG_SPLIT:])))

    def malformed(leaf):
        tx = spend_tx(node, leaf, [])
        sig = sign_leaf_tx(leaf, tx)
        tx["inputs"][0]["witness"] = witness_for(
            leaf, sig[:w.SIG_SPLIT - 1], sig[w.SIG_SPLIT:])  # 271+288
        return w.serialize_tx(tx)

    def empty(leaf):
        return w.serialize_tx(spend_tx(node, leaf,
                                       witness_for(leaf, b"", b"")))

    bad("active_forged_all_zero",
        "all-zero signature on a fresh leaf, never signed",
        forged, ERR_INVALID)
    bad("active_tampered_amount",
        "signed the original transaction, then reduced output 0 by "
        "1000 sats (fee rises; the sighash no longer matches)",
        tampered, ERR_INVALID)
    bad("active_wrong_leaf",
        "the valid spend's signature replayed against a different leaf "
        "key and sighash",
        wrong_leaf, ERR_INVALID)
    bad("active_malformed_split",
        "otherwise-real signature presented as 271+288 bytes",
        malformed, ERR_MALFORMED)
    bad("active_empty_signature",
        "both signature pushes empty; the opcode pushes false",
        empty, ERR_EVAL_FALSE)
    return cases


# ------------------------------------------------------------------ render
def render(r):
    lines = [
        "# Patched Core WOTS+ opcode: real-node regtest test (slice 1)",
        "",
        "Generated by `python3 core-patch/test_patched_node.py` against a "
        "patched Bitcoin Core build, two isolated regtest nodes run "
        "sequentially (no listening socket, no peers). Every number and "
        "error string below was observed from the nodes or the transaction "
        "bytes in this run. Test coins only: 0x50 is redefined behind "
        "SCRIPT_VERIFY_WOTS on regtest only, and remains OP_SUCCESS on "
        "Bitcoin mainnet.",
        "",
        f"**Overall: {'PASS' if r['passed'] else 'FAIL'}** "
        f"({sum(c['ok'] for c in r['checks'])}/{len(r['checks'])} checks).",
        "",
        "## Nodes [Measured]",
        "",
    ]
    for n in r["nodes"]:
        lines += [
            f"* Node {n['label']}: {n['subversion']}, chain `{n['chain']}`, "
            f"`-testactivationheight=wots@{n['activation_height']}`, "
            f"RPC port {n['rpcport']}, height {n['height_after_setup']} "
            f"after setup, {n['height_final']} at the end, "
            f"{n['peers']} peers, getdeploymentinfo wots entry: "
            f"`{json.dumps(n['deployment_wots'])}`.",
        ]
    lines += [
        "",
        "## Cases [Measured]",
        "",
        "| Case | Node | Size | vsize | Weight | Witness | Witness elements | "
        "Confirmations | txid (regtest) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for c in r["cases"]:
        lines.append(
            f"| {c['case']} | {c['node']} | {c['size']} | {c['vsize']} | "
            f"{c['weight']} | {c['witness_bytes']} | "
            f"{'+'.join(str(x) for x in c['witness_element_sizes'])} | "
            f"{c['confirmations']} | `{c['txid']}` |")
    lines += ["", "## What each node said, verbatim [Measured]", ""]
    for c in r["cases"]:
        lines += [f"### {c['case']}", "",
                  f"{c['description']}. Funding txid `{c['funding_txid']}`. "
                  f"Python validator (`experiment/wots_btc.py`): "
                  f"{'accepts' if c['python_validator_ok'] else 'rejects'} "
                  f"-- \"{c['python_validator']}\".", ""]
        mempool = c["mempool"]
        lines.append(
            "* testmempoolaccept: "
            + ("allowed" if mempool["allowed"]
               else f"rejected, reject-reason "
                    f"`{mempool.get('reject-reason')}`")
            + (f", reject-details `{mempool['reject-details']}`"
               if mempool.get("reject-details") else "")
            + ".")
        if "sendrawtransaction" in c:
            s = c["sendrawtransaction"]
            lines.append("* sendrawtransaction: "
                         + (f"accepted, txid `{s['txid']}`."
                            if s["accepted"] else f"`{s['error']}`"))
        if "generateblock" in c:
            g = c["generateblock"]
            if g["accepted"]:
                lines.append(
                    f"* generateblock: accepted, block `{g['block_hash']}`, "
                    f"height {g['height_before']} -> {g['height_after']}.")
            else:
                lines += [
                    f"* generateblock: rejected, height "
                    f"{g['height_before']} -> {g['height_after']}, "
                    f"bitcoin-cli said exactly:",
                    "",
                    "  ```",
                    *("  " + line for line in g["error"].splitlines()),
                    "  ```",
                ]
        lines.append("")
    lines += ["## Checks", ""]
    for c in r["checks"]:
        detail = " ".join(c["detail"].split())
        lines.append(f"* {'PASS' if c['ok'] else '**FAIL**'} -- {c['name']}"
                     + (f" ({detail})" if detail else ""))
    lines += [
        "",
        "## Scope [Gap]",
        "",
        "* One opcode, one leaf shape (`<32-byte key> 0x50`), "
        "SIGHASH_DEFAULT, single input. Annexes, code separators, other "
        "sighash types, multi-input spends, the validation-weight budget "
        "under multiple signature operations, and P2MR are not exercised "
        "here.",
        "* Regtest activation by `-testactivationheight` says nothing "
        "about how a real soft fork would activate, and nothing here is "
        "mainnet evidence.",
        "* The 16-byte sighash compression and the leaf format remain "
        "prototype choices a real proposal would have to specify and "
        "review.",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------- main
def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--bitcoind", required=True)
    p.add_argument("--cli", required=True)
    p.add_argument("--workdir", required=True,
                   help="new/empty directory outside the repository; "
                        "datadirs, wallets and leaf state live here")
    p.add_argument("--out", required=True, help="results markdown path")
    p.add_argument("--rpcport-a", type=int, default=19443)
    p.add_argument("--rpcport-b", type=int, default=19543)
    p.add_argument("--p2pport-a", type=int, default=19444)
    p.add_argument("--p2pport-b", type=int, default=19544)
    args = p.parse_args()

    for name in ("bitcoind", "cli"):
        path = Path(getattr(args, name)).expanduser()
        if not path.is_file():
            raise SystemExit(f"--{name} is not a file: {path}")
        setattr(args, name, str(path))
    ports = [args.rpcport_a, args.rpcport_b, args.p2pport_a, args.p2pport_b]
    if len(set(ports)) != len(ports):
        raise SystemExit(f"ports must be distinct: {ports}")

    workdir = Path(args.workdir).expanduser().resolve()
    if workdir == ROOT or ROOT in workdir.parents:
        raise SystemExit("workdir must be outside the repository: it "
                         "holds wallet keys and leaf state")
    if workdir.exists() and any(workdir.iterdir()):
        raise SystemExit(f"workdir is not empty, refusing to mix runs: "
                         f"{workdir}")
    workdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    checks = Checks()
    results = {"nodes": [], "cases": []}
    plan = [
        ("A-pre-activation", args.rpcport_a, args.p2pport_a, 100000,
         run_pre_activation),
        ("B-active", args.rpcport_b, args.p2pport_b, 1, run_active),
    ]
    try:
        for label, rpcport, p2pport, height, run in plan:
            with Node(label, args.bitcoind, args.cli, workdir, rpcport,
                      p2pport, height) as node:
                node.setup_wallet_and_mine(101)
                described = node.describe()
                checks.check(f"{label}: regtest with no peers",
                             described["chain"] == "regtest"
                             and described["peers"] == 0,
                             f"chain={described['chain']} "
                             f"peers={described['peers']}")
                results["cases"] += run(node, checks)
                described["height_final"] = node.height()
                results["nodes"].append(described)
    except InfrastructureError as e:
        print(f"infrastructure failure, no results written: {e}",
              file=sys.stderr)
        return 2

    results["checks"] = checks.items
    results["passed"] = checks.passed
    print(json.dumps(results, indent=2))
    out = Path(args.out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(results))
    return 0 if checks.passed else 1


if __name__ == "__main__":
    sys.exit(main())
