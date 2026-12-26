#!/usr/bin/env python3
"""Block-space model for post-quantum Bitcoin spends.

Every number in docs/layer2-whitepaper.md's block-space tables comes from this file. It only
does arithmetic on sizes fixed by standards (BIP 141, 341, 342, 360; FIPS 204,
205; the Falcon specification) and on timings measured in the Tesseract repo.
Nothing here is measured on a Bitcoin node.

    python3 model/blockspace.py            print every table as Markdown
    python3 model/blockspace.py --figures  print the key figures the paper quotes

scripts/check_paper.py checks that the paper and results/blockspace.md match
this output exactly, so a hand-edited number fails CI.
"""
import math
import sys
from dataclasses import dataclass

# ---------------------------------------------------------------- consensus
# BIP 141: block weight limit; non-witness bytes weigh 4, witness bytes 1.
MAX_BLOCK_WEIGHT = 4_000_000
BLOCKS_PER_DAY = 144  # 10-minute target spacing
# BIP 342: per-input sigops budget is 50 + witness size; each signature check costs 50.
SIGOP_BUDGET_BASE = 50
SIGOP_COST = 50

# Transaction framing (BIP 144 serialisation).
TX_VERSION = 4
TX_LOCKTIME = 4
SEGWIT_MARKER_FLAG = 2  # witness bytes, 1 WU each
OUTPOINT = 36
SEQUENCE = 4
P2MR_SCRIPT_PUBKEY = 34  # OP_2 <32-byte Merkle root> (BIP 360)
OUTPUT_VALUE = 8

# Legacy signature sizes for the migration table.
DER_SIG_WITH_SIGHASH = 72  # typical upper size of an ECDSA signature plus sighash byte
COMPRESSED_PUBKEY = 33
SCHNORR_SIG = 64  # BIP 340, SIGHASH_DEFAULT


def compact_size(n):
    """Bytes of Bitcoin's CompactSize length prefix for a length n."""
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def push_opcode(n):
    """Bytes of the push opcode(s) in front of an n-byte script push."""
    if n <= 75:
        return 1
    if n <= 0xFF:
        return 2  # OP_PUSHDATA1
    if n <= 0xFFFF:
        return 3  # OP_PUSHDATA2
    return 5  # OP_PUSHDATA4


def item(n):
    """A witness stack item of n bytes, with its length prefix."""
    return compact_size(n) + n


def input_base():
    """Non-witness bytes of a segwit input: outpoint, empty scriptSig, sequence."""
    return OUTPOINT + compact_size(0) + SEQUENCE


def output_bytes(script_len=P2MR_SCRIPT_PUBKEY):
    return OUTPUT_VALUE + compact_size(script_len) + script_len


# ---------------------------------------------------------------- schemes
@dataclass(frozen=True)
class Scheme:
    key: str
    name: str
    pk: int  # bytes in the leaf script
    sig: int  # bytes on the witness stack
    pq: bool  # survives Shor
    stateful: bool  # one-time or few-time: reuse breaks it
    source: str
    verify_us: float | None = None  # single-thread verify, Tesseract xeon-4core
    witness_override: int | None = None  # whole serialized witness, when cited as one number
    sig_elements: tuple[int, ...] | None = None  # witness split, when the format fixes one


# Verify timings: Tesseract bench/results/xeon-4core.json (4-core Xeon VM, one thread).
# Ed25519 stands in for BIP 340 Schnorr: same curve family cost class, not the same code.
SCHEMES = [
    Scheme("schnorr", "Schnorr (BIP 340)", 32, SCHNORR_SIG, False, False, "BIP 340", 48.1),
    Scheme("fndsa512", "FN-DSA-512 (Falcon)", 897, 752, True, False, "Falcon spec; FIPS 206 draft", 41.1),
    Scheme("mldsa44", "ML-DSA-44", 1312, 2420, True, False, "FIPS 204", 39.5),
    Scheme("slh128s", "SLH-DSA-SHA2-128s", 32, 7856, True, False, "FIPS 205", 464.3),
    Scheme("slh128f", "SLH-DSA-SHA2-128f", 32, 17088, True, False, "FIPS 205", 967.0),
    # WOTS+ leaf keys are public seed || compressed public key, not the
    # compressed key alone (experiment/wots_btc.py; issue #3 slice 2).
    # n=16 is the implemented format exactly: 16+16-byte key and the
    # 272+288 signature split that keeps BIP 342's 520-byte element limit.
    # n=32 is priced the same way for comparison -- 32+32-byte key, and its
    # 67 chains split chain-aligned under 520 bytes (16 chains per element,
    # then 3) -- but no n=32 opcode or signer exists in this repository.
    Scheme("wots16", "WOTS+ n=16 (Tesseract parameters)", 32, 560, True, True,
           "Tesseract src/wots.rs; experiment/wots_btc.py leaf", sig_elements=(272, 288)),
    Scheme("wots32", "WOTS+ n=32, w=16", 64, 2144, True, True,
           "67 chains x 32 B; 32 B seed + 32 B pk", sig_elements=(512, 512, 512, 512, 96)),
    Scheme(
        "wotscat",
        "WOTS via OP_CAT (conduition prototype)",
        0,
        0,
        True,
        True,
        "bitcoindev, June 2025",
        witness_override=7948,
    ),
]
BY_KEY = {s.key: s for s in SCHEMES}


def leaf_script(s):
    """<push pk> <one signature opcode>. A PQ opcode would be an OP_SUCCESSx redefinition."""
    return push_opcode(s.pk) + s.pk + 1


def p2mr_witness(s, depth=0):
    """Serialized witness of a one-signature P2MR leaf spend at Merkle depth m (BIP 360)."""
    if s.witness_override is not None:
        return s.witness_override
    control = 1 + 32 * depth
    elements = s.sig_elements if s.sig_elements is not None else (s.sig,)
    if sum(elements) != s.sig:
        raise ValueError(f"{s.key}: signature elements {elements} do not sum to {s.sig}")
    return (
        compact_size(len(elements) + 2)
        + sum(item(n) for n in elements)
        + item(leaf_script(s))
        + item(control)
    )


def p2tr_keypath_witness():
    return compact_size(1) + item(SCHNORR_SIG)


def input_weight(witness):
    return 4 * input_base() + witness


def tx_weight(witnesses, n_out=2, base_extra=0):
    """Weight of a transaction with the given input witnesses and n_out P2MR outputs."""
    n_in = len(witnesses)
    base = (
        TX_VERSION
        + compact_size(n_in)
        + n_in * input_base()
        + base_extra
        + compact_size(n_out)
        + n_out * output_bytes()
        + TX_LOCKTIME
    )
    wit = sum(witnesses)
    return 4 * base + (SEGWIT_MARKER_FLAG + wit if wit else 0)


def vbytes(weight):
    return weight / 4


def per_block(weight):
    """How many fit in one block, ignoring header and coinbase (under 0.1% of a block)."""
    return MAX_BLOCK_WEIGHT // weight


# ---------------------------------------------------------------- tables
def spend_rows():
    """1-input, 2-output spends: the everyday payment shape."""
    base_w = tx_weight([p2tr_keypath_witness()])
    base_tx = per_block(base_w)
    rows = [("P2TR key path, Schnorr (today)", p2tr_keypath_witness(), base_w, base_tx, None)]
    for s in SCHEMES:
        w = p2mr_witness(s)
        tw = tx_weight([w])
        rows.append((f"P2MR leaf, {s.name}", w, tw, per_block(tw), s))
    return rows, base_tx


def fmt_int(n):
    return f"{n:,}"


def table_spends():
    rows, base_tx = spend_rows()
    out = [
        "| Spend (1 input, 2 P2MR outputs) | Witness (B) | Tx weight (WU) | Tx size (vB) | Tx per block | Fewer than today |",
        "|---|---|---|---|---|---|",
    ]
    for name, wit, tw, tpb, _ in rows:
        out.append(
            f"| {name} | {fmt_int(wit)} | {fmt_int(tw)} | {vbytes(tw):,.2f} | {fmt_int(tpb)} | ×{base_tx / tpb:.1f} |"
        )
    return "\n".join(out)


def table_depth():
    """What a deeper P2MR tree costs: 32 bytes per level, 2 more at depth 8+ (CompactSize)."""
    s = BY_KEY["schnorr"]
    out = [
        "| Merkle depth m | Leaves | Control block (B) | Schnorr-leaf witness (B) | Extra vs depth 0 (B) |",
        "|---|---|---|---|---|",
    ]
    w0 = p2mr_witness(s, 0)
    for m in (0, 1, 2, 3, 4, 7, 8, 10, 16):
        w = p2mr_witness(s, m)
        out.append(f"| {m} | {fmt_int(2**m)} | {1 + 32 * m} | {w} | {w - w0} |")
    return "\n".join(out)


def table_cpu():
    """Signature-verification time for a block full of one kind of spend, one core."""
    rows, _ = spend_rows()
    out = [
        "| Block full of | Signatures per block | Verify (µs, one core) | Verify time per block (s, one core) |",
        "|---|---|---|---|",
    ]
    for name, _, _, tpb, s in rows[1:]:
        if s is None or s.verify_us is None:
            continue
        out.append(f"| {s.name} spends | {fmt_int(tpb)} | {s.verify_us} | {tpb * s.verify_us / 1e6:.3f} |")
    worst = worst_case_sigops()
    sch = BY_KEY["schnorr"]
    out.append(
        f"| Schnorr, worst case the BIP 342 budget allows | {fmt_int(worst)} | {sch.verify_us} | {worst * sch.verify_us / 1e6:.3f} |"
    )
    return "\n".join(out)


def worst_case_sigops():
    """BIP 342: one signature check per 50 witness WU. The block-wide bound is 4e6/50."""
    return MAX_BLOCK_WEIGHT // SIGOP_COST


# Legacy input shapes for migration: (name, scriptSig bytes, witness bytes).
LEGACY_INPUTS = [
    ("P2TR key path", 0, p2tr_keypath_witness()),
    ("P2WPKH", 0, compact_size(2) + item(DER_SIG_WITH_SIGHASH) + item(COMPRESSED_PUBKEY)),
    ("P2PK", push_opcode(DER_SIG_WITH_SIGHASH) + DER_SIG_WITH_SIGHASH, 0),
    (
        "P2PKH",
        push_opcode(DER_SIG_WITH_SIGHASH) + DER_SIG_WITH_SIGHASH + push_opcode(COMPRESSED_PUBKEY) + COMPRESSED_PUBKEY,
        0,
    ),
]

# ByKaranteli, block 978,828: about 162 million unspent outputs (secondary source).
UTXO_COUNT = 162_000_000
SHARES = (1.0, 0.25, 0.10)
# BIP 361: Phase A starts 160,000 blocks after activation.
BIP361_PHASE_A_BLOCKS = 160_000


def legacy_input_weight(script_sig, witness):
    return 4 * (OUTPOINT + compact_size(script_sig) + script_sig + SEQUENCE) + witness


def migration_weight_alone(script_sig, witness):
    """One legacy input moved to one P2MR output in its own transaction."""
    base = (
        TX_VERSION
        + compact_size(1)
        + OUTPOINT
        + compact_size(script_sig)
        + script_sig
        + SEQUENCE
        + compact_size(1)
        + output_bytes()
        + TX_LOCKTIME
    )
    return 4 * base + (SEGWIT_MARKER_FLAG + witness if witness else 0)


def migration_days(weight_per_utxo, share, n=UTXO_COUNT):
    blocks = n * weight_per_utxo / (MAX_BLOCK_WEIGHT * share)
    return blocks / BLOCKS_PER_DAY


def table_migration():
    head = " | ".join(f"Days at {int(s * 100)}% of blocks" for s in SHARES)
    out = [
        f"| Every UTXO is a… | Move | Weight per UTXO (WU) | {head} |",
        "|---|---|---|" + "---|" * len(SHARES),
    ]
    for name, ss, wit in LEGACY_INPUTS:
        for move, w in (
            ("batched (input only)", legacy_input_weight(ss, wit)),
            ("alone (1 in, 1 out)", migration_weight_alone(ss, wit)),
        ):
            days = " | ".join(f"{migration_days(w, s):,.0f}" for s in SHARES)
            out.append(f"| {name} | {move} | {w} | {days} |")
    return "\n".join(out)


def table_multisig():
    """k-of-n inside one P2MR leaf with OP_CHECKSIGADD-style checks: no aggregation."""
    out = [
        "| Scheme | 2-of-3 leaf witness (B) | 2-of-3 input (vB) | 1-of-1 input (vB) |",
        "|---|---|---|---|",
    ]
    for key in ("schnorr", "fndsa512", "mldsa44", "slh128s"):
        s = BY_KEY[key]
        script = 3 * (push_opcode(s.pk) + s.pk + 1) + 2  # pk CHECKSIG, pk CHECKSIGADD x2, OP_2 OP_NUMEQUAL
        sigs = 2 * item(s.sig) + item(0)  # one empty signature for the absent key
        wit = compact_size(5) + sigs + item(script) + item(1)
        out.append(
            f"| {s.name} | {fmt_int(wit)} | {vbytes(input_weight(wit)):,.2f} | {vbytes(input_weight(p2mr_witness(s))):,.2f} |"
        )
    return "\n".join(out)


TABLES = {
    "spends": table_spends,
    "depth": table_depth,
    "cpu": table_cpu,
    "migration": table_migration,
    "multisig": table_multisig,
}


def figures():
    """Key figures quoted in the paper's prose, keyed by name."""
    rows, base_tx = spend_rows()
    by = {r[4].key: r for r in rows[1:]}
    f = {}
    f["p2tr_keypath_input_vb"] = f"{vbytes(input_weight(p2tr_keypath_witness())):.1f}"
    f["p2mr_schnorr_witness"] = str(p2mr_witness(BY_KEY["schnorr"]))
    f["today_tx_per_block"] = fmt_int(base_tx)
    for k in ("mldsa44", "slh128s", "slh128f", "fndsa512", "wots16"):
        f[f"{k}_tx_per_block"] = fmt_int(by[k][3])
        f[f"{k}_ratio"] = f"{base_tx / by[k][3]:.1f}"
    f["slh128s_input_vb"] = f"{vbytes(input_weight(p2mr_witness(BY_KEY['slh128s']))):,.0f}"
    f["worst_sigops"] = fmt_int(worst_case_sigops())
    f["worst_cpu_s"] = f"{worst_case_sigops() * BY_KEY['schnorr'].verify_us / 1e6:.2f}"
    f["slh128s_cpu_s"] = f"{by['slh128s'][3] * BY_KEY['slh128s'].verify_us / 1e6:.2f}"
    f["utxo_count_m"] = f"{UTXO_COUNT // 1_000_000}"
    w_best = legacy_input_weight(0, p2tr_keypath_witness())
    pkh = LEGACY_INPUTS[3]
    w_worst = migration_weight_alone(pkh[1], pkh[2])
    f["migrate_best_days"] = f"{migration_days(w_best, 1.0):,.0f}"
    f["migrate_worst_days"] = f"{migration_days(w_worst, 1.0):,.0f}"
    f["migrate_best_days_25"] = f"{migration_days(w_best, 0.25):,.0f}"
    f["migrate_worst_days_25"] = f"{migration_days(w_worst, 0.25):,.0f}"
    f["migrate_worst_years_10"] = f"{migration_days(w_worst, 0.10) / 365.25:.1f}"
    f["bip361_phase_a_days"] = f"{BIP361_PHASE_A_BLOCKS / BLOCKS_PER_DAY:,.0f}"
    f["fee_tree_depth3_bytes"] = str(p2mr_witness(BY_KEY["slh128s"], 3) - p2mr_witness(BY_KEY["slh128s"], 0))
    return f


def render_all():
    parts = ["# Block-space model output", "", "Generated by `python3 model/blockspace.py`. Do not edit by hand.", ""]
    for name, fn in TABLES.items():
        parts += [f"## {name}", "", fn(), ""]
    parts += ["## figures", "", "| Figure | Value |", "|---|---|"]
    parts += [f"| {k} | {v} |" for k, v in figures().items()]
    return "\n".join(parts) + "\n"


def main(argv):
    if argv[1:] == ["--figures"]:
        for k, v in figures().items():
            print(f"{k} = {v}")
        return 0
    if len(argv) > 1:
        print("usage: blockspace.py [--figures]", file=sys.stderr)
        return 2
    sys.stdout.write(render_all())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
