// Checks a wallet's signature over a PACT message: signmessage (BIP 137) and BIP 322.
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hash160 } from './address.js';
import { Reader, ascii, compact, concat, equal, fromBase64, le } from './bytes.js';

export const KINDS = ['signmessage', 'bip322-simple', 'bip322-full'];
const H = sha256, H2 = (b) => sha256(sha256(b));
const tagged = (name, b) => { const t = H(ascii(name)); return H(concat(t, t, b)); };
const push = (b) => concat([b.length], b);
const OP_RETURN = concat(le(0, 8), [1, 0x6a]);

/** Every single-key script of a public key, except Taproot. The node has the same list. */
function scriptsOf(point) {
  const small = point.toBytes(true), big = point.toBytes(false), segwit = concat([0, 20], hash160(small));
  return [...[small, big].flatMap((k) => [concat(push(k), [0xac]), concat([0x76, 0xa9, 20], hash160(k), [0x88, 0xac])]),
    segwit, concat([0xa9, 20], hash160(segwit), [0x87])];
}

function checkSignMessage(script, message, proof) {
  if (proof.length !== 65 || proof[0] < 27 || proof[0] > 42) return false;
  const text = ascii(message), hash = H2(concat(ascii('\x18Bitcoin Signed Message:\n'), compact(text.length), text));
  try {
    const sig = secp256k1.Signature.fromBytes(proof.slice(1), 'compact').addRecoveryBit((proof[0] - 27) % 4);
    return scriptsOf(sig.recoverPublicKey(hash)).some((s) => equal(s, script));
  } catch { return false; }
}

function toSpend(script, message) {
  const sig = concat([0], push(tagged('BIP0322-signed-message', ascii(message))));
  return H2(concat(le(0), [1], new Uint8Array(32), [255, 255, 255, 255], compact(sig.length), sig, le(0), [1], le(0, 8), compact(script.length), script, le(0)));
}

function readStack(r) {
  const n = r.compact();
  if (n > 100) throw new Error('too many items');
  return Array.from({ length: n }, () => r.bytes());
}

function readFull(bytes) {
  const r = new Reader(bytes), version = r.le(4);
  const segwit = bytes[4] === 0;
  if (segwit && (r.byte() !== 0 || r.byte() !== 1)) throw new Error('bad marker');
  if (r.compact() !== 1) throw new Error('more than one input');
  const txid = r.take(32), index = r.le(4), scriptSig = r.bytes(), sequence = r.le(4);
  if (r.compact() !== 1) throw new Error('more than one output');
  const out = concat(r.take(8), [r.compact()], r.take(1));
  const witness = segwit ? readStack(r) : [], locktime = r.le(4);
  if (!r.done || !equal(out, OP_RETURN) || index !== 0 || (version !== 0 && version !== 2)) throw new Error('not a to_sign transaction');
  return { version, txid, scriptSig, sequence, witness, locktime };
}

function pushes(script) {
  const r = new Reader(script), out = [];
  while (!r.done) { const n = r.byte(); if (n < 1 || n > 75) throw new Error('not a plain push'); out.push(r.take(n)); }
  return out;
}

const isP2WPKH = (s) => s.length === 22 && s[0] === 0 && s[1] === 20;

function checkEcdsa(sig, key, hash) {
  if (sig.at(-1) !== 1) return false; // SIGHASH_ALL
  return secp256k1.verify(sig.slice(0, -1), hash, key, { prehash: false, format: 'der', lowS: true });
}

function checkBip322(script, message, tx) {
  const spend = toSpend(script, message);
  if (tx.txid && !equal(tx.txid, spend)) return false;
  const head = le(tx.version), outpoint = concat(spend, le(0)), sequence = le(tx.sequence), tail = le(tx.locktime);
  const legacy = () => H2(concat(head, [1], outpoint, compact(script.length), script, sequence, [1], OP_RETURN, tail, le(1)));
  const keyHash = (program) => {
    const [sig, key, ...rest] = tx.witness;
    if (rest.length || !key || !equal(hash160(key), program)) return false;
    const code = concat([0x76, 0xa9, 20], program, [0x88, 0xac]);
    return checkEcdsa(sig, key, H2(concat(head, H2(outpoint), H2(sequence), outpoint, compact(code.length), code, le(0, 8), sequence, H2(OP_RETURN), tail, le(1))));
  };
  if (isP2WPKH(script)) return !tx.scriptSig.length && keyHash(script.slice(2));
  if (script.length === 34 && script[0] === 0x51) { // Taproot, key path
    if (tx.scriptSig.length || tx.witness.length !== 1) return false;
    const [sig] = tx.witness, type = sig.length === 65 ? sig[64] : 0;
    if (sig.length !== 64 && !(sig.length === 65 && type === 1)) return false;
    const m = concat([0, type], head, tail, H(outpoint), H(le(0, 8)), H(concat(compact(script.length), script)), H(sequence), H(OP_RETURN), [0], le(0));
    return schnorr.verify(sig.slice(0, 64), tagged('TapSighash', m), script.slice(2));
  }
  if (script[0] === 0xa9) { // P2SH, only around P2WPKH
    const [redeem, ...rest] = pushes(tx.scriptSig);
    return !rest.length && !!redeem && isP2WPKH(redeem) && equal(hash160(redeem), script.slice(2, 22)) && keyHash(redeem.slice(2));
  }
  if (tx.witness.length) return false;
  if (script[0] === 0x76) { // P2PKH
    const [sig, key, ...rest] = pushes(tx.scriptSig);
    return !rest.length && !!key && equal(hash160(key), script.slice(3, 23)) && checkEcdsa(sig, key, legacy());
  }
  if (script.at(-1) === 0xac && script.length === script[0] + 2) { // P2PK
    const [sig, ...rest] = pushes(tx.scriptSig);
    return !rest.length && !!sig && checkEcdsa(sig, script.slice(1, -1), legacy());
  }
  return false;
}

export function check(script, message, kind, proof) {
  try {
    if (kind === 0) return checkSignMessage(script, message, proof);
    if (kind === 2) return checkBip322(script, message, readFull(proof));
    const r = new Reader(proof), witness = readStack(r);
    return r.done && checkBip322(script, message, { version: 0, scriptSig: new Uint8Array(), sequence: 0, witness, locktime: 0 });
  } catch { return false; }
}

/** A signature as wallets show it. Finds out which kind it is by checking it. */
export function readSignature(script, message, text) {
  let t = text.trim();
  const armored = t.match(/-----BEGIN BITCOIN SIGNATURE-----([\s\S]*?)-----END BITCOIN SIGNATURE-----/) ?? t.match(/-----BEGIN SIGNATURE-----([\s\S]*?)-----END/);
  if (armored) t = armored[1].trim().split(/\s*\n\s*/).filter((x) => !/^(address|version|comment):/i.test(x)).slice(-1)[0] ?? '';
  const prefix = /^(smp|ful)/.exec(t)?.[1];
  const tries = [];
  if (prefix) tries.push([prefix === 'smp' ? 1 : 2, fromBase64(t.slice(3))]);
  const whole = fromBase64(t);
  tries.push([0, whole], [1, whole], [2, whole]);
  if (tries.every(([, b]) => !b || b.length < 64)) return { error: 'format' };
  for (const [kind, proof] of tries) if (proof && check(script, message, kind, proof)) return { kind, proof };
  return { error: 'mismatch' };
}
