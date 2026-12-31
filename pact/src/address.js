// Addresses and output scripts. Only what a PACT can be made for.
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { equal, fromHex, concat } from './bytes.js';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

export const hash160 = (b) => ripemd160(sha256(b));

export function base58check(text) {
  let n = 0n;
  for (const ch of text) {
    const v = B58.indexOf(ch);
    if (v < 0) return null;
    n = n * 58n + BigInt(v);
  }
  const out = [];
  for (; n; n >>= 8n) out.unshift(Number(n & 255n));
  for (const ch of text) { if (ch !== '1') break; out.unshift(0); }
  const raw = Uint8Array.from(out);
  if (raw.length < 5) return null;
  const body = raw.slice(0, -4);
  return equal(sha256(sha256(body)).slice(0, 4), raw.slice(-4)) ? body : null;
}

function polymod(values) {
  let c = 1;
  for (const v of values) {
    const top = c >>> 25;
    c = ((c & 0x1ffffff) << 5) ^ v;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((top >> i) & 1) c ^= g; });
  }
  return c >>> 0;
}

export function segwit(text) {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) return null;
  const s = text.toLowerCase(), cut = s.lastIndexOf('1');
  if (cut < 1 || s.length - cut < 8 || s.length > 90) return null;
  const hrp = s.slice(0, cut), data = [...s.slice(cut + 1)].map((ch) => B32.indexOf(ch));
  if (data.includes(-1)) return null;
  const expand = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat(0, [...hrp].map((c) => c.charCodeAt(0) & 31));
  const version = data[0];
  if (polymod(expand.concat(data)) !== (version ? 0x2bc830a3 : 1)) return null;
  const program = [];
  let acc = 0, bits = 0;
  for (const v of data.slice(1, -6)) {
    acc = ((acc << 5) | v) & 0xfff;
    bits += 5;
    if (bits >= 8) { bits -= 8; program.push((acc >> bits) & 255); }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) || version > 16 || program.length < 2 || program.length > 40) return null;
  return { hrp, version, program: Uint8Array.from(program) };
}

/** What someone typed: an address, or a public key for the oldest coins.
 *  Returns { script, network, type } or { error }. */
export function readAddress(input) {
  const text = input.trim();
  if (!text) return { error: 'Enter an address.' };
  if (/^(0[23][0-9a-f]{64}|04[0-9a-f]{128})$/i.test(text)) {
    const key = fromHex(text);
    return { script: concat([key.length], key, [0xac]), network: 'bitcoin-mainnet', type: 'P2PK' };
  }
  const sw = segwit(text);
  if (sw) {
    const network = { bc: 'bitcoin-mainnet', tb: 'bitcoin-testnet' }[sw.hrp];
    if (!network) return { error: 'This address is for a network that this page does not know.' };
    const { version, program } = sw, script = concat([version ? 0x50 + version : 0, program.length], program);
    if (version === 0 && program.length === 20) return { script, network, type: 'P2WPKH' };
    if (version === 0 && program.length === 32) return { script, network, type: 'P2WSH' };
    if (version === 1 && program.length === 32) return { script, network, type: 'P2TR' };
    return { error: 'This kind of address is newer than this page.' };
  }
  const raw = base58check(text);
  if (raw?.length === 21) {
    const known = { 0: ['mainnet', 'P2PKH'], 5: ['mainnet', 'P2SH'], 111: ['testnet', 'P2PKH'], 196: ['testnet', 'P2SH'] }[raw[0]];
    if (known) {
      const hash = raw.slice(1);
      const script = known[1] === 'P2PKH' ? concat([0x76, 0xa9, 20], hash, [0x88, 0xac]) : concat([0xa9, 20], hash, [0x87]);
      return { script, network: `bitcoin-${known[0]}`, type: known[1] };
    }
  }
  return { error: 'That is not a Bitcoin address. Check for a missing or changed character.' };
}

/** Things nobody should ever paste into a web page. */
export function looksSecret(text) {
  const t = text.trim();
  if (/\b[xyztuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{20,}/.test(t)) return true;
  if (/^[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(t)) { const b = base58check(t); if (b && (b[0] === 0x80 || b[0] === 0xef)) return true; }
  const words = t.split(/\s+/);
  return words.length >= 12 && words.length <= 24 && words.every((w) => /^[a-z]{3,8}$/i.test(w));
}

/** The 1… address of a public key. Wallets sign for the oldest coins with that one. */
export function legacyAddress(key) {
  const body = concat([0], hash160(key)), raw = concat(body, sha256(sha256(body)).slice(0, 4));
  let n = raw.reduce((a, x) => a * 256n + BigInt(x), 0n), out = '';
  for (; n; n /= 58n) out = B58[Number(n % 58n)] + out;
  for (const x of raw) { if (x) break; out = `1${out}`; }
  return out;
}
