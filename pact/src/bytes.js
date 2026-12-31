export const concat = (...parts) => {
  const all = parts.map((p) => (p instanceof Uint8Array ? p : Uint8Array.from(p)));
  const out = new Uint8Array(all.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of all) { out.set(p, at); at += p.length; }
  return out;
};
export const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const fromHex = (s) => {
  if (typeof s !== 'string' || !/^([0-9a-f]{2})*$/i.test(s)) throw new Error('not hex');
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
export const ascii = (s) => new TextEncoder().encode(s);
export const toBase64 = (b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));
export const fromBase64 = (s) => {
  const t = s.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(t) || t.length % 4) return null;
  try { return Uint8Array.from(atob(t), (c) => c.charCodeAt(0)); } catch { return null; }
};
export const le = (n, size = 4) => Uint8Array.from({ length: size }, (_, i) => Number((BigInt(n) >> BigInt(8 * i)) & 255n));
export const compact = (n) => (n < 253 ? Uint8Array.of(n) : n <= 0xffff ? concat([0xfd], le(n, 2)) : concat([0xfe], le(n, 4)));

/** Reads bytes in order and throws when they run out. */
export class Reader {
  constructor(bytes) { this.b = bytes; this.i = 0; }
  get done() { return this.i === this.b.length; }
  take(n) {
    if (this.i + n > this.b.length) throw new Error('cut short');
    this.i += n;
    return this.b.slice(this.i - n, this.i);
  }
  byte() { return this.take(1)[0]; }
  le(size) { return this.take(size).reduceRight((n, x) => n * 256 + x, 0); }
  compact() { const n = this.byte(); return n < 253 ? n : this.le({ 253: 2, 254: 4, 255: 8 }[n]); }
  bytes() { return this.take(this.compact()); }
  varint() {
    let n = 0, scale = 1;
    for (;;) {
      const x = this.byte();
      n += (x & 127) * scale;
      if (x < 128) return n;
      scale *= 128;
      if (scale > 2 ** 42) throw new Error('number too large');
    }
  }
}
