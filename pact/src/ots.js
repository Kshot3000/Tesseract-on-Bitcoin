// OpenTimestamps proofs: read, write, merge, and follow them to a Bitcoin block.
import { sha256 } from '@noble/hashes/sha2.js';
import { Reader, concat, equal, fromHex, toHex } from './bytes.js';

const MAGIC = fromHex('004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294');
const BITCOIN = '0588960d73d71901', PENDING = '83dfe30d2ef90c8e';
const SHA256 = 0x08, APPEND = 0xf0, PREPEND = 0xf1;
const UNARY = new Set([0x02, 0x03, 0x08, 0x67]);

/* A proof is a tree. Each node stands for a message and has attestations
   ({tag, payload}) and steps ({op, data, to}) that lead to other messages. */
export const node = () => ({ marks: [], steps: [] });

function readNode(r, depth = 0) {
  if (depth > 512) throw new Error('proof too deep');
  const out = node();
  const item = (tag) => {
    if (tag === 0) {
      out.marks.push({ tag: toHex(r.take(8)), payload: r.take(r.varint()) });
    } else if (tag === APPEND || tag === PREPEND) {
      const data = r.take(r.varint());
      out.steps.push({ op: tag, data, to: readNode(r, depth + 1) });
    } else if (UNARY.has(tag)) {
      out.steps.push({ op: tag, data: null, to: readNode(r, depth + 1) });
    } else throw new Error('unknown step in the proof');
  };
  let tag = r.byte();
  for (; tag === 0xff; tag = r.byte()) item(r.byte());
  item(tag);
  return out;
}

const varint = (n) => { const out = []; for (; n > 127; n = Math.floor(n / 128)) out.push((n % 128) | 128); return [...out, n]; };
const stepBytes = ({ op, data }) => (data ? concat([op], varint(data.length), data) : Uint8Array.of(op));

function writeNode(n) {
  const items = [...n.marks.map((m) => concat([0], fromHex(m.tag), varint(m.payload.length), m.payload)),
    ...n.steps.map((s) => concat(stepBytes(s), writeNode(s.to)))];
  return concat(...items.flatMap((x, i) => (i < items.length - 1 ? [[0xff], x] : [x])));
}

export function readFile(bytes) {
  const r = new Reader(bytes);
  if (!equal(r.take(MAGIC.length), MAGIC)) throw new Error('This is not an OpenTimestamps proof.');
  if (r.varint() !== 1 || r.byte() !== SHA256) throw new Error('This proof is in a version or hash that this page does not know.');
  const digest = r.take(32), tree = readNode(r);
  if (!r.done) throw new Error('This proof has extra data at the end.');
  return { digest, tree };
}
export const writeFile = (digest, tree) => concat(MAGIC, [1, SHA256], digest, writeNode(tree));

/** What a calendar answers: a tree without a header. */
export function readAnswer(bytes) {
  const r = new Reader(bytes), tree = readNode(r);
  if (!r.done) throw new Error('unexpected answer');
  return tree;
}

/** Put what is new in b into a. */
export function merge(a, b) {
  for (const m of b.marks) if (!a.marks.some((x) => x.tag === m.tag && equal(x.payload, m.payload))) a.marks.push(m);
  for (const s of b.steps) {
    const same = a.steps.find((x) => equal(stepBytes(x), stepBytes(s)));
    if (same) merge(same.to, s.to); else a.steps.push(s);
  }
  return a;
}

function apply(step, message) {
  if (!message) return null;
  if (step.op === SHA256) return sha256(message);
  if (step.op === APPEND) return concat(message, step.data);
  if (step.op === PREPEND) return concat(step.data, message);
  return null; // another hash: nothing the rescue rule would accept
}

function* walk(tree, message, path = []) {
  for (const mark of tree.marks) yield { tree, mark, message, path };
  for (const s of tree.steps) yield* walk(s.to, apply(s, message), [...path, s]);
}

/** Every Bitcoin block the proof leads to, oldest first. */
export function blocks(digest, tree) {
  const out = [];
  for (const { mark, message, path } of walk(tree, digest)) {
    if (mark.tag !== BITCOIN || !message || message.length !== 32) continue;
    out.push({ height: new Reader(mark.payload).varint(), root: message, path: concat(...path.map(stepBytes)) });
  }
  return out.sort((a, b) => a.height - b.height);
}

/** Calendars that have promised to put a message into a block, but had not yet. */
export function pending(digest, tree) {
  const out = [];
  for (const { tree: at, mark, message } of walk(tree, digest)) {
    if (mark.tag !== PENDING || !message) continue;
    const r = new Reader(mark.payload);
    out.push({ at, message, uri: new TextDecoder().decode(r.take(r.varint())) });
  }
  return out;
}

export const POOLS = ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org', 'https://a.pool.eternitywall.com', 'https://ots.btc.catallaxy.com'];
// The calendars the official client trusts to name themselves in a proof.
const KNOWN = /^https:\/\/([a-z0-9-]+\.)+(calendar\.opentimestamps\.org|calendar\.eternitywall\.com|calendar\.catallaxy\.com)$|^https:\/\/ots\.btc\.catallaxy\.com$/;

async function ask(url, body) {
  const options = { signal: AbortSignal.timeout(20000), referrerPolicy: 'no-referrer', credentials: 'omit', redirect: 'error', cache: 'no-store' };
  if (body) Object.assign(options, { method: 'POST', body: new Blob([body]) });
  const r = await fetch(url, options);
  if (!r.ok) throw new Error(String(r.status));
  const b = new Uint8Array(await r.arrayBuffer());
  if (b.length > 10000) throw new Error('answer too long');
  return readAnswer(b);
}

/** Send one hash to the calendars. Returns the proof so far, and who answered. */
export async function stamp(digest) {
  const answers = await Promise.allSettled(POOLS.map((url) => ask(`${url}/digest`, digest)));
  const good = answers.filter((a) => a.status === 'fulfilled').map((a) => a.value);
  if (!good.length) return null;
  return { ots: writeFile(digest, good.reduce(merge, node())), calendars: good.length };
}

/** Ask the calendars for what was still pending. Returns the fuller proof. */
export async function upgrade(bytes) {
  const { digest, tree } = readFile(bytes);
  const open = pending(digest, tree).filter((p) => KNOWN.test(p.uri));
  const answers = await Promise.allSettled(open.map((p) => ask(`${p.uri}/timestamp/${toHex(p.message)}`)));
  let reached = 0;
  answers.forEach((a, i) => {
    if (a.status === 'fulfilled') { merge(open[i].at, a.value); reached++; }
    else if (a.reason?.message === '404') reached++; // the calendar answered: not in a block yet
  });
  return { ots: writeFile(digest, tree), reached, asked: open.length };
}
