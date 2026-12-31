// The page in a real browser, with stand-in calendars. Needs Playwright, so it is not part of CI:
//   node test/page.mjs [folder for screenshots]
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ascii, compact, concat, toBase64, toHex } from '../src/bytes.js';
import * as ots from '../src/ots.js';
import * as pact from '../src/pact.js';

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT ?? 'playwright');
const shots = process.argv[2], root = new URL('../', import.meta.url);
const KEY = sha256(ascii('page test')), pub = secp256k1.getPublicKey(KEY, false);

function signmessage(text) {
  const b = ascii(text), h = sha256(sha256(concat(ascii('\x18Bitcoin Signed Message:\n'), compact(b.length), b)));
  const s = secp256k1.sign(h, KEY, { prehash: false, format: 'recovered' });
  return toBase64(concat([27 + s[0]], s.slice(1)));
}
const browser = await chromium.launch();
const uri = 'https://alice.btc.calendar.opentimestamps.org';
const errors = [], posts = [], other = [];
let up = false, mined = false;
const tail = ots.node(); // from the calendar's promise to a block
tail.steps.push({ op: 0xf0, data: Uint8Array.of(1, 2, 3), to: { marks: [], steps: [{ op: 0x08, data: null, to: { marks: [{ tag: '0588960d73d71901', payload: Uint8Array.of(0xc0, 0xd5, 0x37) }], steps: [] } }] } });
const body = (n) => Buffer.from(ots.writeFile(new Uint8Array(32), n).slice(65));

async function open(options) {
  const context = await browser.newContext({ viewport: { width: 1100, height: 900 }, acceptDownloads: true, ...options });
  await context.route('**/*', (r) => {
    const url = r.request().url(), cors = { 'access-control-allow-origin': '*' };
    if (url.startsWith('file:') || url.startsWith('blob:') || url.startsWith('data:')) return r.continue();
    if (url.endsWith('/digest')) {
      posts.push(r.request().postDataBuffer().toString('hex'));
      if (!up) return r.abort();
      return r.fulfill({ headers: cors, body: body({ marks: [], steps: [{ op: 0x08, data: null, to: { marks: [{ tag: '83dfe30d2ef90c8e', payload: concat([uri.length], ascii(uri)) }], steps: [] } }] }) });
    }
    if (url.startsWith(`${uri}/timestamp/`)) return mined ? r.fulfill({ headers: cors, body: body(tail) }) : r.fulfill({ status: 404, body: 'Pending' }) /* the live servers leave out the CORS header here */;
    other.push(url);
    return r.abort();
  });
  const page = await context.newPage();
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error' && !/ERR_FAILED|404/.test(m.text())) errors.push(m.text()); });
  await page.goto(new URL('index.html', root).href);
  return page;
}
const shot = (page, name) => shots && page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
const until = (page, id, words) => page.waitForFunction(([i, w]) => document.getElementById(i).textContent.includes(w), [id, words], { timeout: 5000 });
const text = (page, id) => page.locator(`#${id}`).innerText();

const page = await open();
await shot(page, 'empty');
await page.fill('#address', 'abandon '.repeat(11) + 'about');
assert.equal(await page.inputValue('#address'), '');
assert.match(await text(page, 'address-say'), /cleared/);
await page.fill('#address', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb');
assert.match(await text(page, 'address-say'), /not a Bitcoin address/);
await page.fill('#address', toHex(pub));
assert.match(await text(page, 'address-say'), /1… address: 1/);
const message = await text(page, 'message');
await page.fill('#signature', 'nonsense');
assert.match(await text(page, 'signature-say'), /not a signature/);
await page.fill('#signature', signmessage(`${message} `));
assert.match(await text(page, 'signature-say'), /does not fit/);
assert.ok(await page.isDisabled('#stamp'));
await page.fill('#signature', signmessage(message));
assert.match(await text(page, 'signature-say'), /Valid/);
await page.click('#stamp');                                            // no server answers
await page.waitForSelector('#by-hand:not([hidden])');
up = true;
const [first] = await Promise.all([page.waitForEvent('download'), page.click('#stamp')]);
await page.waitForSelector('#s4.done');
const file = JSON.parse(readFileSync(await first.path(), 'utf8'));
assert.equal(first.suggestedFilename(), `pact-${file.commitment.slice(0, 8)}.json`);
assert.deepEqual(new Set(posts), new Set([file.commitment]));
await shot(page, 'made');

await page.click('#tab-open');
const load = (f) => page.setInputFiles('#file', { name: 'pact.json', mimeType: 'application/json', buffer: Buffer.from(typeof f === 'string' ? f : JSON.stringify(f)) });
await load('{}');
await until(page, 'open-say', 'not a recovery file');
await load(file);
await until(page, 'facts', 'Waiting for a Bitcoin block');
await page.click('#finish');
await until(page, 'finish-say', 'Not in a block yet');
mined = true;
const [second] = await Promise.all([page.waitForEvent('download'), page.click('#finish')]);
const finished = JSON.parse(readFileSync(await second.path(), 'utf8'));
await page.waitForSelector('#node-check:not([hidden])');
assert.match(await text(page, 'facts'), /block 912,064/);
await page.click('#node-check summary');
await shot(page, 'finished');
const o = pact.open(JSON.stringify(finished));
assert.ok(o.signed && o.blocks.length === 1);

// The rescue tool reads what the page wrote.
const py = 'import json,sys; sys.path.insert(0,"fork"); import pact; salt,a=pact.open_recovery(json.load(sys.stdin)); print(salt.hex(), a.hex())';
const [salt, annex] = execFileSync('python3', ['-c', py], { cwd: new URL('..', root), input: JSON.stringify(finished) }).toString().split(/\s+/);
assert.equal(salt, finished.salt);
assert.ok(annex.startsWith('505041435401') && annex.includes(finished.proof) && annex.endsWith(toHex(o.blocks[0].path)));

for (const [name, options] of [['phone', { viewport: { width: 360, height: 740 } }], ['dark', { colorScheme: 'dark' }]]) {
  const p = await open(options);
  await p.fill('#address', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${name}: sideways scroll`);
  await shot(p, name);
}
assert.deepEqual(errors, []);
assert.deepEqual(other, []);
await browser.close();
console.log('page: all good');
