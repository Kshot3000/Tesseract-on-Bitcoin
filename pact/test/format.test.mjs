// The page against the same vectors as the node (pact_tests.cpp) and the Python tools (tests/test_pact.py).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { looksSecret, readAddress } from '../src/address.js';
import { concat, equal, fromBase64, fromHex, toBase64, toHex } from '../src/bytes.js';
import * as ots from '../src/ots.js';
import * as pact from '../src/pact.js';
import { check, readSignature } from '../src/proof.js';

const load = (p) => JSON.parse(readFileSync(new URL(`../../tests/vectors/${p}`, import.meta.url)));
const openings = load('pact/openings.json');
const bip322 = load('bip322/vectors.json');
const canCheck = (v) => !v.name.includes('P2WSH'); // the page has no script interpreter

test('PACT/v1 draft, vector v01', () => {
  const script = fromHex('76a91489abcdef0123456789abcdef0123456789abcdef88ac'), salt = new Uint8Array(32);
  const proof = fromHex(`30450221${'ab'.repeat(32)}0220${'cd'.repeat(32)}`);
  assert.equal(toHex(sha256(new TextEncoder().encode(pact.message('bitcoin-mainnet', script, salt)))), '495d415ecc060300caff985efe7cd749bb4d62aaec2c257b0d4037414e5591c7');
  assert.equal(toHex(pact.commitment(salt, proof)), '4dbeaa0941c1f09cf8e9296d3da58c2c4d643211ba8d7855453d979783959d93');
});

for (const v of openings) {
  test(`opening: ${v.name}`, () => {
    const script = fromHex(v.scriptPubKey), salt = fromHex(v.salt), proof = fromHex(v.proof);
    assert.equal(pact.message('bitcoin-mainnet', script, salt), v.message);
    const file = fromBase64(v.recovery.ots);
    assert.deepEqual(pact.recovery({ network: 'bitcoin-mainnet', script, salt, kind: v.kind, proof, file }), v.recovery);
    const o = pact.open(JSON.stringify(v.recovery));
    assert.equal(o.signed, canCheck(v));
    assert.deepEqual(o.blocks.map((b) => [b.height, toHex(b.root), toHex(b.path)]), [[v.height, v.merkleRoot, v.path]]);
    if (!canCheck(v)) return;
    assert.deepEqual(readSignature(script, v.message, toBase64(proof)), { kind: v.kind, proof });
    assert.deepEqual(readSignature(script, `${v.message} `, toBase64(proof)), { error: 'mismatch' });
    for (let i = 0; i < proof.length; i++) {
      const bad = proof.slice();
      bad[i] ^= 1;
      // BIP 137's first byte also names an address type, which the script says already.
      if (!(v.kind === 0 && i === 0)) assert.equal(check(script, v.message, v.kind, bad), false, `byte ${i}`);
    }
  });
}

test('BIP 322 vectors: nothing invalid passes, and every single-key signature does', () => {
  let good = 0;
  for (const v of bip322.valid) {
    const { script, type } = readAddress(v.address);
    const ok = !readSignature(script, v.message, v.signature).error;
    const single = /^(p2wpkh|p2tr|p2pkh|p2sh-p2wpkh)$/.test(v.name);
    if (single) { assert.ok(ok, `${v.name} ${type}`); good++; }
  }
  assert.ok(good >= 9, `${good}`);
  for (const v of bip322.invalid) {
    const a = readAddress(v.address);
    if (!a.error) assert.ok(readSignature(a.script, v.message, v.signature).error, v.name);
  }
});

test('addresses', () => {
  const script = (a) => { const r = readAddress(a); return r.error ? null : `${r.type} ${r.network} ${toHex(r.script)}`; };
  // BIP 173, BIP 350 and the genesis coin
  assert.equal(script('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4'), 'P2WPKH bitcoin-mainnet 0014751e76e8199196d454941c45d1b3a323f1433bd6');
  assert.equal(script('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0'), 'P2TR bitcoin-mainnet 512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  assert.equal(script('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'), 'P2PKH bitcoin-mainnet 76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac');
  assert.equal(script('04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f').slice(0, 27), 'P2PK bitcoin-mainnet 410467');
  for (const bad of ['', 'hello', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5', 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',
    'BC1SW50QGDZ25J', 'bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', '03'.repeat(20)]) assert.ok(readAddress(bad).error, bad);
});

test('secrets are recognised', () => {
  assert.ok(looksSecret('abandon '.repeat(11) + 'about'));
  assert.ok(looksSecret('L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k'));
  assert.ok(looksSecret('xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'));
  for (const v of openings) assert.ok(!looksSecret(toBase64(fromHex(v.proof))));
  assert.ok(!looksSecret('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'));
});

test('damaged recovery files say so', () => {
  const good = openings[0].recovery;
  for (const change of [{ format: 'x' }, { salt: '00' }, { salt: 'zz' }, { message: good.message.replace('v1', 'v2') }, { commitment: '00'.repeat(32) },
    { proof: `${good.proof.slice(0, -2)}00` }, { network: 'bitcoin' }, { ots: 'AAAA' }, { ots: openings[1].recovery.ots }]) {
    assert.throws(() => pact.open(JSON.stringify({ ...good, ...change })), Error, JSON.stringify(change));
  }
  assert.throws(() => pact.open('not json'));
});

test('timestamps: several calendars, finishing later, and a stamp of the hash as a file', async () => {
  const v = openings[0], digest = fromHex(v.commitment), real = ots.readFile(fromBase64(v.recovery.ots)).tree;
  // The calendars take the first step of the path and answer the rest later.
  const step = real.steps[0], uri = 'https://alice.btc.calendar.opentimestamps.org';
  const mark = (u) => ({ tag: '83dfe30d2ef90c8e', payload: concat([u.length], new TextEncoder().encode(u)) });
  const answer = (u, s) => { const n = ots.node(), to = ots.node(); to.marks.push(mark(u)); n.steps.push({ ...s, to }); return ots.writeFile(digest, n).slice(65); };
  const calls = [];
  globalThis.fetch = async (url, o) => {
    calls.push([url, o.method ?? 'GET', o.body ? toHex(new Uint8Array(await o.body.arrayBuffer())) : null]);
    const reply = (b, status = 200) => new Response(b, { status });
    if (url === `${ots.POOLS[0]}/digest`) return reply(answer(uri, step));
    if (url === `${ots.POOLS[1]}/digest`) return reply(answer('https://evil.example', { op: 0xf0, data: Uint8Array.of(9), to: null }));
    if (url === `${ots.POOLS[2]}/digest`) throw new TypeError('network');
    if (url.startsWith(`${uri}/timestamp/`)) return ready ? reply(ots.writeFile(digest, step.to).slice(65)) : reply('Pending', 404);
    return reply('no', 500);
  };
  let ready = false;
  const first = await ots.stamp(digest);
  assert.equal(first.calendars, 2);
  assert.deepEqual(calls.map((c) => c[2]), Array(4).fill(v.commitment)); // the hash, and only the hash
  const o = pact.attach(pact.open(JSON.stringify({ ...v.recovery, ots: null })), first.ots);
  assert.deepEqual([o.blocks.length, o.pending], [0, 2]);
  let up = await ots.upgrade(first.ots);
  assert.deepEqual([up.asked, up.reached], [1, 1]); // never asks a server that only the proof names
  ready = true;
  up = await ots.upgrade(up.ots);
  pact.attach(o, up.ots);
  assert.deepEqual([o.blocks[0].height, toHex(o.blocks[0].root), toHex(o.blocks[0].path)], [v.height, v.merkleRoot, v.path]);
  assert.ok(equal((await ots.upgrade(up.ots)).ots, up.ots));

  const wrapped = ots.writeFile(sha256(digest), real), w = pact.attach(pact.open(JSON.stringify({ ...v.recovery, ots: null })), wrapped);
  assert.equal(toHex(w.blocks[0].path), `08${v.path}`);
  for (const cut of [0, 40, 70, first.ots.length - 1]) assert.throws(() => ots.readFile(first.ots.slice(0, cut)));
});
