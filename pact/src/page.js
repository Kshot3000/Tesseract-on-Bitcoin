import { legacyAddress, looksSecret, readAddress } from './address.js';
import { toHex } from './bytes.js';
import * as ots from './ots.js';
import * as pact from './pact.js';
import { readSignature } from './proof.js';

const $ = (id) => document.getElementById(id);
const say = (id, text, tone = '') => { const e = $(id); e.className = `say ${tone}`; e.replaceChildren(...[text].flat().map((t, i, all) => (all.length > 1 ? Object.assign(document.createElement('p'), { textContent: t }) : t))); };
const save = (name, data, type) => {
  const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([data], { type })), download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
};
const saveRecord = (record) => {
  const name = `pact-${record.commitment.slice(0, 8)}.json`; // no address in the name
  save(name, `${JSON.stringify(record, null, 1)}\n`, 'application/json');
  return name;
};
/** Take a secret out of a field at once. True if there was one. */
function refuseSecret(field, sayId) {
  if (!looksSecret(field.value)) return false;
  field.value = '';
  say(sayId, 'That looked like a seed phrase or a private key, so it was cleared. Nothing was sent. This page never needs one, and no honest page does.', 'bad');
  return true;
}

// ------------------------------------------------------------------- make
let now = null;   // { script, network, salt, message }
let signed = null; // { kind, proof }
let done = null;   // the record, once stamped

const SHOWN = {
  P2PK: 'A bare public key. Anyone can read it on the chain, so these coins are the most exposed of all.',
  P2TR: 'A Taproot address. It shows its public key as soon as it holds coins.',
  P2PKH: 'A 1… address. Its public key is hidden until you spend from it. If you ever have, it is visible.',
  P2WPKH: 'A bc1q address. Its public key is hidden until you spend from it. If you ever have, it is visible.',
  P2SH: 'A 3… address. This works for a single-key wallet. Its key is hidden until you spend from it.',
};

function step(id, state) { $(id).className = state; }

function setAddress() {
  now = signed = done = null;
  $('signature').value = '';
  for (const id of ['signature', 'copy', 'stamp']) $(id).disabled = true;
  for (const id of ['signature-say', 'stamp-say', 'address-say']) say(id, []);
  $('by-hand').hidden = true;
  $('message').textContent = 'The message appears here once there is an address.';
  $('fingerprint').textContent = '–';
  $('core').textContent = 'signmessage "address" \'message\'';
  $('length').textContent = '245 or more';
  step('s1', ''); step('s2', 'wait'); step('s3', 'wait'); step('s4', 'wait');
  const field = $('address');
  if (!field.value.trim() || refuseSecret(field, 'address-say')) return;
  const a = readAddress(field.value);
  if (a.error) return say('address-say', a.error, 'bad');
  if (a.type === 'P2WSH') return say('address-say', 'This is a script address, usually a multisig. This page cannot check those signatures yet.', 'bad');
  const lines = [SHOWN[a.type]];
  let signer = field.value.trim();
  if (a.type === 'P2PK') {
    signer = legacyAddress(a.script.slice(1, -1));
    lines.push(`Wallets sign for this key under its 1… address: ${signer}`);
  }
  if (a.network !== 'bitcoin-mainnet') lines.push('This is a test network address, good for trying the page out.');
  say('address-say', lines);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  now = { script: a.script, network: a.network, salt, message: pact.message(a.network, a.script, salt) };
  $('message').textContent = now.message;
  $('core').textContent = `signmessage "${signer}" '${now.message}'`;
  $('length').textContent = now.message.length;
  $('copy').disabled = $('signature').disabled = false;
  step('s1', 'done'); step('s2', ''); step('s3', '');
}

function setSignature() {
  signed = done = null;
  $('stamp').disabled = true;
  $('stamp').textContent = 'Timestamp and save';
  $('fingerprint').textContent = '–';
  $('by-hand').hidden = true;
  say('stamp-say', []); say('signature-say', []);
  step('s2', ''); step('s3', ''); step('s4', 'wait');
  const field = $('signature');
  if (!now || !field.value.trim() || refuseSecret(field, 'signature-say')) return;
  const got = readSignature(now.script, now.message, field.value);
  if (got.error) {
    return say('signature-say', got.error === 'format' ? 'This is not a signature as wallets write it. It should be one block of letters, digits, + and /.'
      : 'This signature does not fit this address and message. Check that you signed with this address and that the message was copied whole. A message from an earlier visit will not work.', 'bad');
  }
  signed = got;
  say('signature-say', 'Valid. This is your key, signing for this address.', 'good');
  $('fingerprint').textContent = toHex(pact.commitment(now.salt, signed.proof));
  $('stamp').disabled = false;
  step('s2', 'done'); step('s3', 'done'); step('s4', '');
}

const record = (file) => pact.recovery({ ...now, ...signed, file });

async function stamp() {
  if (done) return say('stamp-say', `Saved again as ${saveRecord(done)}.`, 'good');
  const [forNow, bySigned] = [now, signed], button = $('stamp');
  button.disabled = true;
  say('stamp-say', 'Sending the fingerprint to the timestamp servers…');
  const answer = await ots.stamp(pact.commitment(now.salt, signed.proof));
  if (now !== forNow || signed !== bySigned) return; // changed meanwhile
  button.disabled = false;
  if (!answer) {
    $('by-hand').hidden = false;
    return say('stamp-say', ['No timestamp server could be reached. Try again, or save both files below, stamp the fingerprint file at opentimestamps.org, and add the .ots file you get there under "Finish or check one".'], 'bad');
  }
  done = record(answer.ots);
  $('by-hand').hidden = true;
  const name = saveRecord(done);
  button.textContent = 'Save again';
  step('s4', 'done');
  say('stamp-say', [`Saved as ${name}. ${answer.calendars} of ${ots.POOLS.length} timestamp servers took the fingerprint.`,
    'It is not finished yet. The servers write to Bitcoin every few hours. Come back tomorrow with the file and choose "Finish or check one".'], 'good');
}

// ------------------------------------------------------------------- open
let opened = null;

function show() {
  const facts = [];
  const add = (name, text, tone = '', code = '') => facts.push([name, text, tone, code]);
  add('Address script', toHex(opened.script));
  add('Signature', opened.signed ? 'Valid for this address and message.' : 'Not checked. It is wrong, or of a kind this page cannot check.', opened.signed ? 'good' : 'bad');
  add('Fingerprint', toHex(opened.commitment));
  const [first] = opened.blocks;
  if (first) add('Date', `Recorded in Bitcoin block ${first.height.toLocaleString('en')}. Your proof is complete.`, 'good', `block's fingerprint ${toHex(first.root.slice().reverse())}`);
  else if (opened.pending) add('Date', 'Waiting for a Bitcoin block. This usually takes a few hours after the timestamp.');
  else add('Date', opened.file ? 'This timestamp does not lead to a Bitcoin block that can be used.' : 'No timestamp yet.', 'bad');
  $('facts').replaceChildren(...facts.flatMap(([name, text, tone, code]) => {
    const dt = Object.assign(document.createElement('dt'), { textContent: name }), dd = Object.assign(document.createElement('dd'), { textContent: text, className: tone });
    if (code) dd.append(Object.assign(document.createElement('code'), { textContent: code }));
    return [dt, dd];
  }));
  $('report').hidden = false;
  $('finish').hidden = !!first;
  $('finish').textContent = opened.file ? 'Ask the timestamp servers' : 'Timestamp it now';
  $('node-check').hidden = !first;
  if (first) $('node-command').textContent = `bitcoin-cli getblockheader $(bitcoin-cli getblockhash ${first.height}) | grep merkleroot`;
}

async function read(file) {
  say('open-say', []); say('finish-say', []);
  if (!file) return;
  try {
    if (file.size > 100000) throw new Error('This file is too large to be a recovery file.');
    if (/\.ots$/i.test(file.name)) {
      if (!opened) throw new Error('Open the recovery file first, then add the .ots file.');
      pact.attach(opened, new Uint8Array(await file.arrayBuffer()));
      say('open-say', 'Timestamp added. Save the file again to keep it.', 'good');
    } else {
      opened = null;
      $('report').hidden = true;
      opened = pact.open(await file.text());
    }
    show();
  } catch (e) { say('open-say', e.message === 'cut short' ? 'The file is damaged: it ends too early.' : e.message, 'bad'); }
}

async function finish() {
  const at = opened, button = $('finish');
  button.disabled = true;
  say('finish-say', 'Asking…');
  try {
    if (!at.file) {
      const answer = await ots.stamp(at.commitment);
      if (!answer) throw new Error('No timestamp server could be reached. Try again later.');
      pact.attach(at, answer.ots);
      if (opened !== at) return;
      show();
      return say('finish-say', `Timestamped. Saved as ${saveRecord(at.record)}. Come back tomorrow with the new file to finish.`, 'good');
    }
    const answer = await ots.upgrade(at.file);
    if (opened !== at) return;
    pact.attach(at, answer.ots);
    show();
    if (at.blocks.length) return say('finish-say', `Finished. Saved as ${saveRecord(at.record)}. This file replaces the old one, so keep copies of it.`, 'good');
    // The servers answer "not yet" with a 404 that a browser may not read, so it looks like no answer at all.
    say('finish-say', answer.reached ? 'Not in a block yet. Try again in a few hours. Your old file is still good.' : 'Not in a block yet, or the timestamp servers are not answering. Try again in a few hours. Your old file is still good.');
  } catch (e) { if (opened === at) say('finish-say', e.message, 'bad'); } finally { button.disabled = false; }
}

// ------------------------------------------------------------------- wire
const tabs = ['make', 'open'];
function pick(which, focus) {
  for (const t of tabs) {
    $(t).hidden = t !== which;
    $(`tab-${t}`).setAttribute('aria-selected', String(t === which));
    $(`tab-${t}`).tabIndex = t === which ? 0 : -1;
  }
  if (focus) $(`tab-${which}`).focus();
}
for (const t of tabs) {
  $(`tab-${t}`).addEventListener('click', () => pick(t));
  $(`tab-${t}`).addEventListener('keydown', (e) => { if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') pick(tabs[1 - tabs.indexOf(t)], true); });
}
$('address').addEventListener('input', setAddress);
$('signature').addEventListener('input', setSignature);
$('stamp').addEventListener('click', stamp);
$('copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(now.message); $('copy').textContent = 'Copied'; } catch {
    getSelection().selectAllChildren($('message'));
    $('copy').textContent = 'Selected';
  }
  setTimeout(() => { $('copy').textContent = 'Copy'; }, 1600);
});
$('save-anyway').addEventListener('click', () => saveRecord(record(null)));
$('save-print').addEventListener('click', () => { const c = pact.commitment(now.salt, signed.proof); save(`pact-${toHex(c).slice(0, 8)}.bin`, c, 'application/octet-stream'); });
$('file').addEventListener('change', (e) => { read(e.target.files[0]); e.target.value = ''; });
const drop = $('drop');
for (const type of ['dragover', 'dragleave', 'drop']) {
  drop.addEventListener(type, (e) => {
    e.preventDefault();
    drop.classList.toggle('over', type === 'dragover');
    if (type === 'drop') read(e.dataTransfer.files[0]);
  });
}
$('finish').addEventListener('click', finish);
$('save-again').addEventListener('click', () => say('finish-say', `Saved as ${saveRecord(opened.record)}.`, 'good'));
