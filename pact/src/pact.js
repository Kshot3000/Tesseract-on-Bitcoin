// The PACT/v1 format, and the recovery file that an owner keeps.
import { sha256 } from '@noble/hashes/sha2.js';
import { ascii, concat, equal, fromBase64, fromHex, toBase64, toHex } from './bytes.js';
import * as ots from './ots.js';
import { KINDS, check } from './proof.js';

const PURPOSE = 'Bitcoin quantum-sunset proof of address control';
export const FORMAT = 'PACT/v1 recovery';

export const message = (network, script, salt) =>
  `{"network":"${network}","purpose":"${PURPOSE}","salt":"${toHex(salt)}","scriptPubKey":"${toHex(script)}","version":"PACT/v1"}`;
export const commitment = (salt, proof) => sha256(concat(ascii('PACT/v1 commitment'), salt, sha256(proof)));

/** Same fields in the same order as fork/pact.py. */
export const recovery = ({ network, script, salt, kind, proof, file = null }) => ({
  format: FORMAT, network, scriptPubKey: toHex(script), salt: toHex(salt), message: message(network, script, salt),
  proofKind: KINDS[kind], proof: toHex(proof), commitment: toHex(commitment(salt, proof)), ots: file && toBase64(file),
});

/** Check everything in a recovery file that can be checked without a node. Throws with a reason. */
export function open(text) {
  let r;
  try { r = JSON.parse(text); } catch { throw new Error('This is not a recovery file from this page.'); }
  if (r?.format !== FORMAT) throw new Error('This is not a recovery file from this page.');
  let script, salt, proof;
  try { [script, salt, proof] = [r.scriptPubKey, r.salt, r.proof].map(fromHex); } catch { throw new Error('The file is damaged: a field is not hex.'); }
  const kind = KINDS.indexOf(r.proofKind), c = commitment(salt, proof);
  if (salt.length !== 32 || !/^bitcoin-(mainnet|testnet|signet|regtest)$/.test(r.network) || r.message !== message(r.network, script, salt)) throw new Error('The file is damaged: the message does not match.');
  if (r.commitment !== toHex(c)) throw new Error('The file is damaged: the hash does not match.');
  const out = { record: r, network: r.network, script, salt, kind, proof, commitment: c, signed: check(script, r.message, kind, proof), file: null, blocks: [], pending: 0 };
  if (r.ots) {
    const file = fromBase64(r.ots);
    if (!file) throw new Error('The file is damaged: the timestamp cannot be read.');
    attach(out, file);
  }
  return out;
}

/** Add a timestamp to an opened file, if it is for this PACT. The hash may be stamped
 *  directly, or as the content of a 32-byte file, which is what other tools do. */
export function attach(opened, file) {
  const { digest, tree } = ots.readFile(file);
  const direct = equal(digest, opened.commitment), wrapped = equal(digest, sha256(opened.commitment));
  if (!direct && !wrapped) throw new Error('This timestamp is for something else.');
  opened.file = file;
  opened.blocks = ots.blocks(digest, tree).map((b) => (direct ? b : { ...b, path: concat([0x08], b.path) }));
  opened.pending = ots.pending(digest, tree).length;
  opened.record = { ...opened.record, ots: toBase64(file) };
  return opened;
}
