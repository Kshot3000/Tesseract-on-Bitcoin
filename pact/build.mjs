// Puts the page into one file: pact/index.html. `node build.mjs --check` fails if that file is out of date.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

const here = (p) => new URL(p, import.meta.url);
const text = (p) => readFileSync(here(p), 'utf8');
const sha = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;

// Not minified, so that anyone can read what they run.
const bundle = await build({ entryPoints: [here('src/page.js').pathname], bundle: true, format: 'iife', target: 'es2022', write: false, charset: 'utf8',
  absWorkingDir: here('.').pathname, legalComments: 'inline' });
const js = `\n${bundle.outputFiles[0].text}`;
if (/<\/script|<!--/i.test(js)) throw new Error('the script would end early');
const css = `\n${text('src/page.css').replace('{{font}}', readFileSync(here('src/spectral.woff2')).toString('base64'))}`;
const servers = ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org', 'https://a.pool.eternitywall.com', 'https://ots.btc.catallaxy.com',
  'https://*.calendar.opentimestamps.org', 'https://*.calendar.eternitywall.com', 'https://*.calendar.catallaxy.com'];
const csp = `default-src 'none'; script-src ${sha(js)}; style-src ${sha(css)}; font-src data:; img-src data:; connect-src ${servers.join(' ')}; base-uri 'none'; form-action 'none'`;
const run = JSON.parse(text('../results/pact.json'));
const fill = { csp, css, js, refused: String(run.refused.length) };
const page = text('src/page.html').replace(/\{\{(\w+)\}\}/g, (_, k) => fill[k]);

if (process.argv.includes('--check')) {
  if (text('index.html') !== page) { console.error('pact/index.html is out of date: run node build.mjs'); process.exit(1); }
  console.log('pact/index.html is up to date');
} else {
  writeFileSync(here('index.html'), page);
  console.log(`pact/index.html: ${Math.round(page.length / 1024)} KB`);
}
