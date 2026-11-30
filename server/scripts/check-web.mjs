// Static checks for /web: JS syntax (as ES modules), every ./core import resolves to an isomorphic module
// that does not import node: builtins, every getElementById target exists in index.html, and zero emoji.
import { readFileSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const WEB = join(ROOT, 'web');
const SRC = join(ROOT, 'server', 'src');
let failures = 0;
const fail = (m) => { failures++; console.error(`FAIL ${m}`); };
const ok = (m) => console.log(`ok   ${m}`);

const app = readFileSync(join(WEB, 'app.js'), 'utf8');
const html = readFileSync(join(WEB, 'index.html'), 'utf8');
const css = readFileSync(join(WEB, 'style.css'), 'utf8');

try { execFileSync(process.execPath, ['--check', '--input-type=module'], { input: app }); ok('web/app.js parses as an ES module'); } catch (e) { fail(`web/app.js syntax: ${e.stderr}`); }

const visited = new Set();
function walk(file) {
  if (visited.has(file)) return;
  visited.add(file);
  const src = readFileSync(join(SRC, file), 'utf8');
  if (/from ['"]node:/.test(src)) fail(`core/${file} imports a node: builtin (not browser-safe)`);
  for (const m of src.matchAll(/from '\.\/([\w.]+)'/g)) walk(m[1]);
}
for (const m of app.matchAll(/from '\.\/core\/([\w.]+)'/g)) {
  try { walk(m[1]); } catch (e) { fail(`core/${m[1]} missing: ${e.message}`); }
}
if (!failures) ok(`browser module graph is node-free: ${[...visited].join(', ')}`);

const ids = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
const used = new Set([...app.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
const missing = [...used].filter((i) => !ids.has(i));
if (missing.length) fail(`ids referenced in app.js but missing in index.html: ${missing.join(', ')}`); else ok(`all ${used.size} element ids resolve`);

const emoji = /[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{1F1E6}-\u{1F1FF}]/u;
for (const [name, text] of [['index.html', html], ['app.js', app], ['style.css', css]]) {
  if (emoji.test(text)) fail(`emoji found in web/${name}`); else ok(`no emoji in web/${name}`);
}
for (const f of readdirSync(SRC)) if (emoji.test(readFileSync(join(SRC, f), 'utf8'))) fail(`emoji in server/src/${f}`);

if (failures) { console.error(`${failures} check(s) failed`); process.exit(1); }
console.log('web checks passed');
