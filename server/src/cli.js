#!/usr/bin/env node
// CLI:  node src/cli.js status
//       node src/cli.js audit <processor> <circuitId> [--spec shipbastion-agent-guard-v1] [--out report.json]
//       node src/cli.js compile [--out policy.json]
//       node src/cli.js list [from] [count]

import { writeFile } from 'node:fs/promises';
import { buildTools } from './tools.js';

const [cmd, ...rest] = process.argv.slice(2);
const flag = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
const tools = buildTools();
const out = async (v) => {
  const s = JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x), 2);
  if (flag('--out')) { await writeFile(flag('--out'), s + '\n'); console.error(`wrote ${flag('--out')}`); } else console.log(s);
};

try {
  if (cmd === 'status') await out(await tools.tapeout_protocol_status.handler());
  else if (cmd === 'audit') await out(await tools.tapeout_audit_circuit.handler({ processor: rest[0], circuitId: Number(rest[1]), spec: flag('--spec') }));
  else if (cmd === 'compile') await out(await tools.tapeout_compile_policy.handler({}));
  else if (cmd === 'list') await out(await tools.tapeout_list_processors.handler({ from: Number(rest[0] || 0), count: Number(rest[1] || 10) }));
  else { console.error('usage: cli.js status | audit <processor> <id> [--spec shipbastion-agent-guard-v1] | compile | list [from] [count]  [--out file]'); process.exit(2); }
} catch (e) { console.error(`error: ${e.message}`); process.exit(1); }
