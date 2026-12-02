#!/usr/bin/env node
// CLI:  node src/cli.js status
//       node src/cli.js audit <processor> <circuitId> [--spec <preset>] [--samples N] [--exhaustive L] [--concurrency N] [--out report.json]
//              presets: shipbastion-agent-guard-v1, shipbastion-agent-breaker-v1
//              --exhaustive L checks every (state, input) pair when nIn + nState <= L (e.g. 11 for the breaker: 2048 step() calls)
//       node src/cli.js compile [--out policy.json]
//       node src/cli.js list [from] [count]
//       node src/cli.js registry                     (live BastionRegistry leaderboard from web/attestations.json)
//       node src/cli.js breaker <processor> <id> [--state 0x00] [--facts 0x67] [--anomaly] [--reset]

import { writeFile } from 'node:fs/promises';
import { buildTools } from './tools.js';

const [cmd, ...rest] = process.argv.slice(2);
const flag = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
const has = (name) => rest.includes(name);
const num = (name) => (flag(name) === undefined ? undefined : Number(flag(name)));
const tools = buildTools();
const out = async (v) => {
  const s = JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x), 2);
  if (flag('--out')) { await writeFile(flag('--out'), s + '\n'); console.error(`wrote ${flag('--out')}`); } else console.log(s);
};

try {
  if (cmd === 'status') await out(await tools.tapeout_protocol_status.handler());
  else if (cmd === 'audit') {
    await out(await tools.tapeout_audit_circuit.handler({
      processor: rest[0], circuitId: Number(rest[1]), spec: flag('--spec'),
      samples: num('--samples'), exhaustiveLimit: num('--exhaustive'), concurrency: num('--concurrency'),
    }));
  } else if (cmd === 'compile') await out(await tools.tapeout_compile_policy.handler({}));
  else if (cmd === 'list') await out(await tools.tapeout_list_processors.handler({ from: Number(rest[0] || 0), count: Number(rest[1] || 10) }));
  else if (cmd === 'registry') await out(await tools.bastion_registry_leaderboard.handler({}));
  else if (cmd === 'breaker') {
    await out(await tools.bastion_breaker_step.handler({
      processor: rest[0], circuitId: Number(rest[1]), stateHex: flag('--state'),
      facts: flag('--facts') === undefined ? 0x67 : Number(flag('--facts')), anomaly: has('--anomaly'), cosignerReset: has('--reset'),
    }));
  } else {
    console.error('usage: cli.js status | audit <processor> <id> [--spec <preset>] [--samples N] [--exhaustive L] [--concurrency N] | compile | list [from] [count] | registry | breaker <processor> <id> [--state 0x01] [--facts 0x67] [--anomaly] [--reset]  [--out file]');
    process.exit(2);
  }
} catch (e) { console.error(`error: ${e.message}`); process.exit(1); }
