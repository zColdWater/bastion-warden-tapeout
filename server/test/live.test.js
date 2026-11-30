// Live X Layer mainnet checks (read-only). Run with: LIVE=1 node --test test/live.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRpc } from '../src/xlayer.js';
import { pinnedClient, protocolStatus } from '../src/tools.js';
import { auditCircuit } from '../src/audit.js';

const live = process.env.LIVE === '1';

test('live: TapeOut protocol on X Layer 196', { skip: !live }, async () => {
  const s = await protocolStatus(await pinnedClient(createRpc()));
  assert.equal(s.chainId, 196);
  assert.ok(s.processors > 400);
});

test('live: audit real circuit OnlyTestXLayer#1 (XOR) bit-for-bit', { skip: !live, timeout: 60000 }, async () => {
  const r = await auditCircuit(await pinnedClient(createRpc()), '0x839bdd6fa7a66416a609a735e11de5411b98574e', 1);
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.facts.differential.agree, 4);
  assert.equal(r.facts.netlistSha256, '0xd3f8f3a8316a49023a82436e92607f77a51e7f1b96b614b3d71417372f3f6a9f');
});
