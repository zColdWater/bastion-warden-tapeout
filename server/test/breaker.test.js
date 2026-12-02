import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decode, beat, LATCH, REF, NAND, bytesToHex, hexToBytes } from '../src/tap02.js';
import { compilePolicy, BASTION_POLICY, evalExpr } from '../src/compiler.js';
import { BREAKER_SPEC, POLICY_CIRCUIT, breakerNetlist, breakerElements, breakerInputs, loadBreaker, breakerBeat } from '../src/breaker.js';
import { auditCircuit } from '../src/audit.js';
import { sha256 } from '../src/hash.js';
import { fakeClient } from './fakechain.js';

const POLICY = compilePolicy(BASTION_POLICY);
const ON_CHAIN_POLICY = JSON.parse(readFileSync(new URL('../../reports/shipbastion-guard-policy.json', import.meta.url), 'utf8'));
const CPU = POLICY_CIRCUIT.processor;

test('breaker: netlist is 1 LATCH + 4 REF to the audited policy circuit #215/6, zero NAND (one LATCH token to tape out)', () => {
  const { netlist, nIn, nOut, nState } = breakerNetlist();
  const els = decode(netlist, nIn);
  assert.equal(els.filter((e) => e.op === LATCH).length, 1);
  assert.equal(els.filter((e) => e.op === NAND).length, 0);
  const refs = els.filter((e) => e.op === REF);
  assert.equal(refs.length, 4);
  for (const r of refs) { assert.equal(r.cpu, CPU); assert.equal(r.cid, 6n); assert.equal(r.ins.length, 8); assert.equal(r.nOut, 2); }
  assert.deepEqual([nIn, nOut, nState], [10, 2, 1]);
  assert.equal(netlist.length, 224);
  assert.equal(breakerElements().length, 5);
});

test('breaker: the compiled policy equals the netlist taped out as circuit 6 (REF target is the audited bytes)', () => {
  assert.equal(POLICY.netlistHex, ON_CHAIN_POLICY.netlistHex);
});

test('breaker: exhaustive 2048-row proof (state x inputs) against the declared sequential spec', () => {
  const c = loadBreaker(POLICY.netlist);
  assert.equal(c.nState, 1);
  assert.equal(c.nGates, 101); // 1 LATCH + 4 x 25 NAND inside the REF'd cell (circuitInfo gateCount on-chain)
  let rows = 0;
  for (let v = 0; v < 2048; v++) {
    const inBits = Array.from({ length: 10 }, (_, j) => (v >> j) & 1);
    const st = (v >> 10) & 1;
    const env = Object.fromEntries([...BREAKER_SPEC.inputs.map((n, j) => [n, inBits[j]]), ['tripped', st]]);
    const { outputs, newState } = beat(c, [st], inBits);
    assert.equal(newState[0], evalExpr(BREAKER_SPEC.next[0].expr, env), `next state row ${v}`);
    assert.equal(outputs[0], evalExpr(BREAKER_SPEC.outputs[0].expr, env), `ALLOW row ${v}`);
    assert.equal(outputs[1], evalExpr(BREAKER_SPEC.outputs[1].expr, env), `ESCALATE row ${v}`);
    rows++;
  }
  assert.equal(rows, 2048);
});

test('breaker: TRIPPED latches across beats until a cosigner reset; anomaly beats reset; tripped means DENY', async () => {
  const circuit = loadBreaker(POLICY.netlist);
  const run = async (state, anomaly, reset, facts = 0x67) => breakerBeat({ circuit }, state, facts, anomaly, reset);
  let s = 0;
  const trace = [];
  for (const [a, r] of [[0, 0], [1, 0], [0, 0], [0, 0], [0, 1], [0, 0], [1, 1]]) {
    const b = await run(s, a, r);
    trace.push(`${b.decision}:${b.tripped}`);
    s = b.tripped;
  }
  assert.deepEqual(trace, ['ALLOW:0', 'DENY:1', 'DENY:1', 'DENY:1', 'ALLOW:0', 'ALLOW:0', 'DENY:1']);
  // Not tripped: the 8 facts still decide exactly as circuit 6 (0x77 -> ESCALATE, 0xe7 -> DENY).
  assert.equal((await run(0, 0, 0, 0x77)).decision, 'ESCALATE');
  assert.equal((await run(0, 0, 0, 0xe7)).decision, 'DENY');
  // Tripped: even an ESCALATE-shaped action is denied.
  assert.equal((await run(1, 0, 0, 0x77)).decision, 'DENY');
  assert.equal(breakerInputs(0x67, 1, 0).hex, '0x6701');
  assert.equal(breakerInputs(0x67, 0, 1).hex, '0x6702');
});

test('breaker: auditor proves the sequential circuit exhaustively via step() and checks the sequential spec', async () => {
  const { netlistHex } = breakerNetlist();
  const client = fakeClient({
    registered: [CPU],
    circuits: { [`${CPU}#6`]: { netlist: POLICY.netlistHex, nIn: 8, nOut: 2 }, [`${CPU}#7`]: { netlist: netlistHex, nIn: 10, nOut: 2 } },
  });
  const r = await auditCircuit(client, CPU, 7, { spec: BREAKER_SPEC, exhaustiveLimit: 11, concurrency: 8 });
  assert.equal(r.verdict, 'PASS');
  assert.deepEqual(r.facts.differential, { method: 'step', vectors: 2048, exhaustive: true, agree: 2048, seed: 196 });
  assert.deepEqual(r.facts.specConformance, { cases: 2048, mismatches: 0, sequential: true });
  assert.equal(r.facts.refClosure.length, 1);
  assert.equal(r.facts.structure.latch, 1);
  assert.equal(r.facts.structure.ref, 4);
  // A wrong declared next-state equation is caught.
  const wrong = { ...BREAKER_SPEC, next: [{ name: 'tripped', expr: 'anomaly' }] };
  const bad = await auditCircuit(client, CPU, 7, { spec: wrong, samples: 4 });
  assert.equal(bad.verdict, 'FAIL');
  assert.ok(bad.findings.some((f) => f.id === 'S-MISMATCH'));
  // Default (no exhaustiveLimit): sequential circuits keep seeded random sampling.
  const sampled = await auditCircuit(client, CPU, 7, { samples: 12 });
  assert.equal(sampled.facts.differential.vectors, 12);
  assert.equal(sampled.facts.differential.exhaustive, false);
});

test('breaker: netlist bytes are exactly the ones taped out on X Layer as #215 / 7 (sha256 pinned)', async () => {
  const { netlist } = breakerNetlist();
  // Read back from processor 0x244f...15c8 circuit 7 after tapeout tx 0x4e9005c7...a1a2 (block 77467519).
  assert.equal(await sha256(netlist), '0x05fa50a0b4c1b0dd9b11e016011f6449d91041a3e3ea441b7cb81910c6e4dba3');
  assert.match(bytesToHex(netlist), /^0x0100000f02244fa5b479096a8f3493b3dbb9122b7db18d15c80000000000000006/);
  assert.deepEqual(hexToBytes(bytesToHex(netlist)), netlist);
});
