import { test } from 'node:test';
import assert from 'node:assert/strict';
import { auditCircuit, VERDICT_CODE } from '../src/audit.js';
import { compilePolicy, BASTION_POLICY } from '../src/compiler.js';
import { decide, policyInputs } from '../src/guard.js';
import { fakeClient, CPU_A, CPU_B } from './fakechain.js';

const XOR = '0x00000002000003000000020000040000000300000400000005000006'; // live X Layer circuit OnlyTestXLayer#1
const POLICY = compilePolicy(BASTION_POLICY);
const ids = (r) => r.findings.map((f) => f.id);

test('audit: real X Layer XOR circuit passes, protocol risk reported separately', async () => {
  const r = await auditCircuit(fakeClient({ circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.riskScore, 0);
  assert.deepEqual(r.facts.differential, { method: 'eval', vectors: 4, exhaustive: true, agree: 4, seed: 196 });
  assert.ok(ids(r).includes('P-UNSEALED'));
  assert.match(r.reportHash, /^0x[0-9a-f]{64}$/);
  assert.equal(r.facts.netlistSha256.length, 66);
});

test('audit: report hash is deterministic for identical chain state', async () => {
  const mk = () => fakeClient({ circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } });
  const a = await auditCircuit(mk(), CPU_A, 1);
  const b = await auditCircuit(mk(), CPU_A, 1);
  assert.equal(a.reportHash, b.reportHash);
});

test('audit: differential check catches a processor that disagrees with TAP-02', async () => {
  const r = await auditCircuit(fakeClient({ lie: true, circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.equal(r.verdict, 'FAIL');
  assert.ok(ids(r).includes('C-DIFF'));
});

test('audit: unregistered processor is critical', async () => {
  const r = await auditCircuit(fakeClient({ registered: [CPU_B], circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.equal(r.verdict, 'FAIL');
  assert.equal(r.findings[0].id, 'P-NOT-CPU');
});

test('audit: beacon implementation drift is critical; factory upgrade is medium', async () => {
  const r = await auditCircuit(fakeClient({ beaconImpl: '0x' + '99'.repeat(20), factoryImpl: '0x' + '98'.repeat(20), circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.ok(ids(r).includes('P-BEACON-CHANGED'));
  assert.ok(ids(r).includes('P-FACTORY-UPGRADED'));
  assert.equal(r.verdict, 'FAIL');
});

test('audit: dead input and constant output in a would-be policy circuit', async () => {
  // out = NAND(in0, in0) -> in1 dead ; second circuit: out = NAND(0,0) = constant 1 (always allow)
  const r1 = await auditCircuit(fakeClient({ circuits: { [`${CPU_A}#1`]: { netlist: '0x00000002000002', nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.ok(ids(r1).includes('C-DEAD-INPUT'));
  assert.equal(r1.verdict, 'WARN');
  const r2 = await auditCircuit(fakeClient({ circuits: { [`${CPU_A}#1`]: { netlist: '0x00000000000000', nIn: 2, nOut: 1 } } }), CPU_A, 1);
  assert.ok(ids(r2).includes('C-CONST-OUTPUT'));
  assert.equal(r2.verdict, 'FAIL');
});

test('audit: REF closure across processors and sequential circuits use step', async () => {
  const toggle = '0x0100000700000003000002000000030000040000000200000400000005000006';
  const refHex = '0x02' + CPU_B.slice(2) + '0000000000000001' + '01' + '01' + '000002';
  const r = await auditCircuit(fakeClient({ circuits: { [`${CPU_B}#1`]: { netlist: toggle, nIn: 1, nOut: 1 }, [`${CPU_A}#1`]: { netlist: refHex, nIn: 1, nOut: 1 } } }), CPU_A, 1, { samples: 12 });
  assert.equal(r.facts.differential.method, 'step');
  assert.equal(r.facts.differential.agree, 12);
  assert.ok(ids(r).includes('C-REF'));
  assert.ok(ids(r).includes('C-SEQUENTIAL'));
  assert.equal(r.facts.refClosure.length, 1);
});

test('audit: spec conformance of the ShipBastion policy, and mismatch detection', async () => {
  const good = await auditCircuit(fakeClient({ circuits: { [`${CPU_A}#7`]: { netlist: POLICY.netlistHex, nIn: 8, nOut: 2 } } }), CPU_A, 7, { spec: BASTION_POLICY });
  assert.equal(good.verdict, 'PASS');
  assert.deepEqual(good.facts.specConformance, { cases: 256, mismatches: 0 });
  assert.equal(good.facts.differential.vectors, 256);
  const tampered = { ...BASTION_POLICY, outputs: [{ name: 'ALLOW', expr: 'allowlisted' }, BASTION_POLICY.outputs[1]] };
  const bad = await auditCircuit(fakeClient({ circuits: { [`${CPU_A}#7`]: { netlist: POLICY.netlistHex, nIn: 8, nOut: 2 } } }), CPU_A, 7, { spec: tampered });
  assert.ok(ids(bad).includes('S-MISMATCH'));
  assert.equal(bad.verdict, 'FAIL');
});

test('audit: missing circuit is reported, not thrown', async () => {
  const r = await auditCircuit(fakeClient({ circuits: {} }), CPU_A, 5);
  assert.equal(r.findings[0].id, 'C-UNREADABLE');
  assert.equal(r.verdict, 'FAIL');
  assert.equal(VERDICT_CODE[r.verdict], 3);
});

const T = '0x1111111111111111111111111111111111111111';
const CFG = { allowlist: [T], auditedTargets: [T], allowedSelectors: ['0xa9059cbb'], perTxCap: '1000', dailyCap: '5000', spentToday: '0', highValueThreshold: '500', paused: false, cosigned: false };

test('guard: bit layout matches BastionGuard.sol', () => {
  const p = policyInputs({ target: T, value: '100', selector: '0xa9059cbb' }, CFG);
  assert.deepEqual(p.vector, [1, 1, 1, 0, 0, 1, 1, 0]);
  assert.equal(p.packed, '0x67');
});

test('guard: allow / escalate / deny decisions (local and via on-chain eval)', async () => {
  const net = { netlist: POLICY.netlist };
  assert.equal((await decide({ target: T, value: '100', selector: '0xa9059cbb' }, CFG, net)).decision, 'ALLOW');
  const esc = await decide({ target: T, value: '700', selector: '0xa9059cbb' }, CFG, net);
  assert.equal(esc.decision, 'ESCALATE');
  assert.deepEqual(esc.reasons, ['high-value action needs human co-signature']);
  assert.equal((await decide({ target: T, value: '700', selector: '0xa9059cbb' }, { ...CFG, cosigned: true }, net)).decision, 'ALLOW');
  const deny = await decide({ target: '0x' + '22'.repeat(20), value: '100', selector: '0xa9059cbb' }, CFG, net);
  assert.equal(deny.decision, 'DENY');
  assert.ok(deny.reasons.includes('target not on allowlist'));
  assert.equal((await decide({ target: T, value: '100', selector: '0xa9059cbb' }, { ...CFG, paused: true }, net)).decision, 'DENY');
  assert.equal((await decide({ target: T, value: '4900', selector: '0xa9059cbb' }, { ...CFG, perTxCap: '9999' , cosigned: true, spentToday: '200' }, net)).decision, 'DENY');
  const client = fakeClient({ circuits: { [`${CPU_A}#9`]: { netlist: POLICY.netlistHex, nIn: 8, nOut: 2 } } });
  const on = await decide({ target: T, value: '100', selector: '0xa9059cbb' }, CFG, { client, processor: CPU_A, circuitId: 9 });
  assert.equal(on.decision, 'ALLOW');
  assert.match(on.source, /onchain eval/);
});
