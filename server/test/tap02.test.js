import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { load, decode, encode, beat, pack, unpack, hexToBytes, bytesToHex, stats, IllFormed } from '../src/tap02.js';

const RAW = readFileSync(new URL('../../vendor/tap-02/vectors.json', import.meta.url));
const V = JSON.parse(RAW);
const hx = (s) => hexToBytes(s || '');

function resolverFor(vec) {
  const subs = new Map();
  for (const r of vec.refs || []) subs.set(`${r.cpu.toLowerCase()}#${r.id}`, load(hx(r.netlist), r.nIn, r.nOut));
  return (cpu, id) => subs.get(`${cpu.toLowerCase()}#${id}`) || null;
}

test('official TAP-02 vectors.json is the published file (sha256 pinned in TAP-02)', () => {
  assert.equal(createHash('sha256').update(RAW).digest('hex'), '1a02f5cf991c130a22dc6cc6ee93d0f8fe0720afed081665fa8b8018aefd203b');
  assert.equal(V.format, 'tap-netlist-vectors/1');
});

for (const vec of V.valid) {
  test(`valid vector: ${vec.name}`, () => {
    const c = load(hx(vec.netlist), vec.nIn, vec.nOut, resolverFor(vec));
    assert.equal(c.nState, vec.nState);
    assert.equal(bytesToHex(encode(decode(hx(vec.netlist), vec.nIn))), vec.netlist.toLowerCase());
    for (const row of vec.truthTable || []) {
      const { outputs } = beat(c, [], unpack(hx(row.inputs), c.nIn));
      assert.equal(bytesToHex(pack(outputs), false), row.outputs, `inputs ${row.inputs}`);
    }
    for (const b of vec.beats || []) {
      const r = beat(c, unpack(hx(b.state), c.nState), unpack(hx(b.inputs), c.nIn));
      assert.equal(bytesToHex(pack(r.outputs), false), b.outputs);
      assert.equal(bytesToHex(pack(r.newState), false), b.newState);
    }
  });
}

for (const vec of V.illFormed) {
  test(`ill-formed vector rejected: ${vec.name}`, () => {
    assert.throws(() => load(hx(vec.netlist), vec.nIn, vec.nOut, vec.name === 'ref_target_not_registered' ? () => null : resolverFor(vec)),
      (e) => e instanceof IllFormed && e.message === vec.reason);
  });
}

test('packing edge cases match the deployed contracts', () => {
  const nandVec = V.valid.find((v) => v.name === V.packingEdgeCases.circuit);
  const c = load(hx(nandVec.netlist), nandVec.nIn, nandVec.nOut);
  for (const k of V.packingEdgeCases.cases) {
    assert.equal(bytesToHex(pack(beat(c, [], unpack(hx(k.inputs), 2)).outputs), false), k.outputs, k.case);
  }
});

test('stats: popcount circuit structure and liveness', () => {
  const v = V.valid.find((x) => x.name === 'popcount8_3151');
  const s = stats(load(hx(v.netlist), v.nIn, v.nOut));
  assert.equal(s.nand, 55);
  assert.equal(s.latch, 0);
  assert.deepEqual(s.deadInputs, []);
  assert.ok(s.depth > 0);
});

test('stats: detects a dead input pin', () => {
  // out = NAND(in0, in0): in1 never used
  const s = stats(load(hx('0x00000002000002'), 2, 1));
  assert.deepEqual(s.deadInputs, [1]);
});

test('stats: LATCH feedback keeps upstream inputs live (fixpoint)', () => {
  const v = V.valid.find((x) => x.name === 'toggle');
  assert.deepEqual(stats(load(hx(v.netlist), v.nIn, v.nOut)).deadInputs, []);
});

test('hex helpers reject garbage', () => {
  assert.throws(() => hexToBytes('0xabc'));
  assert.throws(() => hexToBytes('0xzz'));
  assert.deepEqual([...hexToBytes('0x0aff')], [10, 255]);
});
