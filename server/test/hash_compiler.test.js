import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak256, selector, sha256, canonicalJson } from '../src/hash.js';
import { compilePolicy, checkConformance, evalExpr, BASTION_POLICY } from '../src/compiler.js';
import { load, stats } from '../src/tap02.js';
import { SEL } from '../src/xlayer.js';

// Golden netlist: must equal the bytes hard-coded in contracts/test/BastionGuard.t.sol (cross-language ABI).
export const BASTION_NETLIST_HEX = compilePolicy(BASTION_POLICY).netlistHex;

test('keccak256 known answers', () => {
  assert.equal(keccak256(''), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(keccak256('abc'), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  // multi-block input (> 136 bytes)
  assert.equal(keccak256('a'.repeat(300)), '0x5b7e0e47a96f32a88b4f14ca177982790807c40e1a105742ba0fc1babe1ef826');
});

test('every TapeOut selector we call equals keccak256(signature)[0:4] (TAP-02 section 6)', () => {
  const sigs = {
    nextId: 'nextId()', circuitInfo: 'circuitInfo(uint256)', netlist: 'netlist(uint256)', eval: 'eval(uint256,bytes)',
    step: 'step(uint256,bytes,bytes)', cpuCount: 'cpuCount()', cpuAt: 'cpuAt(uint256)', isSealed: 'isSealed()', isCPU: 'isCPU(address)',
    owner: 'owner()', implementation: 'implementation()', name: 'name()', ownerOf: 'ownerOf(uint256)', TAPEOUT_FEE: 'TAPEOUT_FEE()',
  };
  for (const [k, s] of Object.entries(sigs)) assert.equal(SEL[k], selector(s), s);
  assert.equal(selector('tapeout(bytes,uint32,uint32)'), '0x7bd3ac1d');
  assert.equal(selector('beat(address,uint256,bytes)'), '0x1fc0021d');
});

test('sha256 and canonical JSON', async () => {
  assert.equal(await sha256('abc'), '0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: null }] }), '{"a":[2,{"c":null,"d":3}],"b":1}');
});

test('ShipBastion policy compiles to a well-formed netlist that is exhaustively conformant', () => {
  const r = compilePolicy(BASTION_POLICY);
  assert.equal(r.nIn, 8);
  assert.equal(r.nOut, 2);
  const c = load(r.netlist, 8, 2);
  assert.equal(c.nState, 0);
  assert.equal(c.nGates, r.gates);
  assert.ok(r.gates < 64, `small enough for cheap on-chain eval: ${r.gates}`);
  assert.deepEqual(checkConformance(BASTION_POLICY, r.netlist), { cases: 256, mismatches: [] });
  assert.deepEqual(stats(c).deadInputs, []);
});

test('compiler: operators, precedence, constants and multiple outputs', () => {
  const spec = { inputs: ['a', 'b', 'c'], outputs: [
    { name: 'o1', expr: 'a | b & c' }, { name: 'o2', expr: '!(a ^ b)' }, { name: 'one', expr: '1' }, { name: 'zero', expr: 'a & 0' }, { name: 'id', expr: 'c' },
  ] };
  const r = compilePolicy(spec);
  assert.deepEqual(checkConformance(spec, r.netlist).mismatches, []);
  assert.equal(evalExpr('a | b & c', { a: 0, b: 1, c: 1 }), 1);
  assert.equal(evalExpr('a | b & c', { a: 0, b: 1, c: 0 }), 0);
});

test('compiler: errors are reported', () => {
  assert.throws(() => compilePolicy({ inputs: ['a'], outputs: [{ name: 'x', expr: 'a & q' }] }), /unknown input/);
  assert.throws(() => compilePolicy({ inputs: ['a'], outputs: [{ name: 'x', expr: 'a &' }] }), /unexpected end/);
  assert.throws(() => compilePolicy({ inputs: ['a'], outputs: [{ name: 'x', expr: '(a' }] }), /expected/);
  assert.throws(() => compilePolicy({ inputs: ['a', 'a'], outputs: [{ name: 'x', expr: 'a' }] }), /duplicate/);
  assert.throws(() => compilePolicy({ inputs: ['a'], outputs: [{ name: 'x', expr: 'a $ a' }] }), /unexpected character/);
});

test('cross-language ABI: Solidity tests pin the exact same policy netlist bytes', async () => {
  const { readFileSync } = await import('node:fs');
  const sol = readFileSync(new URL('../../contracts/test/Base.t.sol', import.meta.url), 'utf8');
  const m = sol.match(/POLICY_NETLIST = hex"([0-9a-f]+)"/);
  assert.ok(m, 'POLICY_NETLIST constant present');
  assert.equal('0x' + m[1], BASTION_NETLIST_HEX);
});
