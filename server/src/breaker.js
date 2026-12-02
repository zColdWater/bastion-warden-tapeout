// ShipBastion stateful agent circuit-breaker: a sequential TapeOut circuit with 1 bit of LATCH memory.
//
//   TRIPPED' = anomaly | (TRIPPED & !cosignerReset)          (set-dominant: an anomaly beats a reset)
//   ALLOW    = policy6.ALLOW    & !TRIPPED'
//   ESCALATE = policy6.ESCALATE & !TRIPPED'
//
// Once an anomaly is reported, the LATCH keeps TRIPPED = 1 across beats (and therefore across blocks, the
// caller carries the state returned by step()) until a human cosigner sends the reset bit. While tripped,
// every action is DENY, whatever the eight policy facts say.
//
// The netlist contains 1 LATCH and 4 REF elements to the audited ShipBastion policy circuit (#215 / 6),
// which it uses as a library cell, and zero NAND records. It therefore costs one LATCH transistor token to
// tape out, and the stateful layer inherits the exact, already-audited 25-gate policy logic.
//
// Input ABI (LSB-first, 10 bits): bits 0..7 = the BastionGuard policy facts (same as circuit 6),
// bit 8 = anomaly, bit 9 = cosignerReset. State: 1 bit (TRIPPED). Outputs: bit 0 ALLOW, bit 1 ESCALATE.

import { LATCH, REF, encode, load, beat, pack, unpack, bytesToHex } from './tap02.js';
import { BASTION_POLICY } from './compiler.js';

export const POLICY_CIRCUIT = Object.freeze({ processor: '0x244fa5b479096a8f3493b3dbb9122b7db18d15c8', circuitId: 6 });

export const BREAKER_SPEC = Object.freeze({
  name: 'shipbastion-agent-breaker-v1',
  inputs: [...BASTION_POLICY.inputs, 'anomaly', 'cosignerReset'],
  state: ['tripped'],
  next: [{ name: 'tripped', expr: 'anomaly | (tripped & !cosignerReset)' }],
  outputs: [
    { name: 'ALLOW', expr: `(${BASTION_POLICY.outputs[0].expr}) & !(anomaly | (tripped & !cosignerReset))` },
    { name: 'ESCALATE', expr: `(${BASTION_POLICY.outputs[1].expr}) & !(anomaly | (tripped & !cosignerReset))` },
  ],
});

/** TAP-02 elements of the breaker, REFerencing the policy circuit (cpu, cid) as a 8-in / 2-out cell. */
export function breakerElements(cpu = POLICY_CIRCUIT.processor, cid = POLICY_CIRCUIT.circuitId) {
  // Signals: 0 = const 0, 1 = const 1, 2..9 = policy facts x0..x7, 10 = anomaly, 11 = cosignerReset.
  const C0 = 0, C1 = 1, X = (k) => 2 + k, ANOMALY = 10, RESET = 11;
  // Element outputs: 12 = TRIPPED (latch), 13/14 = cell 1, 15/16 = cell 2, 17/18 = cell 3, 19/20 = cell 4.
  const TRIPPED = 12, K = 13, NEXT = 15, NOT_NEXT = 16, PAUSED_EFF = 17;
  // The policy cell computes ALLOW = x0&x1&x2&x5&x6&!x7&(!x4|x3) and ESCALATE = x0&x1&x2&x5&x6&!x7&x4&!x3.
  // Tying pins to constants turns it into the small gates the breaker needs.
  const cell = (ins) => ({ op: REF, cpu, cid: BigInt(cid), ins, nOut: 2 });
  return [
    { op: LATCH, ins: [NEXT], nOut: 1 },                             // 12: TRIPPED; latches TRIPPED' each beat
    cell([C1, C1, C1, RESET, TRIPPED, C1, C1, C0]),                  // 13: !TRIPPED | reset   14: TRIPPED & !reset
    cell([C1, C1, C1, ANOMALY, K, C1, C1, C0]),                      // 15: TRIPPED'           16: !TRIPPED'
    cell([C1, C1, C1, X(7), NOT_NEXT, C1, C1, C0]),                  // 17: paused | TRIPPED'  18: (unused)
    cell([X(0), X(1), X(2), X(3), X(4), X(5), X(6), PAUSED_EFF]),    // 19: ALLOW              20: ESCALATE
  ];
}

export function breakerNetlist(cpu, cid) {
  const netlist = encode(breakerElements(cpu, cid));
  return { netlist, netlistHex: bytesToHex(netlist), nIn: BREAKER_SPEC.inputs.length, nOut: 2, nState: 1 };
}

/** Pack the 10 breaker inputs: 8 policy facts (bit vector or packed byte) + anomaly + cosignerReset. */
export function breakerInputs(facts, anomaly, cosignerReset) {
  const f = typeof facts === 'number' ? Array.from({ length: 8 }, (_, k) => (facts >> k) & 1) : facts.slice(0, 8);
  const bits = [...f, anomaly ? 1 : 0, cosignerReset ? 1 : 0];
  return { bits, packed: pack(bits), hex: bytesToHex(pack(bits)) };
}

/** Load the breaker locally against a given policy netlist (for tests, previews and the auditor's spec check). */
export function loadBreaker(policyNetlist, cpu = POLICY_CIRCUIT.processor, cid = POLICY_CIRCUIT.circuitId) {
  const policy = load(policyNetlist, 8, 2);
  const { netlist } = breakerNetlist(cpu, cid);
  return load(netlist, 10, 2, (c, i) => (String(c).toLowerCase() === cpu.toLowerCase() && BigInt(i) === BigInt(cid) ? policy : null));
}

export const decisionOf = (outputs) => (outputs[0] ? 'ALLOW' : outputs[1] ? 'ESCALATE' : 'DENY');

/**
 * One beat of the breaker, on-chain via step() when client is given, otherwise locally on `circuit`.
 * state: 0 | 1 (TRIPPED). Returns { tripped, decision, outputs, inputsHex, stateHex, newStateHex }.
 */
export async function breakerBeat({ client, processor, circuitId, circuit }, state, facts, anomaly, cosignerReset) {
  const inp = breakerInputs(facts, anomaly, cosignerReset);
  const st = pack([state ? 1 : 0]);
  let outputs;
  let newState;
  if (client) {
    const r = await client.step(processor, circuitId, st, inp.packed);
    outputs = unpack(r.outputs, 2);
    newState = unpack(r.newState, 1);
  } else {
    const r = beat(circuit, [state ? 1 : 0], inp.bits);
    outputs = r.outputs;
    newState = r.newState;
  }
  return {
    tripped: newState[0],
    decision: decisionOf(outputs),
    outputs,
    inputsHex: inp.hex,
    stateHex: bytesToHex(st),
    newStateHex: bytesToHex(pack(newState)),
  };
}
