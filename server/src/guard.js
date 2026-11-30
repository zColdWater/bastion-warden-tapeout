// Off-chain mirror of BastionGuard.sol: turns a proposed agent action into the 8 policy input bits,
// evaluates the TapeOut policy circuit (locally per TAP-02 or on-chain via eval), and returns the decision.
// The bit layout MUST match BastionGuard._policyInputs() and BASTION_POLICY.inputs.

import { load, beat, pack, unpack, bytesToHex } from './tap02.js';
import { BASTION_POLICY } from './compiler.js';

export const INPUT_BITS = BASTION_POLICY.inputs; // index = bit position

/**
 * action: { target, value (wei, string|bigint), selector ('0x12345678') }
 * config: { allowlist[], auditedTargets[], allowedSelectors[], perTxCap, dailyCap, spentToday, highValueThreshold, paused, cosigned }
 */
export function policyInputs(action, config) {
  const lc = (x) => String(x || '').toLowerCase();
  const value = BigInt(action.value ?? 0);
  const has = (list, v) => (list || []).map(lc).includes(lc(v));
  const bits = {
    allowlisted: has(config.allowlist, action.target),
    withinTxCap: value <= BigInt(config.perTxCap ?? 0),
    withinDailyCap: BigInt(config.spentToday ?? 0) + value <= BigInt(config.dailyCap ?? 0),
    cosigned: !!config.cosigned,
    highValue: value >= BigInt(config.highValueThreshold ?? 0),
    targetAudited: has(config.auditedTargets, action.target),
    selectorAllowed: (config.allowedSelectors || []).length === 0 ? true : has(config.allowedSelectors, action.selector || '0x00000000'),
    paused: !!config.paused,
  };
  const vector = INPUT_BITS.map((k) => (bits[k] ? 1 : 0));
  return { bits, vector, packed: bytesToHex(pack(vector)) };
}

/** Evaluate locally against a netlist, or on-chain if `client` + `processor` + `circuitId` are given. */
export async function decide(action, config, { netlist, client, processor, circuitId } = {}) {
  const inp = policyInputs(action, config);
  let outputs;
  let source;
  if (client && processor && circuitId !== undefined) {
    const raw = await client.eval(processor, circuitId, pack(inp.vector));
    outputs = unpack(raw, 2);
    source = `onchain eval ${processor}#${circuitId}`;
  } else {
    if (!netlist) throw new Error('need a netlist or an on-chain circuit');
    const c = load(netlist, INPUT_BITS.length, 2);
    outputs = beat(c, [], inp.vector).outputs;
    source = 'local TAP-02 evaluator';
  }
  const allow = outputs[0] === 1;
  const escalate = outputs[1] === 1;
  const reasons = [];
  const b = inp.bits;
  if (!b.allowlisted) reasons.push('target not on allowlist');
  if (!b.withinTxCap) reasons.push('value exceeds per-transaction cap');
  if (!b.withinDailyCap) reasons.push('value exceeds remaining daily cap');
  if (!b.targetAudited) reasons.push('target has no passing ShipBastion attestation');
  if (!b.selectorAllowed) reasons.push('function selector not allowed');
  if (b.paused) reasons.push('guard is paused');
  if (b.highValue && !b.cosigned) reasons.push('high-value action needs human co-signature');
  return {
    decision: allow ? 'ALLOW' : escalate ? 'ESCALATE' : 'DENY',
    outputs: { ALLOW: outputs[0], ESCALATE: outputs[1] },
    inputs: inp,
    reasons: allow ? [] : reasons,
    source,
  };
}
