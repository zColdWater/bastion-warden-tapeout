// ShipBastion risk engine for TapeOut circuits on X Layer.
// Produces a deterministic, hashable audit report for (processor contract, circuit id):
//   1. protocol integrity  -- factory registration, seal state, proxy/beacon implementations vs published TAP-10 values
//   2. structure           -- TAP-02 decode + well-formedness, REF closure, circuitInfo consistency, cost, dead pins
//   3. differential proof  -- local TAP-02 evaluator vs on-chain eval/step, bit for bit
//   4. spec conformance    -- optional: exhaustive truth table vs a declared policy spec
// Read-only: every chain access goes through createTapeOutClient (eth_call / eth_getStorageAt / eth_getCode).

import { load, beat, pack, unpack, stats, bytesToHex, IllFormed } from './tap02.js';
import { keccak256, sha256, canonicalJson } from './hash.js';
import { evalExpr } from './compiler.js';

export const REPORT_FORMAT = 'shipbastion-tapeout-audit/1';
export const GAS_PER_GATE = 2317;           // TAP-02 Security Considerations, measured on mainnet
export const BLOCK_GAS_BUDGET = 16_000_000; // conservative single-transaction budget
export const POD_DEPTH_LIMIT = 16;          // NetlistVM critical-path limit used by Proof-of-Design mining
const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };

const lc = (a) => String(a || '').toLowerCase();

function finding(layer, severity, id, title, detail, extra = {}) {
  return { layer, severity, id, title, detail, ...extra };
}

/** Deterministic xorshift PRNG so differential vectors are reproducible from the report seed. */
function prng(seed) {
  let x = (seed >>> 0) || 0x9e3779b9;
  return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
}
const randomBits = (rnd, n) => Array.from({ length: n }, () => rnd() & 1);

/** Fetch a circuit and its full REF closure, bounded in depth and total gates (TAP-02 section 7.1). */
export async function fetchClosure(client, cpu, id, { maxDepth = 16, maxGates = 250_000 } = {}) {
  const raw = new Map();
  const key = (c, i) => `${lc(c)}#${BigInt(i)}`;
  const order = [];
  async function visit(c, i, depth) {
    const k = key(c, i);
    if (raw.has(k)) return;
    if (depth > maxDepth) throw new IllFormed(`REF depth exceeds ${maxDepth}`);
    const [info, netlist] = await Promise.all([client.circuitInfo(c, i), client.netlist(c, i)]);
    if (info.gateCount > maxGates) throw new IllFormed(`gate count ${info.gateCount} exceeds audit bound ${maxGates}`);
    raw.set(k, { cpu: lc(c), id: BigInt(i), info, netlist });
    // Discover REF targets without full validation yet.
    let p = 0;
    while (p < netlist.length) {
      const op = netlist[p];
      if (op === 0) p += 7;
      else if (op === 1) p += 4;
      else if (op === 2) {
        if (p + 31 > netlist.length) break;
        const sub = '0x' + bytesToHex(netlist.subarray(p + 1, p + 21), false);
        let sid = 0n;
        for (let j = 0; j < 8; j++) sid = (sid << 8n) | BigInt(netlist[p + 21 + j]);
        const ni = netlist[p + 29];
        p += 31 + 3 * ni;
        await visit(sub, sid, depth + 1);
      } else break;
    }
    order.push(k);
  }
  await visit(cpu, id, 0);
  const built = new Map();
  for (const k of order) {
    const r = raw.get(k);
    built.set(k, load(r.netlist, r.info.nIn, r.info.nOut, (c, i) => built.get(key(c, i)) || null));
  }
  return { root: built.get(key(cpu, id)), raw, key: key(cpu, id) };
}

/** Exhaustive truth table for small combinational circuits. */
function truthTable(c) {
  const rows = [];
  for (let v = 0; v < 1 << c.nIn; v++) {
    const bits = Array.from({ length: c.nIn }, (_, k) => (v >> k) & 1);
    rows.push(beat(c, [], bits).outputs);
  }
  return rows;
}

/**
 * auditCircuit(client, cpu, id, opts)
 * opts.samples   differential vectors (default 16, exhaustive when nIn <= 8 and combinational)
 * opts.seed      PRNG seed
 * opts.spec      optional { inputs[], outputs[{name, expr}] } declared policy to check against
 * opts.checkProtocol  default true
 */
export async function auditCircuit(client, cpu, id, opts = {}) {
  const samples = opts.samples ?? 16;
  const seed = opts.seed ?? 196;
  const findings = [];
  const t0 = Date.now();
  const target = { chainId: null, processor: lc(cpu), circuitId: String(id) };
  const facts = {};

  // ---- 1. protocol integrity -------------------------------------------------
  target.chainId = await client.chainId();
  if (target.chainId !== 196) findings.push(finding('protocol', 'high', 'P-CHAIN', 'Not X Layer mainnet', `RPC reports chainId ${target.chainId}, expected 196.`));
  facts.block = await client.blockNumber();
  const registered = await client.isCPU(cpu);
  facts.registeredProcessor = registered;
  if (!registered) {
    findings.push(finding('protocol', 'critical', 'P-NOT-CPU', 'Not a registered TapeOut processor',
      'The processor factory does not list this address (isCPU = false). Its circuits are not TapeOut circuits and REF to it would be rejected by tapeout.'));
  }
  if (opts.checkProtocol !== false) {
    const d = client.deployments;
    const [sealed, factoryImpl, beaconImpl, code] = await Promise.all([
      client.factorySealed().catch(() => null),
      client.factoryImplementation().catch(() => null),
      client.beaconImplementation().catch(() => null),
      client.code(cpu).catch(() => '0x'),
    ]);
    const codeHash = keccak256(code && code !== '0x' ? Uint8Array.from(code.slice(2).match(/../g).map((h) => parseInt(h, 16))) : new Uint8Array());
    Object.assign(facts, { factorySealed: sealed, factoryImplementation: factoryImpl, beaconImplementation: beaconImpl, processorCodeHash: codeHash });
    if (sealed === false) {
      findings.push(finding('protocol', 'high', 'P-UNSEALED', 'Processor factory is not sealed',
        'Processors are beacon proxies and the factory owner can still upgrade the circuit implementation, so stored netlists and their evaluation may change after tape-out (TAP-02 Open question 1). Mitigation: bind attestations to the netlist hash and beacon implementation and re-check them at use time (BastionRegistry.isCleared does this on-chain).'));
    }
    if (factoryImpl && lc(factoryImpl) !== lc(d.factoryImplementationPublished)) {
      findings.push(finding('protocol', 'medium', 'P-FACTORY-UPGRADED', 'Factory implementation differs from the published TAP-10 value',
        `ERC-1967 slot holds ${factoryImpl}; TAP-10 Deployments lists ${d.factoryImplementationPublished}. The factory has been upgraded since publication; clients that pin the TAP-10 value would fail closed.`));
    }
    if (beaconImpl && lc(beaconImpl) !== lc(d.circuitImplementation)) {
      findings.push(finding('protocol', 'critical', 'P-BEACON-CHANGED', 'Circuit implementation behind the beacon changed',
        `Beacon points to ${beaconImpl}; published circuit implementation is ${d.circuitImplementation}. Evaluation semantics of every processor may differ from TAP-02.`));
    }
    if (registered && lc(codeHash) !== lc(d.processorProxyCodeHash)) {
      findings.push(finding('protocol', 'medium', 'P-CODEHASH', 'Processor proxy code hash differs from TAP-10',
        `keccak256(code) = ${codeHash}, expected ${d.processorProxyCodeHash}.`));
    }
  }
  facts.processorName = await client.processorName(cpu);
  facts.tapeoutFeeWei = await client.tapeoutFee(cpu);
  facts.circuitOwner = await client.ownerOf(cpu, id);

  // ---- 2. structure -------------------------------------------------------------
  let closure;
  try {
    closure = await fetchClosure(client, cpu, id);
  } catch (e) {
    findings.push(finding('circuit', 'critical', 'C-UNREADABLE', 'Circuit cannot be read or is ill-formed', e.message));
    return finalize({ target, facts, findings, t0, seed });
  }
  const root = closure.root;
  const rawRoot = closure.raw.get(closure.key);
  const st = stats(root);
  facts.circuitInfo = rawRoot.info;
  facts.netlistBytes = rawRoot.netlist.length;
  facts.netlistSha256 = await sha256(rawRoot.netlist);
  facts.netlistKeccak256 = keccak256(rawRoot.netlist);
  facts.structure = { nand: st.nand, latch: st.latch, ref: st.ref, depth: st.depth, gateCount: st.gateCount, nState: st.nState, deadInputs: st.deadInputs };
  facts.refClosure = [...closure.raw.values()].filter((r) => `${r.cpu}#${r.id}` !== closure.key).map((r) => ({ processor: r.cpu, circuitId: r.id.toString(), gateCount: r.info.gateCount }));

  if (rawRoot.info.nState !== root.nState || rawRoot.info.gateCount !== root.nGates) {
    findings.push(finding('circuit', 'critical', 'C-INFO-MISMATCH', 'circuitInfo disagrees with the decoded netlist',
      `circuitInfo nState=${rawRoot.info.nState} gateCount=${rawRoot.info.gateCount}; decoded nState=${root.nState} gateCount=${root.nGates}.`));
  }
  const estGas = root.nGates * GAS_PER_GATE;
  facts.estimatedEvalGas = estGas;
  if (estGas > BLOCK_GAS_BUDGET) {
    findings.push(finding('circuit', 'high', 'C-GAS', 'Circuit too large to evaluate inside one transaction',
      `${root.nGates} gates x ~${GAS_PER_GATE} gas/gate = ~${estGas} gas. On-chain consumers (guards, vaults) calling eval would revert.`));
  } else if (estGas > BLOCK_GAS_BUDGET / 4) {
    findings.push(finding('circuit', 'low', 'C-GAS-WARN', 'High on-chain evaluation cost', `~${estGas} gas per eval.`));
  }
  if (st.depth > POD_DEPTH_LIMIT) {
    findings.push(finding('circuit', 'info', 'C-DEPTH', 'Critical path exceeds the PoD depth limit', `Depth ${st.depth} > ${POD_DEPTH_LIMIT}; fine for tape-out, not eligible where PoD depth limits apply.`));
  }
  if (st.deadInputs.length) {
    findings.push(finding('circuit', opts.spec ? 'high' : 'medium', 'C-DEAD-INPUT', 'Inputs with no effect on any output',
      `Input pins ${st.deadInputs.join(', ')} never reach an output. If a consumer relies on these bits as a guard, the guard is silently disabled.`));
  }
  if (st.ref > 0) {
    const foreign = facts.refClosure.filter((r) => r.processor !== lc(cpu));
    findings.push(finding('circuit', foreign.length ? 'low' : 'info', 'C-REF', 'Circuit depends on referenced sub-circuits',
      `${st.ref} REF element(s), closure of ${facts.refClosure.length} circuit(s), ${foreign.length} on other processors. Meaning depends on those circuits (TAP-02 Security Considerations).`));
  }
  if (root.nState > 0) {
    findings.push(finding('circuit', 'info', 'C-SEQUENTIAL', 'Sequential circuit (has LATCH state)',
      `nState = ${root.nState}. eval reverts with "has latch: use step"; consumers must call step with explicit state or beat.`));
  }
  if (root.nState === 0 && root.nIn <= 12) {
    const rows = truthTable(root);
    for (let k = 0; k < root.nOut; k++) {
      const col = rows.map((r) => r[k]);
      if (col.every((b) => b === col[0])) {
        findings.push(finding('circuit', 'high', 'C-CONST-OUTPUT', `Output ${k} is constant ${col[0]}`,
          'This output never depends on the inputs. As a policy it would always ' + (col[0] ? 'allow.' : 'deny.')));
      }
    }
  }

  // ---- 3. differential verification against the chain ---------------------------
  // Default: exhaustive for combinational circuits with nIn <= 8, otherwise `samples` seeded random vectors.
  // opts.exhaustiveLimit = L: exhaustive over every (state, input) pair whenever nIn + nState <= L (L <= 16),
  // which turns the step() check of a small sequential circuit into a complete proof of its transition table.
  const rnd = prng(seed);
  const exLimit = Math.min(16, Number(opts.exhaustiveLimit) || 0);
  const exhaustive = exLimit ? root.nIn + root.nState <= exLimit : root.nState === 0 && root.nIn <= 8;
  const n = exhaustive ? 2 ** (root.nIn + root.nState) : samples;
  const vectors = [];
  for (let k = 0; k < n; k++) {
    if (exhaustive) {
      vectors.push({
        inBits: Array.from({ length: root.nIn }, (_, j) => Math.floor(k / 2 ** j) % 2),
        stBits: Array.from({ length: root.nState }, (_, j) => Math.floor(k / 2 ** (root.nIn + j)) % 2),
      });
    } else {
      const inBits = randomBits(rnd, root.nIn);
      vectors.push({ inBits, stBits: root.nState === 0 ? [] : randomBits(rnd, root.nState) });
    }
  }
  const outcome = new Array(n);
  async function check(k) {
    const { inBits, stBits } = vectors[k];
    const local = beat(root, stBits, inBits);
    let chainOut;
    let chainState = null;
    try {
      if (root.nState === 0) chainOut = unpack(await client.eval(cpu, id, pack(inBits)), root.nOut);
      else {
        const r = await client.step(cpu, id, pack(stBits), pack(inBits));
        chainOut = unpack(r.outputs, root.nOut);
        chainState = unpack(r.newState, root.nState);
      }
    } catch (e) {
      outcome[k] = { ok: false, detail: { vector: k, error: e.message } };
      return;
    }
    const same = chainOut.every((b, j) => b === local.outputs[j]) && (!chainState || chainState.every((b, j) => b === local.newState[j]));
    outcome[k] = same ? { ok: true } : {
      ok: false,
      detail: {
        vector: k, inputs: bytesToHex(pack(inBits)), state: stBits.length ? bytesToHex(pack(stBits)) : undefined,
        local: bytesToHex(pack(local.outputs)), chain: bytesToHex(pack(chainOut)),
        localState: chainState ? bytesToHex(pack(local.newState)) : undefined, chainState: chainState ? bytesToHex(pack(chainState)) : undefined,
      },
    };
  }
  // Bounded concurrency (default 1: gentle on public RPCs). Results are aggregated in vector order.
  const workers = Math.max(1, Math.min(32, Number(opts.concurrency) || 1));
  let cursor = 0;
  await Promise.all(Array.from({ length: Math.min(workers, n) }, async () => { while (cursor < n) await check(cursor++); }));
  const agree = outcome.filter((o) => o && o.ok).length;
  const mismatches = outcome.filter((o) => o && !o.ok).slice(0, 8).map((o) => o.detail);
  facts.differential = { method: root.nState === 0 ? 'eval' : 'step', vectors: n, exhaustive, agree, seed };
  if (agree !== n) {
    findings.push(finding('circuit', 'critical', 'C-DIFF', 'On-chain evaluation differs from TAP-02 semantics',
      `${n - agree}/${n} vectors differ between the processor contract and the TAP-02 reference evaluator.`, { mismatches }));
  }

  // ---- 4. spec conformance --------------------------------------------------------
  if (opts.spec) {
    const spec = opts.spec;
    const specState = spec.state || [];
    if (spec.inputs.length !== root.nIn || spec.outputs.length !== root.nOut || specState.length !== root.nState) {
      findings.push(finding('spec', 'critical', 'S-ARITY', 'Circuit arity does not match the declared policy',
        `spec ${spec.inputs.length} in / ${spec.outputs.length} out / ${specState.length} state, circuit ${root.nIn} in / ${root.nOut} out / ${root.nState} state.`));
    } else if (root.nState > 0 && root.nIn + root.nState <= 16) {
      // Sequential spec: every (state, input) pair, checking both the outputs and the next state of each LATCH bit.
      const bad = [];
      const total = 2 ** (root.nIn + root.nState);
      for (let v = 0; v < total && bad.length < 8; v++) {
        const inBits = Array.from({ length: root.nIn }, (_, j) => Math.floor(v / 2 ** j) % 2);
        const stBits = Array.from({ length: root.nState }, (_, j) => Math.floor(v / 2 ** (root.nIn + j)) % 2);
        const env = Object.fromEntries([...spec.inputs.map((nm, j) => [nm, inBits[j]]), ...specState.map((nm, j) => [nm, stBits[j]])]);
        const r = beat(root, stBits, inBits);
        spec.outputs.forEach((o, j) => { const w = evalExpr(o.expr, env); if (w !== r.outputs[j]) bad.push({ input: v, output: o.name, want: w, got: r.outputs[j] }); });
        (spec.next || []).forEach((o, j) => { const w = evalExpr(o.expr, env); if (w !== r.newState[j]) bad.push({ input: v, state: o.name, want: w, got: r.newState[j] }); });
      }
      facts.specConformance = { cases: total, mismatches: bad.length, sequential: true };
      if (bad.length) findings.push(finding('spec', 'critical', 'S-MISMATCH', 'Circuit does not implement the declared policy', `${bad.length}+ mismatching (state, input) rows.`, { mismatches: bad }));
    } else if (root.nState === 0 && root.nIn <= 16) {
      const bad = [];
      for (let v = 0; v < 1 << root.nIn && bad.length < 8; v++) {
        const bits = Array.from({ length: root.nIn }, (_, j) => (v >> j) & 1);
        const env = Object.fromEntries(spec.inputs.map((nm, j) => [nm, bits[j]]));
        const out = beat(root, [], bits).outputs;
        spec.outputs.forEach((o, j) => { const w = evalExpr(o.expr, env); if (w !== out[j]) bad.push({ input: v, output: o.name, want: w, got: out[j] }); });
      }
      facts.specConformance = { cases: 1 << root.nIn, mismatches: bad.length };
      if (bad.length) findings.push(finding('spec', 'critical', 'S-MISMATCH', 'Circuit does not implement the declared policy', `${bad.length}+ mismatching truth-table rows.`, { mismatches: bad }));
    } else {
      findings.push(finding('spec', 'info', 'S-SKIPPED', 'Spec conformance not checked exhaustively', 'Sequential or more than 16 inputs.'));
    }
  }

  return finalize({ target, facts, findings, t0, seed });
}

async function finalize({ target, facts, findings, t0, seed }) {
  const circuitFindings = findings.filter((f) => f.layer !== 'protocol');
  const score = (list) => Math.max(0, 100 - list.reduce((a, f) => a + SEVERITY_WEIGHT[f.severity], 0));
  const circuitScore = score(circuitFindings);
  const protocolScore = score(findings.filter((f) => f.layer === 'protocol'));
  const blocking = findings.some((f) => f.severity === 'critical') || circuitFindings.some((f) => f.severity === 'high');
  const verdict = blocking ? 'FAIL' : circuitFindings.some((f) => f.severity === 'medium') ? 'WARN' : 'PASS';
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const body = {
    format: REPORT_FORMAT,
    target,
    verdict,
    // Risk score stored on-chain: 0 = no risk, 100 = maximal. Circuit layer only; protocol risk is reported separately.
    riskScore: 100 - circuitScore,
    circuitScore,
    protocolScore,
    facts,
    findings,
    seed,
  };
  const reportHash = await sha256(canonicalJson(body));
  return { ...body, reportHash, elapsedMs: Date.now() - t0 };
}

export const VERDICT_CODE = { PASS: 1, WARN: 2, FAIL: 3 };
