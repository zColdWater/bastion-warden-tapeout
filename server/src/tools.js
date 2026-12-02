// Tool registry shared by the MCP server (stdio), the HTTP API and the CLI.
// Every tool is read-only with respect to the chain.

import { createRpc, createTapeOutClient, TAPEOUT_XLAYER, XLAYER } from './xlayer.js';
import { auditCircuit, VERDICT_CODE } from './audit.js';
import { compilePolicy, checkConformance, BASTION_POLICY } from './compiler.js';
import { load, beat, pack, unpack, hexToBytes, bytesToHex } from './tap02.js';
import { decide } from './guard.js';
import { sha256 } from './hash.js';
import { BREAKER_SPEC, breakerBeat } from './breaker.js';
import { BASTION_XLAYER, loadLeaderboard } from './registry.js';

const ADDR = { type: 'string', pattern: '^0x[0-9a-fA-F]{40}$' };

/** Named policy specs accepted by the auditor (string preset or { preset }). */
export const SPEC_PRESETS = Object.freeze({ [BASTION_POLICY.name]: BASTION_POLICY, [BREAKER_SPEC.name]: BREAKER_SPEC });
export const resolveSpec = (spec) => (typeof spec === 'string' ? SPEC_PRESETS[spec] || null : spec && spec.preset ? SPEC_PRESETS[spec.preset] || null : spec || null);

/** Client pinned to one block so every read in a report is consistent (TAP-02 section 7.3). */
export async function pinnedClient(rpc) {
  const bn = await rpc.request('eth_blockNumber', []);
  return createTapeOutClient(rpc, { block: bn });
}

export async function protocolStatus(client) {
  const d = client.deployments;
  const [chainId, block, cpuCount, sealed, owner, factoryImpl, beaconImpl] = await Promise.all([
    client.chainId(), client.blockNumber(), client.cpuCount(), client.factorySealed(), client.factoryOwner(),
    client.factoryImplementation(), client.beaconImplementation(),
  ]);
  const checks = [
    { id: 'chain', ok: chainId === 196, detail: `chainId ${chainId}` },
    { id: 'factory-sealed', ok: sealed === true, detail: sealed ? 'sealed' : 'not sealed: implementation can still be upgraded by the owner' },
    { id: 'factory-impl-published', ok: factoryImpl.toLowerCase() === d.factoryImplementationPublished.toLowerCase(), detail: `slot ${factoryImpl} vs TAP-10 ${d.factoryImplementationPublished}` },
    { id: 'beacon-impl-published', ok: beaconImpl.toLowerCase() === d.circuitImplementation.toLowerCase(), detail: `beacon ${beaconImpl} vs TAP-10 ${d.circuitImplementation}` },
  ];
  return { chainId, block, processors: cpuCount, factory: d.processorFactory, factoryOwner: owner, factoryImplementation: factoryImpl, beaconImplementation: beaconImpl, checks };
}

export async function listProcessors(client, { from = 0, count = 10 } = {}) {
  const total = await client.cpuCount();
  const end = Math.min(total, from + Math.min(count, 50));
  const rows = [];
  for (let i = from; i < end; i++) {
    const cpu = await client.cpuAt(i);
    const [name, next] = await Promise.all([client.processorName(cpu), client.nextId(cpu).catch(() => 0)]);
    // nextId() returns the id of the most recently minted circuit (ids start at 1), i.e. the circuit count.
    rows.push({ index: i, processor: cpu, name, circuits: Math.max(0, next) });
  }
  return { total, from, rows };
}

/** Build the tool table. `makeClient` returns a (pinned) TapeOut client; injectable for tests. */
export function buildTools({ makeClient, registryRpc: injectedRegistryRpc, loadIndex: injectedLoadIndex } = {}) {
  const rpc = makeClient ? null : createRpc();
  const getClient = makeClient || (() => pinnedClient(rpc));
  const registryRpc = injectedRegistryRpc || rpc;
  const loadIndex = injectedLoadIndex || (async () => {
    // Published index lives next to the web UI (web/attestations.json). Node only: read it from disk.
    const { readFile } = await import('node:fs/promises');
    return JSON.parse(await readFile(new URL('../../web/attestations.json', import.meta.url), 'utf8'));
  });
  return {
    tapeout_protocol_status: {
      description: 'Check the live TapeOut deployment on X Layer (chainId 196): processor count, factory seal state, factory and beacon implementations versus the published TAP-10 values.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      handler: async () => protocolStatus(await getClient()),
    },
    tapeout_list_processors: {
      description: 'List TapeOut processor contracts registered with the X Layer processor factory, with name and circuit count.',
      inputSchema: { type: 'object', properties: { from: { type: 'integer', minimum: 0 }, count: { type: 'integer', minimum: 1, maximum: 50 } } },
      handler: async (a) => listProcessors(await getClient(), a),
    },
    tapeout_audit_circuit: {
      description: 'ShipBastion audit of a TapeOut circuit on X Layer: protocol integrity, TAP-02 well-formedness, REF closure, cost, dead pins, constant outputs, bit-for-bit differential check of on-chain eval/step against the TAP-02 reference semantics, and optional policy-spec conformance. Returns verdict, risk score and a SHA-256 report hash for on-chain attestation.',
      inputSchema: {
        type: 'object',
        required: ['processor', 'circuitId'],
        properties: {
          processor: ADDR,
          circuitId: { type: 'integer', minimum: 1 },
          samples: { type: 'integer', minimum: 1, maximum: 256 },
          exhaustiveLimit: { type: 'integer', minimum: 1, maximum: 16, description: 'Check every (state, input) pair when nIn + nState <= this limit' },
          concurrency: { type: 'integer', minimum: 1, maximum: 16 },
          spec: { type: ['object', 'string'], description: '{ inputs: string[], outputs: [{ name, expr }], state?: string[], next?: [{ name, expr }] } or a preset name: "shipbastion-agent-guard-v1", "shipbastion-agent-breaker-v1"' },
        },
      },
      handler: async (a) => {
        const spec = resolveSpec(a.spec);
        if (a.spec && !spec) throw new Error(`unknown spec preset: ${typeof a.spec === 'string' ? a.spec : a.spec.preset}`);
        const report = await auditCircuit(await getClient(), a.processor, a.circuitId, { samples: a.samples, spec, exhaustiveLimit: a.exhaustiveLimit, concurrency: a.concurrency });
        report.attestation = {
          contract: 'BastionRegistry.attestCircuit(cpu, id, verdict, riskScore, reportHash, uri)',
          args: [a.processor, a.circuitId, VERDICT_CODE[report.verdict], report.riskScore, report.reportHash],
        };
        return report;
      },
    },
    tapeout_compile_policy: {
      description: 'Compile a boolean policy (inputs + output expressions using ! & | ^ and parentheses) to a TAP-02 NAND netlist ready for TapeOut tapeout(netlist, nIn, nOut). Omit arguments to compile the ShipBastion agent guard policy. Never sends a transaction: returns the calldata recipe.',
      inputSchema: { type: 'object', properties: { inputs: { type: 'array', items: { type: 'string' } }, outputs: { type: 'array' } } },
      handler: async (a = {}) => {
        const spec = a.inputs && a.outputs ? { inputs: a.inputs, outputs: a.outputs } : BASTION_POLICY;
        const r = compilePolicy(spec);
        const conf = checkConformance(spec, r.netlist);
        return {
          ...r,
          netlist: undefined,
          netlistSha256: await sha256(r.netlist),
          conformance: conf,
          tapeout: {
            note: 'Run manually from the circuit owner wallet. Requires msg.value == TAPEOUT_FEE of the chosen processor and enough NAND transistor tokens for the gate count. This tool never broadcasts.',
            castCommand: `cast send <PROCESSOR> "tapeout(bytes,uint32,uint32)" ${r.netlistHex} ${r.nIn} ${r.nOut} --value <TAPEOUT_FEE> --rpc-url ${XLAYER.rpc[0]}`,
          },
        };
      },
    },
    tapeout_simulate: {
      description: 'Evaluate one beat of a netlist locally with exact TAP-02 semantics (LSB-first packing).',
      inputSchema: {
        type: 'object', required: ['netlistHex', 'nIn', 'nOut'],
        properties: { netlistHex: { type: 'string' }, nIn: { type: 'integer' }, nOut: { type: 'integer' }, inputsHex: { type: 'string' }, stateHex: { type: 'string' } },
      },
      handler: async (a) => {
        const c = load(hexToBytes(a.netlistHex), a.nIn, a.nOut);
        const r = beat(c, unpack(hexToBytes(a.stateHex || '0x'), c.nState), unpack(hexToBytes(a.inputsHex || '0x'), c.nIn));
        return { outputsHex: bytesToHex(pack(r.outputs)), newStateHex: bytesToHex(pack(r.newState)), outputs: r.outputs, nState: c.nState, gates: c.nGates };
      },
    },
    tapeout_eval_onchain: {
      description: 'Call eval (combinational) or step (sequential) on a TapeOut processor contract on X Layer via eth_call.',
      inputSchema: { type: 'object', required: ['processor', 'circuitId'], properties: { processor: ADDR, circuitId: { type: 'integer' }, inputsHex: { type: 'string' }, stateHex: { type: 'string' } } },
      handler: async (a) => {
        const client = await getClient();
        const info = await client.circuitInfo(a.processor, a.circuitId);
        const inputs = hexToBytes(a.inputsHex || '0x');
        if (info.nState === 0) return { info, outputsHex: bytesToHex(await client.eval(a.processor, a.circuitId, inputs)), block: client.block };
        const r = await client.step(a.processor, a.circuitId, hexToBytes(a.stateHex || '0x'), inputs);
        return { info, outputsHex: bytesToHex(r.outputs), newStateHex: bytesToHex(r.newState), block: client.block };
      },
    },
    bastion_preflight_action: {
      description: 'Agent guardrail preflight: map a proposed agent transaction to the 8 policy bits used by BastionGuard and evaluate the TapeOut policy circuit (on-chain if processor/circuitId given, otherwise the compiled ShipBastion policy locally). Returns ALLOW / ESCALATE / DENY with reasons.',
      inputSchema: {
        type: 'object', required: ['action', 'config'],
        properties: {
          action: { type: 'object', properties: { target: ADDR, value: { type: 'string' }, selector: { type: 'string' } } },
          config: { type: 'object' },
          processor: ADDR,
          circuitId: { type: 'integer' },
        },
      },
      handler: async (a) => {
        if (a.processor && a.circuitId) return decide(a.action, a.config, { client: await getClient(), processor: a.processor, circuitId: a.circuitId });
        return decide(a.action, a.config, { netlist: compilePolicy(BASTION_POLICY).netlist });
      },
    },
    bastion_breaker_step: {
      description: 'One beat of the ShipBastion stateful agent circuit-breaker (sequential TapeOut circuit with a 1-bit LATCH) through on-chain step(). TRIPPED latches on an anomaly and stays set across beats until a cosigner reset; while tripped every action is DENY. Pass the returned newStateHex back as stateHex on the next beat.',
      inputSchema: {
        type: 'object', required: ['processor', 'circuitId'],
        properties: {
          processor: ADDR,
          circuitId: { type: 'integer', minimum: 1 },
          stateHex: { type: 'string', description: 'TRIPPED state from the previous beat (0x00 or 0x01)' },
          facts: { type: 'integer', minimum: 0, maximum: 255, description: 'the 8 BastionGuard policy facts, packed LSB-first (e.g. 103 = 0x67)' },
          anomaly: { type: 'boolean' },
          cosignerReset: { type: 'boolean' },
        },
      },
      handler: async (a) => {
        const state = parseInt(String(a.stateHex || '0x00').replace(/^0x/, '') || '0', 16) & 1;
        const r = await breakerBeat({ client: await getClient(), processor: a.processor, circuitId: a.circuitId }, state, Number(a.facts ?? 0x67) & 0xff, !!a.anomaly, !!a.cosignerReset);
        return { ...r, spec: BREAKER_SPEC.next[0].expr };
      },
    },
    bastion_registry_leaderboard: {
      description: 'Circuits and contracts attested in BastionRegistry on X Layer, each verified from its attestation transaction receipt (decoded event) and re-checked live (circuitStatus: CLEARED / NOT_CLEARED / NETLIST_DRIFT / IMPLEMENTATION_DRIFT / ...). Also returns the on-chain attestationCount.',
      inputSchema: { type: 'object', properties: { index: { type: 'object', description: 'optional attestation index { entries: [...] }; defaults to the published index' } } },
      handler: async (a = {}) => {
        if (!registryRpc && !a.index) throw new Error('no attestation index available');
        const index = a.index || (await loadIndex());
        return loadLeaderboard(registryRpc || createRpc(), index);
      },
    },
  };
}

export const META = { name: 'bastion-warden', version: '1.1.0', chain: XLAYER, deployments: TAPEOUT_XLAYER, bastion: BASTION_XLAYER };
