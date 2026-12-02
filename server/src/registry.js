// Read-only client for the deployed ShipBastion contracts on X Layer mainnet (BastionRegistry, BastionGuard).
//
// Public X Layer RPCs cap eth_getLogs at 100 blocks, so a browser cannot replay the registry's whole event
// history on every page load. The leaderboard therefore starts from a published index of attestation
// transactions (web/attestations.json) and verifies every entry against the chain itself:
//   1. eth_getTransactionReceipt(tx): the CircuitAttested / ContractAttested event must be in the receipt,
//      emitted by the registry address, with status 1. Verdict, risk, netlist hash and report hash shown
//      in the UI are decoded from that event log, not taken from the index file.
//   2. eth_call circuitStatus / getCircuitAttestation / isContractCleared: the live clearance, re-derived
//      on-chain from the netlist hash, the TapeOut beacon implementation and factory registration.
//   3. eth_call attestationCount(): the on-chain total, so the page can show whether the index is complete.
// Isomorphic (Node >= 18 and browsers). Never sends transactions.

import { keccak256, selector } from './hash.js';
import { abi } from './xlayer.js';

export const BASTION_XLAYER = Object.freeze({
  chainId: 196,
  registry: '0x7F4f2f31e088F4cDBfA78e57d09baE73c5E8e420',
  registryDeployTx: '0x00dac83ecf8936ab0584c5fc37217437fb3740e95e2cf11720afbcd298148d01',
  guard: '0x8646e4eDe13C95D0425B4Eea84D6F4F0f06f6ecd',
  guardDeployTx: '0x089b670c5073b2cb9c80a2b04a1262fb39ee90148a0ae55d9200beb28a673495',
  guardedExecuteTx: '0x34d851d7a683088051403398fc9479f5ceeb1ec0553711341fa6a197ce0ea8e3',
  policyProcessor: '0x244fa5b479096a8f3493b3dbb9122b7db18d15c8',
  policyCircuitId: 6,
  policyTapeoutTx: '0xd8c66f06dc30a3bf56921575d509301dc947ce9341178472c641fe088209cbbb',
  // Stateful circuit-breaker (1 LATCH + 4 REF to circuit 6), taped out on processor #215.
  breakerProcessor: '0x244fa5b479096a8f3493b3dbb9122b7db18d15c8',
  breakerCircuitId: 7,
  breakerMintLatchTx: '0xf0371a8dc04ff819fc35fef8ea4919610876255edd4e2d562984e1e0fda00618',
  breakerTapeoutTx: '0x4e9005c7b08b4b3de34d8758b430a5ae8d4e4c1411638f7c49584ff02bbca1a2',
  breakerAttestTx: '0xe3954b50da21e9471010139279bd681f18d1464400a26344f22d672f620c8ff4',
  breakerNetlistSha256: '0x05fa50a0b4c1b0dd9b11e016011f6449d91041a3e3ea441b7cb81910c6e4dba3',
  sourcify: 'https://repo.sourcify.dev/196',
  sourcifyApi: 'https://sourcify.dev/server/v2/contract/196',
});

export const REGISTRY_STATUS = Object.freeze(['NONE', 'CLEARED', 'NOT_CLEARED', 'REVOKED', 'NETLIST_DRIFT', 'IMPLEMENTATION_DRIFT', 'UNREGISTERED']);
export const REGISTRY_VERDICT = Object.freeze(['NONE', 'PASS', 'WARN', 'FAIL']);

export const REGISTRY_SEL = Object.freeze({
  attestationCount: selector('attestationCount()'),
  owner: selector('owner()'),
  pendingOwner: selector('pendingOwner()'),
  maxRiskForClearance: selector('maxRiskForClearance()'),
  isAuditor: selector('isAuditor(address)'),
  circuitStatus: selector('circuitStatus(address,uint256)'),
  getCircuitAttestation: selector('getCircuitAttestation(address,uint256)'),
  isContractCleared: selector('isContractCleared(address)'),
  getContractAttestation: selector('getContractAttestation(address)'),
});

export const REGISTRY_TOPICS = Object.freeze({
  CircuitAttested: keccak256('CircuitAttested(address,uint256,address,uint8,uint8,bytes32,bytes32,address,string)'),
  ContractAttested: keccak256('ContractAttested(address,address,uint8,uint8,bytes32,bytes32,string)'),
  CircuitRevoked: keccak256('CircuitRevoked(address,uint256,address)'),
  ContractRevoked: keccak256('ContractRevoked(address,address)'),
});

const lc = (a) => String(a || '').toLowerCase();
const strip = (h) => String(h || '').replace(/^0x/, '');
const wordAt = (hex, i) => strip(hex).slice(i * 64, i * 64 + 64);
const u = (hex, i) => BigInt('0x' + (wordAt(hex, i) || '0'));
const addrAt = (hex, i) => '0x' + wordAt(hex, i).slice(24);
const b32At = (hex, i) => '0x' + wordAt(hex, i);
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => strip(a).toLowerCase().padStart(64, '0');
const topicAddr = (t) => '0x' + strip(t).slice(24);

/** Decode a BastionRegistry event log (CircuitAttested / ContractAttested / *Revoked), or null. */
export function decodeRegistryLog(log) {
  const t0 = lc(log.topics && log.topics[0]);
  const base = { address: lc(log.address), blockNumber: Number(BigInt(log.blockNumber)), tx: log.transactionHash, logIndex: Number(BigInt(log.logIndex ?? 0)) };
  if (t0 === REGISTRY_TOPICS.CircuitAttested) {
    return {
      ...base,
      event: 'CircuitAttested',
      processor: topicAddr(log.topics[1]),
      circuitId: Number(BigInt(log.topics[2])),
      auditor: topicAddr(log.topics[3]),
      verdict: REGISTRY_VERDICT[Number(u(log.data, 0))] || 'NONE',
      riskScore: Number(u(log.data, 1)),
      netlistHash: b32At(log.data, 2),
      reportHash: b32At(log.data, 3),
      implementation: addrAt(log.data, 4),
      uri: new TextDecoder().decode(abi.decodeBytesAt(log.data, 5)),
    };
  }
  if (t0 === REGISTRY_TOPICS.ContractAttested) {
    return {
      ...base,
      event: 'ContractAttested',
      target: topicAddr(log.topics[1]),
      auditor: topicAddr(log.topics[2]),
      verdict: REGISTRY_VERDICT[Number(u(log.data, 0))] || 'NONE',
      riskScore: Number(u(log.data, 1)),
      codehash: b32At(log.data, 2),
      reportHash: b32At(log.data, 3),
      uri: new TextDecoder().decode(abi.decodeBytesAt(log.data, 4)),
    };
  }
  if (t0 === REGISTRY_TOPICS.CircuitRevoked) return { ...base, event: 'CircuitRevoked', processor: topicAddr(log.topics[1]), circuitId: Number(BigInt(log.topics[2])), by: topicAddr(log.topics[3]) };
  if (t0 === REGISTRY_TOPICS.ContractRevoked) return { ...base, event: 'ContractRevoked', target: topicAddr(log.topics[1]), by: topicAddr(log.topics[2]) };
  return null;
}

/** Registry read API on top of an rpc transport (createRpc or withSignal(rpc, signal)). */
export function createRegistryClient(rpc, { address = BASTION_XLAYER.registry, block = 'latest' } = {}) {
  const call = (data) => rpc.request('eth_call', [{ to: address, data }, block]);
  return {
    address,
    block,
    async attestationCount() { return Number(u(await call(REGISTRY_SEL.attestationCount), 0)); },
    async owner() { return addrAt(await call(REGISTRY_SEL.owner), 0); },
    async pendingOwner() { return addrAt(await call(REGISTRY_SEL.pendingOwner), 0); },
    async maxRiskForClearance() { return Number(u(await call(REGISTRY_SEL.maxRiskForClearance), 0)); },
    async isAuditor(a) { return u(await call(REGISTRY_SEL.isAuditor + addrWord(a)), 0) === 1n; },
    async circuitStatus(cpu, id) { return REGISTRY_STATUS[Number(u(await call(REGISTRY_SEL.circuitStatus + addrWord(cpu) + word(id)), 0))] || 'NONE'; },
    async isContractCleared(target) { return u(await call(REGISTRY_SEL.isContractCleared + addrWord(target)), 0) === 1n; },
    async getCircuitAttestation(cpu, id) {
      const h = await call(REGISTRY_SEL.getCircuitAttestation + addrWord(cpu) + word(id));
      return {
        netlistHash: b32At(h, 0), reportHash: b32At(h, 1), implementation: addrAt(h, 2), auditor: addrAt(h, 3),
        nIn: Number(u(h, 4)), nOut: Number(u(h, 5)), nState: Number(u(h, 6)), gateCount: Number(u(h, 7)),
        blockNumber: Number(u(h, 8)), timestamp: Number(u(h, 9)),
        verdict: REGISTRY_VERDICT[Number(u(h, 10))] || 'NONE', riskScore: Number(u(h, 11)), revoked: u(h, 12) === 1n,
      };
    },
    async getContractAttestation(target) {
      const h = await call(REGISTRY_SEL.getContractAttestation + addrWord(target));
      return { codehash: b32At(h, 0), reportHash: b32At(h, 1), auditor: addrAt(h, 2), timestamp: Number(u(h, 3)), verdict: REGISTRY_VERDICT[Number(u(h, 4))] || 'NONE', riskScore: Number(u(h, 5)), revoked: u(h, 6) === 1n };
    },
    /** Registry events inside one transaction receipt (status must be 1). */
    async eventsInTx(tx) {
      const rc = await rpc.request('eth_getTransactionReceipt', [tx]);
      if (!rc) return { found: false, status: null, events: [] };
      const events = (rc.logs || []).filter((l) => lc(l.address) === lc(address)).map(decodeRegistryLog).filter(Boolean);
      return { found: true, status: Number(BigInt(rc.status)), blockNumber: Number(BigInt(rc.blockNumber)), events };
    },
    /** Scan [fromBlock, toBlock] in RPC-sized chunks (public X Layer RPCs allow 100 blocks per eth_getLogs). */
    async scanEvents(fromBlock, toBlock, { chunk = 100 } = {}) {
      const out = [];
      for (let a = fromBlock; a <= toBlock; a += chunk) {
        const b = Math.min(toBlock, a + chunk - 1);
        const logs = await rpc.request('eth_getLogs', [{ address, fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) }]);
        for (const l of logs) { const d = decodeRegistryLog(l); if (d) out.push(d); }
      }
      return out;
    },
  };
}

/**
 * Build the live leaderboard from an attestation index ({ entries: [{ kind, tx, processor, circuitId, target, label, ... }] }).
 * Every row is backed by a decoded on-chain event (receipt) and by live registry state at `block`.
 * Rows whose event is missing from the receipt are kept and flagged eventVerified = false.
 */
export async function loadLeaderboard(rpc, index, { block = 'latest', address = BASTION_XLAYER.registry, concurrency = 4 } = {}) {
  const reg = createRegistryClient(rpc, { address, block });
  const entries = (index && index.entries) || [];
  const results = new Array(entries.length);
  let next = 0;
  async function worker() {
    while (next < entries.length) {
      const i = next++;
      const e = entries[i];
      const row = { ...e, kind: e.kind || 'circuit' };
      try {
        const rc = await reg.eventsInTx(e.tx);
        const ev = rc.events.find((x) => (row.kind === 'contract'
          ? x.event === 'ContractAttested' && lc(x.target) === lc(e.target)
          : x.event === 'CircuitAttested' && lc(x.processor) === lc(e.processor) && x.circuitId === Number(e.circuitId)));
        row.eventVerified = !!ev && rc.status === 1;
        row.event = ev || null;
        if (row.kind === 'contract') {
          const [att, cleared] = await Promise.all([reg.getContractAttestation(e.target), reg.isContractCleared(e.target)]);
          row.live = { ...att, status: cleared ? 'CLEARED' : 'NOT_CLEARED' };
        } else {
          const [att, status] = await Promise.all([reg.getCircuitAttestation(e.processor, e.circuitId), reg.circuitStatus(e.processor, e.circuitId)]);
          row.live = { ...att, status };
        }
      } catch (err) {
        row.error = err.message;
      }
      results[i] = row;
    }
  }
  const [count] = await Promise.all([reg.attestationCount().catch(() => null), ...Array.from({ length: Math.max(1, concurrency) }, worker)]);
  // Keep the newest attestation per circuit / contract (the registry stores only the latest one).
  const latest = new Map();
  for (const r of results) {
    const k = r.kind === 'contract' ? `c:${lc(r.target)}` : `${lc(r.processor)}#${r.circuitId}`;
    const prev = latest.get(k);
    const bn = (x) => (x.event ? x.event.blockNumber : Number(x.block || 0));
    if (!prev || bn(r) >= bn(prev)) latest.set(k, r);
  }
  const rows = [...latest.values()];
  return {
    registry: address,
    block,
    attestationCount: count,
    indexedTransactions: entries.length,
    verifiedTransactions: results.filter((r) => r.eventVerified).length,
    complete: count !== null && count === entries.length,
    circuits: rows.filter((r) => r.kind !== 'contract'),
    contracts: rows.filter((r) => r.kind === 'contract'),
  };
}
