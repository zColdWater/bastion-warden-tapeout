// Read-only X Layer (chainId 196) client for the TapeOut protocol contracts.
// Only read methods (READ_ONLY_METHODS: eth_call, eth_getStorageAt, eth_getCode, eth_getTransactionReceipt,
// eth_getLogs, ...) are ever issued: this module cannot send transactions. Isomorphic (uses global fetch).

import { hexToBytes, bytesToHex } from './tap02.js';

export const XLAYER = Object.freeze({
  chainId: 196,
  name: 'X Layer mainnet',
  rpc: ['https://rpc.xlayer.tech', 'https://xlayerrpc.okx.com'],
  explorer: 'https://web3.okx.com/explorer/x-layer',
  nativeSymbol: 'OKB',
});

// TapeOut deployments on X Layer as published in TAP-10 "Deployments" (TapeOutProtocol/TAPs).
export const TAPEOUT_XLAYER = Object.freeze({
  processorFactory: '0x1f09DAeFA827f02CBb40967cc91b259763760761',
  factoryImplementationPublished: '0x74956236Ab64eD143933040B4137E8A352e4d17b',
  circuitBeacon: '0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C',
  circuitImplementation: '0x977f217887E085D298Cb3819cDAD5A0ee35F29B2',
  processorProxyCodeHash: '0x57aa306fd0be97087da3534e03398f5ff4efd533b5be4e45a405ce86fa6717d5',
  containerOpener: '0x536adD8F30f03b69f6fbF29d425A816A0dC50106',
  erc6551Registry: '0x000000006551c19487814612e58FE06813775758',
  containerImplementation: '0xAC4F791353eE9F06e2C50Ae4C34680D28Ea52a57',
  siteRegistry: '0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6',
  dewebHub: '0xe61A9C7213a6Aa616C246a2B569e555B417b25ee',
});

export const ERC1967_IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

export const SEL = Object.freeze({
  nextId: '0x61b8ce8c',
  circuitInfo: '0x084d60f1',
  netlist: '0x3fc4be56',
  eval: '0x934d06ea',
  step: '0xe8281a1a',
  cpuCount: '0xa94da8a7',
  cpuAt: '0x4bc7cbbd',
  isSealed: '0x631f9852',
  isCPU: '0x5f5a364f',
  owner: '0x8da5cb5b',
  implementation: '0x5c60da1b',
  name: '0x06fdde03',
  ownerOf: '0x6352211e',
  factory: '0xc45a0155',
  TAPEOUT_FEE: '0xadfb2b69',
});

// ---- minimal ABI helpers -------------------------------------------------
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => {
  const h = String(a).toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(h)) throw new Error(`invalid address: ${a}`);
  return h.padStart(64, '0');
};
const bytesTail = (bytes) => {
  const hex = bytesToHex(bytes, false);
  const padded = hex.padEnd(Math.ceil(hex.length / 64) * 64, '0');
  return word(bytes.length) + padded;
};

export const abi = {
  uint: (sel, n) => sel + word(n),
  address: (sel, a) => sel + addrWord(a),
  evalCall: (id, inputs) => SEL.eval + word(id) + word(64) + bytesTail(inputs),
  stepCall: (id, state, inputs) => {
    const s = bytesTail(state);
    return SEL.step + word(id) + word(96) + word(96 + s.length / 2) + s + bytesTail(inputs);
  },
  decodeUint: (hex, index = 0) => BigInt('0x' + (hex.replace(/^0x/, '').slice(index * 64, index * 64 + 64) || '0')),
  decodeAddress: (hex, index = 0) => '0x' + hex.replace(/^0x/, '').slice(index * 64 + 24, index * 64 + 64),
  decodeBool: (hex) => abi.decodeUint(hex) === 1n,
  decodeBytesAt: (hex, headIndex = 0) => {
    const h = hex.replace(/^0x/, '');
    const off = Number(BigInt('0x' + h.slice(headIndex * 64, headIndex * 64 + 64))) * 2;
    const len = Number(BigInt('0x' + h.slice(off, off + 64)));
    return hexToBytes(h.slice(off + 64, off + 64 + len * 2));
  },
  decodeString: (hex) => new TextDecoder().decode(abi.decodeBytesAt(hex, 0)),
};

// ---- transport -------------------------------------------------------------
export class RpcError extends Error {
  constructor(message, data) {
    super(message);
    this.name = 'RpcError';
    this.data = data;
  }
}

export const READ_ONLY_METHODS = Object.freeze([
  'eth_call', 'eth_chainId', 'eth_blockNumber', 'eth_getStorageAt', 'eth_getCode', 'eth_getBalance',
  'eth_getTransactionReceipt', 'eth_getLogs', 'eth_getBlockByNumber',
]);

const abortError = () => {
  const e = new Error('request superseded by newer input');
  e.name = 'AbortError';
  return e;
};

/**
 * Create a JSON-RPC transport. `fetchImpl` is injectable for tests.
 * request(method, params, { signal }) - an aborted signal cancels the in-flight fetch and all retries.
 */
export function createRpc({ urls = XLAYER.rpc, fetchImpl = globalThis.fetch, timeoutMs = 15000, retries = 3 } = {}) {
  let id = 0;
  const READ_ONLY = new Set(READ_ONLY_METHODS);
  async function request(method, params, { signal } = {}) {
    if (!READ_ONLY.has(method)) throw new Error(`refusing non read-only RPC method: ${method}`);
    if (signal && signal.aborted) throw abortError();
    let lastErr;
    const plan = [];
    for (let r = 0; r < retries; r++) for (const u of urls) plan.push(u);
    for (let attempt = 0; attempt < plan.length; attempt++) {
      const url = plan[attempt];
      if (attempt >= urls.length) await new Promise((ok) => setTimeout(ok, 250 * attempt));
      if (signal && signal.aborted) throw abortError();
      const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
      const onAbort = () => ctrl && ctrl.abort();
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      try {
        const res = await fetchImpl(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
          signal: ctrl ? ctrl.signal : undefined,
        });
        const body = await res.json();
        if (body && body.error) {
          const msg = String(body.error.message || 'rpc error');
          // Reverts are deterministic; rate limits and node hiccups are retried on the next endpoint.
          if (/revert/i.test(msg) || body.error.code === 3) throw new RpcError(msg, body.error.data);
          throw new Error(msg);
        }
        if (!body || body.result === undefined) throw new Error(`malformed RPC response (HTTP ${res.status})`);
        return body.result;
      } catch (err) {
        if (signal && signal.aborted) throw abortError(); // superseded: never retry, never report
        lastErr = err;
        if (err instanceof RpcError) throw err; // deterministic revert: do not retry elsewhere
      } finally {
        if (timer) clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);
      }
    }
    throw lastErr;
  }
  return { request, urls };
}

// ---- TapeOut read API --------------------------------------------------------
export function createTapeOutClient(rpc, { block = 'latest', deployments = TAPEOUT_XLAYER } = {}) {
  const call = (to, data) => rpc.request('eth_call', [{ to, data }, block]);
  const tryCall = async (to, data) => {
    try { return { ok: true, value: await call(to, data) }; } catch (e) { return { ok: false, error: e.message }; }
  };
  return {
    deployments,
    block,
    async chainId() { return Number(BigInt(await rpc.request('eth_chainId', []))); },
    async blockNumber() { return Number(BigInt(await rpc.request('eth_blockNumber', []))); },
    async cpuCount() { return Number(abi.decodeUint(await call(deployments.processorFactory, SEL.cpuCount))); },
    async cpuAt(i) { return abi.decodeAddress(await call(deployments.processorFactory, abi.uint(SEL.cpuAt, i))); },
    async isCPU(cpu) { return abi.decodeBool(await call(deployments.processorFactory, abi.address(SEL.isCPU, cpu))); },
    async factorySealed() { return abi.decodeBool(await call(deployments.processorFactory, SEL.isSealed)); },
    async factoryOwner() { return abi.decodeAddress(await call(deployments.processorFactory, SEL.owner)); },
    async factoryImplementation() {
      const v = await rpc.request('eth_getStorageAt', [deployments.processorFactory, ERC1967_IMPL_SLOT, block]);
      return '0x' + v.replace(/^0x/, '').slice(24);
    },
    async beaconImplementation() { return abi.decodeAddress(await call(deployments.circuitBeacon, SEL.implementation)); },
    async code(addr) { return rpc.request('eth_getCode', [addr, block]); },
    async processorName(cpu) { const r = await tryCall(cpu, SEL.name); return r.ok ? abi.decodeString(r.value) : null; },
    async nextId(cpu) { return Number(abi.decodeUint(await call(cpu, SEL.nextId))); },
    async tapeoutFee(cpu) { const r = await tryCall(cpu, SEL.TAPEOUT_FEE); return r.ok ? abi.decodeUint(r.value).toString() : null; },
    async ownerOf(cpu, id) { const r = await tryCall(cpu, abi.uint(SEL.ownerOf, id)); return r.ok ? abi.decodeAddress(r.value) : null; },
    async circuitInfo(cpu, id) {
      const h = await call(cpu, abi.uint(SEL.circuitInfo, id));
      return {
        nIn: Number(abi.decodeUint(h, 0)),
        nOut: Number(abi.decodeUint(h, 1)),
        nState: Number(abi.decodeUint(h, 2)),
        gateCount: Number(abi.decodeUint(h, 3)),
      };
    },
    async netlist(cpu, id) { return abi.decodeBytesAt(await call(cpu, abi.uint(SEL.netlist, id)), 0); },
    async eval(cpu, id, inputs) { return abi.decodeBytesAt(await call(cpu, abi.evalCall(id, inputs)), 0); },
    async step(cpu, id, state, inputs) {
      const h = await call(cpu, abi.stepCall(id, state, inputs));
      return { newState: abi.decodeBytesAt(h, 0), outputs: abi.decodeBytesAt(h, 1) };
    },
  };
}
