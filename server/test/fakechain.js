// In-memory stand-in for createTapeOutClient(): behaves like X Layer TapeOut contracts, evaluating with TAP-02.
import { load, beat, pack, unpack, hexToBytes } from '../src/tap02.js';
import { TAPEOUT_XLAYER } from '../src/xlayer.js';

export const CPU_A = '0x00000000000000000000000000000000000000aa';
export const CPU_B = '0x00000000000000000000000000000000000000bb';
export const PROXY_CODE = '0x6080'; // placeholder code; codeHash override below

export function fakeClient({ circuits = {}, registered = [CPU_A, CPU_B], sealed = false, factoryImpl = TAPEOUT_XLAYER.factoryImplementationPublished,
  beaconImpl = TAPEOUT_XLAYER.circuitImplementation, lie = null, chainId = 196 } = {}) {
  // circuits: { 'cpu#id': { netlist: hex, nIn, nOut } }
  const key = (c, i) => `${String(c).toLowerCase()}#${BigInt(i)}`;
  const store = new Map(Object.entries(circuits).map(([k, v]) => [k.toLowerCase(), { ...v, bytes: hexToBytes(v.netlist) }]));
  const built = new Map();
  const get = (c, i) => {
    const k = key(c, i);
    const r = store.get(k);
    if (!r) throw new Error('execution reverted: no circuit');
    if (!built.has(k)) built.set(k, load(r.bytes, r.nIn, r.nOut, (cc, ii) => (store.has(key(cc, ii)) ? get(cc, ii) : null)));
    return built.get(k);
  };
  const deployments = { ...TAPEOUT_XLAYER, processorProxyCodeHash: '0x' + '11'.repeat(32) };
  return {
    deployments,
    block: '0x1',
    calls: 0,
    async chainId() { return chainId; },
    async blockNumber() { return 1; },
    async cpuCount() { return registered.length; },
    async cpuAt(i) { return registered[i]; },
    async isCPU(c) { return registered.map((x) => x.toLowerCase()).includes(String(c).toLowerCase()); },
    async factorySealed() { return sealed; },
    async factoryOwner() { return '0x' + '00'.repeat(19) + '01'; },
    async factoryImplementation() { return factoryImpl; },
    async beaconImplementation() { return beaconImpl; },
    async code() { return null; },
    async processorName() { return 'Fake'; },
    async nextId() { return 2; },
    async tapeoutFee() { return '1300000000000000'; },
    async ownerOf() { return '0x' + '00'.repeat(19) + '02'; },
    async circuitInfo(c, i) { const x = get(c, i); return { nIn: x.nIn, nOut: x.nOut, nState: x.nState, gateCount: x.nGates }; },
    async netlist(c, i) { get(c, i); return store.get(key(c, i)).bytes; },
    async eval(c, i, inputs) {
      this.calls++;
      const x = get(c, i);
      if (x.nState > 0) throw new Error('execution reverted: has latch: use step');
      const out = beat(x, [], unpack(inputs, x.nIn)).outputs;
      if (lie) out[0] ^= 1;
      return pack(out);
    },
    async step(c, i, state, inputs) {
      const x = get(c, i);
      const r = beat(x, unpack(state, x.nState), unpack(inputs, x.nIn));
      return { newState: pack(r.newState), outputs: pack(r.outputs) };
    },
  };
}
