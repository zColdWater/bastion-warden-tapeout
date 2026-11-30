// TAP-02 "Circuit Netlist Format and Evaluation Semantics" -- JavaScript port.
// Mirrors the MIT reference implementation (TapeOutProtocol/TAPs assets/tap-02/reference.py)
// and is checked byte-for-byte against the official vectors.json in the test suite.
// Isomorphic: runs in Node >= 18 and in modern browsers (no dependencies).

export const NAND = 0x00;
export const LATCH = 0x01;
export const REF = 0x02;
export const MAX_SIGNALS = 1 << 24;
export const MAX_PINS = 1 << 16;
export const MAX_GATES = 2 ** 32 - 1;

export class IllFormed extends Error {
  constructor(message) {
    super(message);
    this.name = 'IllFormed';
  }
}

export function hexToBytes(hex) {
  let h = String(hex || '').trim();
  if (h.startsWith('0x') || h.startsWith('0X')) h = h.slice(2);
  if (h.length % 2 !== 0) throw new Error('odd-length hex');
  if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error('invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes, prefix = true) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return prefix ? '0x' + s : s;
}

const u24 = (d, p) => (d[p] << 16) | (d[p + 1] << 8) | d[p + 2];

/** Decode records (TAP-02 section 2). Lengths are checked before every read (section 7.2). */
export function decode(data, nIn) {
  const els = [];
  let p = 0;
  let next = 2 + nIn;
  // take(k): reserve k bytes, failing with the reference implementation's message (reference.py `take`).
  const take = (k) => {
    if (p + k > data.length) throw new IllFormed(`truncated record at byte ${p}`);
    const at = p;
    p += k;
    return at;
  };
  const rd24 = () => u24(data, take(3));
  while (p < data.length) {
    const at = take(1);
    const op = data[at];
    let e;
    if (op === NAND) {
      const a = rd24();
      e = { op, ins: [a, rd24()], nOut: 1 };
    } else if (op === LATCH) {
      e = { op, ins: [rd24()], nOut: 1 };
    } else if (op === REF) {
      const c = take(20);
      const cpu = '0x' + bytesToHex(data.subarray(c, c + 20), false);
      const q = take(8);
      let cid = 0n;
      for (let i = 0; i < 8; i++) cid = (cid << 8n) | BigInt(data[q + i]);
      const ni = data[take(1)];
      const no = data[take(1)];
      const ins = [];
      for (let i = 0; i < ni; i++) ins.push(rd24());
      e = { op, ins, cpu, cid, nOut: no };
    } else {
      throw new IllFormed(`unknown opcode 0x${op.toString(16).padStart(2, '0')} at byte ${at}`);
    }
    e.firstOut = next;
    e.offset = at;
    next += e.nOut;
    els.push(e);
  }
  return els;
}

export function encode(els) {
  const out = [];
  const push24 = (v) => out.push((v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
  for (const e of els) {
    out.push(e.op);
    if (e.op === REF) {
      const cpu = hexToBytes(e.cpu);
      out.push(...cpu);
      let cid = BigInt(e.cid);
      const idb = new Array(8);
      for (let i = 7; i >= 0; i--) { idb[i] = Number(cid & 0xffn); cid >>= 8n; }
      out.push(...idb, e.ins.length, e.nOut);
    }
    for (const s of e.ins) push24(s);
  }
  return Uint8Array.from(out);
}

const refKey = (cpu, cid) => `${String(cpu).toLowerCase()}#${BigInt(cid)}`;

/**
 * Decode and check well-formedness (TAP-02 section 3).
 * resolve(cpu, cid) -> Circuit | null, used for REF targets.
 */
export function load(data, nIn, nOut, resolve = null) {
  const els = decode(data, nIn);
  const nSig = 2 + nIn + els.reduce((a, e) => a + e.nOut, 0);
  if (nSig > MAX_SIGNALS) throw new IllFormed('more than 2^24 signals');
  if (!(nIn >= 0 && nIn <= MAX_PINS && nOut >= 1 && nOut <= MAX_PINS)) throw new IllFormed('nIn/nOut out of range');
  if (nSig - 2 - nIn < nOut) throw new IllFormed('too few signals for outputs');
  const c = { nIn, nOut, elements: els, nSignals: nSig, subs: new Map(), nState: 0, nGates: 0, stateBase: [] };
  for (const e of els) {
    for (const s of e.ins) {
      const limit = e.op === LATCH ? nSig : e.firstOut;
      if (s >= limit) throw new IllFormed(`signal ${s} referenced by element at ${e.firstOut} is not available`);
    }
    c.stateBase.push(c.nState);
    if (e.op === LATCH) {
      c.nState += 1;
    } else if (e.op === REF) {
      if (!resolve) throw new IllFormed('REF without a resolver');
      const sub = resolve(e.cpu, e.cid);
      if (!sub) throw new IllFormed('REF target is not a circuit of a registered processor');
      if (sub.nIn !== e.ins.length || sub.nOut !== e.nOut) throw new IllFormed('REF arity does not match the target circuit');
      if (sub.nState > MAX_SIGNALS) throw new IllFormed('REF size');
      c.subs.set(refKey(e.cpu, e.cid), sub);
      c.nState += sub.nState;
      c.nGates += sub.nGates;
    }
  }
  c.nGates += els.filter((e) => e.op !== REF).length;
  if (c.nState > MAX_SIGNALS || c.nGates > MAX_GATES) throw new IllFormed('size overflow');
  return c;
}

/** One beat (TAP-02 section 4). Returns { newState, outputs } as bit arrays. */
export function beat(c, state, inputs) {
  if (state.length !== c.nState || inputs.length !== c.nIn) throw new Error('state/input length mismatch');
  const a = [0, 1, ...inputs];
  const newState = state.slice();
  c.elements.forEach((e, i) => {
    const base = c.stateBase[i];
    if (e.op === NAND) a.push(1 - (a[e.ins[0]] & a[e.ins[1]]));
    else if (e.op === LATCH) a.push(state[base]);
    else {
      const sub = c.subs.get(refKey(e.cpu, e.cid));
      const r = beat(sub, state.slice(base, base + sub.nState), e.ins.map((s) => a[s]));
      for (let k = 0; k < sub.nState; k++) newState[base + k] = r.newState[k];
      a.push(...r.outputs);
    }
  });
  c.elements.forEach((e, i) => {
    if (e.op === LATCH) newState[c.stateBase[i]] = a[e.ins[0]];
  });
  return { newState, outputs: a.slice(a.length - c.nOut) };
}

/** LSB-first packing (TAP-02 section 5). */
export function pack(bits) {
  const out = new Uint8Array((bits.length + 7) >> 3);
  bits.forEach((v, i) => { if (v) out[i >> 3] |= 1 << (i & 7); });
  return out;
}

/** Lenient unpacking exactly as the deployed evaluator reads inputs and state. */
export function unpack(data, n) {
  const bits = new Array(n);
  for (let i = 0; i < n; i++) bits[i] = (i >> 3) < data.length ? (data[i >> 3] >> (i & 7)) & 1 : 0;
  return bits;
}

/** Structural statistics used by the risk engine. */
export function stats(c) {
  const counts = { nand: 0, latch: 0, ref: 0 };
  for (const e of c.elements) counts[e.op === NAND ? 'nand' : e.op === LATCH ? 'latch' : 'ref'] += 1;
  // Critical path depth over NAND/REF (LATCH outputs start a new path: they are state, not combinational).
  const depth = new Array(c.nSignals).fill(0);
  let maxDepth = 0;
  for (const e of c.elements) {
    let d = 0;
    if (e.op === NAND) d = Math.max(depth[e.ins[0]], depth[e.ins[1]]) + 1;
    else if (e.op === REF) d = Math.max(0, ...e.ins.map((s) => depth[s])) + 1;
    for (let k = 0; k < e.nOut; k++) depth[e.firstOut + k] = d;
    if (d > maxDepth) maxDepth = d;
  }
  // Inputs that never influence any output (dead pins) and constant outputs.
  const used = new Uint8Array(c.nSignals);
  const outStart = c.nSignals - c.nOut;
  for (let s = outStart; s < c.nSignals; s++) used[s] = 1;
  // Backward liveness to a fixpoint (LATCH feedback may reference later signals).
  for (let changed = true; changed;) {
    changed = false;
    for (let i = c.elements.length - 1; i >= 0; i--) {
      const e = c.elements[i];
      let live = 0;
      for (let k = 0; k < e.nOut; k++) live |= used[e.firstOut + k];
      if (!live) continue;
      for (const s of e.ins) if (!used[s]) { used[s] = 1; changed = true; }
    }
  }
  const deadInputs = [];
  for (let i = 0; i < c.nIn; i++) if (!used[2 + i]) deadInputs.push(i);
  const refs = c.elements.filter((e) => e.op === REF).map((e) => ({ cpu: e.cpu, id: e.cid.toString() }));
  return { ...counts, depth: maxDepth, deadInputs, refs, gateCount: c.nGates, nState: c.nState };
}
