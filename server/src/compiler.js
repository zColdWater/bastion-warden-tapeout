// Policy compiler: boolean expressions -> TAP-02 NAND netlist, ready for TapeOut `tapeout(netlist, nIn, nOut)`.
// Grammar (precedence low -> high):  expr := or ;  or := xor ('|' xor)* ;  xor := and ('^' and)* ;
//                                     and := unary ('&' unary)* ;  unary := '!' unary | atom ;
//                                     atom := IDENT | '0' | '1' | '(' expr ')'
// Every output is placed in the final nOut signals as TAP-02 section 4 requires.

import { NAND, encode, load, beat, bytesToHex } from './tap02.js';

function tokenize(src) {
  const toks = [];
  const re = /\s*(?:([A-Za-z_][A-Za-z0-9_]*)|([01])|([!&|^()]))/y;
  let m;
  let pos = 0;
  while (pos < src.length) {
    if (/^\s*$/.test(src.slice(pos))) break;
    re.lastIndex = pos;
    m = re.exec(src);
    if (!m) throw new SyntaxError(`unexpected character at ${pos}: '${src[pos]}'`);
    pos = re.lastIndex;
    if (m[1]) toks.push({ t: 'id', v: m[1] });
    else if (m[2]) toks.push({ t: 'const', v: Number(m[2]) });
    else toks.push({ t: m[3] });
  }
  return toks;
}

function parse(src) {
  const toks = tokenize(src);
  let i = 0;
  const peek = () => toks[i];
  const eat = (t) => { if (!toks[i] || toks[i].t !== t) throw new SyntaxError(`expected '${t}'`); return toks[i++]; };
  const bin = (sub, op, kind) => () => {
    let left = sub();
    while (peek() && peek().t === op) { i++; left = { k: kind, a: left, b: sub() }; }
    return left;
  };
  const unary = () => {
    if (peek() && peek().t === '!') { i++; return { k: 'not', a: unary() }; }
    const tk = peek();
    if (!tk) throw new SyntaxError('unexpected end of expression');
    if (tk.t === 'id') { i++; return { k: 'var', v: tk.v }; }
    if (tk.t === 'const') { i++; return { k: 'const', v: tk.v }; }
    if (tk.t === '(') { i++; const e = orE(); eat(')'); return e; }
    throw new SyntaxError(`unexpected token '${tk.t}'`);
  };
  const andE = bin(unary, '&', 'and');
  const xorE = bin(andE, '^', 'xor');
  const orE = bin(xorE, '|', 'or');
  const ast = orE();
  if (i !== toks.length) throw new SyntaxError(`trailing tokens after position ${i}`);
  return ast;
}

/**
 * compilePolicy({ inputs: ['a','b',...], outputs: [{ name, expr }] })
 * -> { netlist (Uint8Array), netlistHex, nIn, nOut, gates, inputs, outputs }
 */
export function compilePolicy(spec) {
  const inputs = spec.inputs;
  const outputs = spec.outputs;
  if (!Array.isArray(inputs) || !Array.isArray(outputs) || outputs.length === 0) throw new Error('spec needs inputs[] and outputs[]');
  if (new Set(inputs).size !== inputs.length) throw new Error('duplicate input names');
  const nIn = inputs.length;
  const idx = new Map(inputs.map((n, k) => [n, 2 + k]));
  const els = [];
  const memo = new Map(); // structural hashing of NAND(a,b)
  const nand = (a, b) => {
    const [x, y] = a <= b ? [a, b] : [b, a];
    const key = `${x},${y}`;
    if (memo.has(key)) return memo.get(key);
    const s = 2 + nIn + els.length;
    els.push({ op: NAND, ins: [x, y], nOut: 1 });
    memo.set(key, s);
    return s;
  };
  const not = (a) => (a === 0 ? 1 : a === 1 ? 0 : nand(a, a));
  const and = (a, b) => (a === 0 || b === 0 ? 0 : a === 1 ? b : b === 1 ? a : not(nand(a, b)));
  const or = (a, b) => (a === 1 || b === 1 ? 1 : a === 0 ? b : b === 0 ? a : nand(not(a), not(b)));
  const xor = (a, b) => {
    if (a === 0) return b; if (b === 0) return a;
    if (a === 1) return not(b); if (b === 1) return not(a);
    const t = nand(a, b);
    return nand(nand(a, t), nand(b, t));
  };
  const emit = (n) => {
    switch (n.k) {
      case 'var': if (!idx.has(n.v)) throw new Error(`unknown input '${n.v}'`); return idx.get(n.v);
      case 'const': return n.v;
      case 'not': return not(emit(n.a));
      case 'and': return and(emit(n.a), emit(n.b));
      case 'or': return or(emit(n.a), emit(n.b));
      case 'xor': return xor(emit(n.a), emit(n.b));
      default: throw new Error('bad node');
    }
  };
  const roots = outputs.map((o) => emit(parse(o.expr)));
  // Inverted copies first, then re-inverted copies: the last nOut signals are exactly the outputs, in order.
  // Constants are realised with NAND over the constant signals (NAND(1,1)=0, NAND(0,0)=1).
  const inv = roots.map((r) => (r === 0 ? 1 : r === 1 ? 0 : null));
  const invSig = roots.map((r, k) => (inv[k] === null ? nand(r, r) : inv[k]));
  for (const s of invSig) els.push({ op: NAND, ins: [s, s], nOut: 1 }); // fresh and contiguous, never memoised
  const netlist = encode(els);
  return {
    netlist,
    netlistHex: bytesToHex(netlist),
    nIn,
    nOut: outputs.length,
    gates: els.length,
    inputs: inputs.slice(),
    outputs: outputs.map((o) => ({ name: o.name, expr: o.expr })),
  };
}

/** Evaluate a parsed expression directly (the specification side of spec-conformance checks). */
export function evalExpr(expr, env) {
  const go = (n) => {
    switch (n.k) {
      case 'var': if (!(n.v in env)) throw new Error(`unknown input '${n.v}'`); return env[n.v] ? 1 : 0;
      case 'const': return n.v;
      case 'not': return 1 - go(n.a);
      case 'and': return go(n.a) & go(n.b);
      case 'or': return go(n.a) | go(n.b);
      case 'xor': return go(n.a) ^ go(n.b);
      default: throw new Error('bad node');
    }
  };
  return go(parse(expr));
}

/** Exhaustively check that a netlist implements the spec (nIn <= 16). Returns mismatches. */
export function checkConformance(spec, netlist) {
  const nIn = spec.inputs.length;
  if (nIn > 16) throw new Error('exhaustive conformance limited to 16 inputs');
  const c = load(netlist, nIn, spec.outputs.length);
  const mismatches = [];
  for (let v = 0; v < 1 << nIn; v++) {
    const bits = spec.inputs.map((_, k) => (v >> k) & 1);
    const env = Object.fromEntries(spec.inputs.map((n, k) => [n, bits[k]]));
    const { outputs } = beat(c, [], bits);
    spec.outputs.forEach((o, k) => {
      const want = evalExpr(o.expr, env);
      if (outputs[k] !== want) mismatches.push({ input: v, output: o.name, want, got: outputs[k] });
    });
  }
  return { cases: 1 << nIn, mismatches };
}

// The ShipBastion agent guardrail policy. Input bit order is the ABI between BastionGuard.sol and the circuit.
export const BASTION_POLICY = Object.freeze({
  name: 'shipbastion-agent-guard-v1',
  inputs: ['allowlisted', 'withinTxCap', 'withinDailyCap', 'cosigned', 'highValue', 'targetAudited', 'selectorAllowed', 'paused'],
  outputs: [
    { name: 'ALLOW', expr: 'allowlisted & withinTxCap & withinDailyCap & targetAudited & selectorAllowed & !paused & (!highValue | cosigned)' },
    { name: 'ESCALATE', expr: 'allowlisted & withinTxCap & withinDailyCap & targetAudited & selectorAllowed & !paused & highValue & !cosigned' },
  ],
});
