// Regression tests for the Agent Guard race condition seen while recording the demo:
// rapid input fired overlapping on-chain eval requests and a stale ALLOW response overwrote a newer DENY.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createLatest, withSignal } from '../src/latest.js';
import { createRpc } from '../src/xlayer.js';
import { decide } from '../src/guard.js';
import { compilePolicy, BASTION_POLICY } from '../src/compiler.js';
import { fakeClient, CPU_A } from './fakechain.js';

const POLICY = compilePolicy(BASTION_POLICY);
const T = '0x1111111111111111111111111111111111111111';
const CFG = { allowlist: [T], auditedTargets: [T], allowedSelectors: [], perTxCap: '1000', dailyCap: '5000', spentToday: '0', highValueThreshold: '500', paused: false, cosigned: false };
const ACTION = { target: T, value: '100', selector: '0xa9059cbb' };

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((ok, no) => { resolve = ok; reject = no; });
  return { promise, resolve, reject };
}

/** On-chain client whose eval responses are released manually, in any order. */
function gatedClient() {
  const base = fakeClient({ circuits: { [`${CPU_A}#6`]: { netlist: POLICY.netlistHex, nIn: 8, nOut: 2 } } });
  const pending = [];
  const client = {
    ...base,
    async eval(cpu, id, inputs) {
      const real = await base.eval(cpu, id, inputs);
      const gate = deferred();
      pending.push({ inputs: [...inputs], release: () => gate.resolve(real), fail: (e) => gate.reject(e) });
      return gate.promise;
    },
  };
  return { client, pending };
}

test('race: a stale ALLOW (older input) never overwrites a newer DENY when responses arrive out of order', async () => {
  const latest = createLatest();
  const { client, pending } = gatedClient();
  const shown = [];
  const render = (r) => shown.push(r.decision);
  const onchain = { client, processor: CPU_A, circuitId: 6 };
  // Input 1: 0x67 -> ALLOW. Input 2 (typed a moment later): paused -> 0xe7 -> DENY.
  const first = latest.run(() => decide(ACTION, CFG, onchain), render);
  await new Promise((ok) => setImmediate(ok));
  const second = latest.run(() => decide(ACTION, { ...CFG, paused: true }, onchain), render);
  await new Promise((ok) => setImmediate(ok));
  assert.equal(pending.length, 2);
  assert.deepEqual(pending.map((p) => p.inputs[0]), [0x67, 0xe7]);
  // The network answers the NEWER request first and the OLDER one last (the bug's ordering).
  pending[1].release();
  const r2 = await second;
  pending[0].release();
  const r1 = await first;
  assert.equal(r2.stale, false);
  assert.equal(r2.value.decision, 'DENY');
  assert.equal(r1.stale, true, 'the older response must be discarded');
  assert.deepEqual(shown, ['DENY'], 'ALLOW must never be rendered after DENY');
});

test('race: in-order responses also end on the newest decision; every superseded request is dropped', async () => {
  const latest = createLatest();
  const { client, pending } = gatedClient();
  const shown = [];
  const onchain = { client, processor: CPU_A, circuitId: 6 };
  const inputs = [{ ...CFG, paused: true }, CFG, { ...CFG, cosigned: false }, { ...CFG, allowlist: [] }];
  const runs = [];
  for (const cfg of inputs) {
    runs.push(latest.run(() => decide(ACTION, cfg, onchain), (r) => shown.push(r.decision)));
    await new Promise((ok) => setImmediate(ok));
  }
  // Release in a shuffled order.
  for (const k of [2, 0, 3, 1]) pending[k].release();
  const res = await Promise.all(runs);
  assert.deepEqual(res.map((r) => r.stale), [true, true, true, false]);
  assert.deepEqual(shown, ['DENY'], 'only the last input (target not allowlisted -> DENY) is shown');
  assert.equal(latest.latest, 4);
});

test('race: errors from superseded requests are swallowed, errors from the newest request are reported', async () => {
  const latest = createLatest();
  const errors = [];
  const old = deferred();
  const p1 = latest.run(() => old.promise, () => assert.fail('stale apply'), (e) => errors.push(e.message));
  const p2 = latest.run(async () => { throw new Error('newest failed'); }, () => assert.fail('no apply on error'), (e) => errors.push(e.message));
  old.reject(new Error('stale failure'));
  assert.equal((await p1).stale, true);
  assert.equal((await p2).stale, false);
  assert.deepEqual(errors, ['newest failed']);
});

test('race: begin() aborts the previous request signal (AbortController) and tickets are monotonic', () => {
  const latest = createLatest();
  const a = latest.begin();
  const b = latest.begin();
  assert.equal(a.signal.aborted, true);
  assert.equal(b.signal.aborted, false);
  assert.ok(b.id > a.id);
  assert.equal(a.isCurrent(), false);
  assert.equal(b.isCurrent(), true);
});

test('race: a superseded on-chain eth_call is cancelled at the transport and never retried', async () => {
  let calls = 0;
  const hanging = createRpc({
    urls: ['a', 'b'],
    fetchImpl: (url, init) => new Promise((ok, no) => {
      calls++;
      init.signal.addEventListener('abort', () => no(Object.assign(new Error('aborted'), { name: 'AbortError' })));
    }),
  });
  const latest = createLatest();
  const t1 = latest.begin();
  const inflight = withSignal(hanging, t1.signal).request('eth_call', [{ to: CPU_A, data: '0x' }, 'latest']);
  latest.begin(); // newer input arrives
  await assert.rejects(inflight, (e) => e.name === 'AbortError');
  assert.equal(calls, 1, 'no failover retry after an abort');
  // An already-aborted signal does not even reach fetch.
  await assert.rejects(withSignal(hanging, t1.signal).request('eth_chainId', []), (e) => e.name === 'AbortError');
  assert.equal(calls, 1);
});

test('rpc transport: new read-only methods allowed, writes still refused', async () => {
  const seen = [];
  const rpc = createRpc({ urls: ['a'], fetchImpl: async (u, init) => { seen.push(JSON.parse(init.body).method); return { status: 200, json: async () => ({ result: null }) }; } });
  await rpc.request('eth_getTransactionReceipt', ['0x' + '00'.repeat(32)]);
  await rpc.request('eth_getLogs', [{}]);
  assert.deepEqual(seen, ['eth_getTransactionReceipt', 'eth_getLogs']);
  for (const m of ['eth_sendRawTransaction', 'eth_sendTransaction', 'eth_sign', 'personal_sign', 'eth_signTypedData_v4']) {
    await assert.rejects(rpc.request(m, []), /refusing non read-only/);
  }
});
