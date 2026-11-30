import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { PassThrough } from 'node:stream';
import { createMcpHandler, serveStdio } from '../src/mcp.js';
import { createApp } from '../src/http.js';
import { buildTools } from '../src/tools.js';
import { createRpc } from '../src/xlayer.js';
import { fakeClient, CPU_A } from './fakechain.js';

const XOR = '0x00000002000003000000020000040000000300000400000005000006';
const tools = buildTools({ makeClient: async () => fakeClient({ circuits: { [`${CPU_A}#1`]: { netlist: XOR, nIn: 2, nOut: 1 } } }) });
const handle = createMcpHandler(tools);

test('mcp: initialize, tools/list, notifications', async () => {
  const init = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  assert.equal(init.result.serverInfo.name, 'bastion-warden');
  assert.ok(init.result.capabilities.tools);
  assert.equal(await handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  const list = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = list.result.tools.map((t) => t.name);
  for (const n of ['tapeout_protocol_status', 'tapeout_audit_circuit', 'tapeout_compile_policy', 'tapeout_simulate', 'tapeout_eval_onchain', 'bastion_preflight_action', 'tapeout_list_processors']) assert.ok(names.includes(n), n);
  for (const t of list.result.tools) assert.equal(t.inputSchema.type, 'object');
});

test('mcp: tools/call audit, compile, simulate, eval, status, preflight', async () => {
  const call = async (name, args) => (await handle({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } })).result;
  const audit = await call('tapeout_audit_circuit', { processor: CPU_A, circuitId: 1 });
  assert.equal(audit.isError, false);
  assert.equal(audit.structuredContent.verdict, 'PASS');
  assert.deepEqual(audit.structuredContent.attestation.args.slice(2, 4), [1, 0]);
  const comp = await call('tapeout_compile_policy', {});
  assert.equal(comp.structuredContent.nIn, 8);
  assert.equal(comp.structuredContent.conformance.mismatches.length, 0);
  assert.match(comp.structuredContent.tapeout.castCommand, /^cast send <PROCESSOR> "tapeout\(bytes,uint32,uint32\)" 0x/);
  const sim = await call('tapeout_simulate', { netlistHex: XOR, nIn: 2, nOut: 1, inputsHex: '0x01' });
  assert.equal(sim.structuredContent.outputsHex, '0x01');
  const ev = await call('tapeout_eval_onchain', { processor: CPU_A, circuitId: 1, inputsHex: '0x03' });
  assert.equal(ev.structuredContent.outputsHex, '0x00');
  const st = await call('tapeout_protocol_status', {});
  assert.equal(st.structuredContent.chainId, 196);
  const pf = await call('bastion_preflight_action', { action: { target: '0x' + '11'.repeat(20), value: '1' }, config: { allowlist: [], perTxCap: '10', dailyCap: '10' } });
  assert.equal(pf.structuredContent.decision, 'DENY');
});

test('mcp: errors', async () => {
  const unknown = await handle({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'nope' } });
  assert.equal(unknown.error.code, -32602);
  const bad = await handle({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'tapeout_simulate', arguments: { netlistHex: '0x03', nIn: 1, nOut: 1 } } });
  assert.equal(bad.result.isError, true);
  assert.equal((await handle({ jsonrpc: '2.0', id: 6, method: 'what' })).error.code, -32601);
});

test('mcp: stdio framing (newline-delimited JSON-RPC)', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  serveStdio(handle, input, output);
  const got = new Promise((ok) => output.once('data', (d) => ok(JSON.parse(String(d)))));
  input.write('{"jsonrpc":"2.0","id":9,"method":"ping"}\n');
  assert.deepEqual(await got, { jsonrpc: '2.0', id: 9, result: {} });
});

test('rpc transport refuses any state-changing method', async () => {
  const rpc = createRpc({ fetchImpl: async () => { throw new Error('should not be called'); } });
  await assert.rejects(rpc.request('eth_sendRawTransaction', ['0x']), /refusing non read-only/);
  await assert.rejects(rpc.request('eth_sendTransaction', [{}]), /refusing non read-only/);
});

test('rpc transport: reverts are not retried, rate limits fail over', async () => {
  let n = 0;
  const revert = createRpc({ urls: ['a', 'b'], fetchImpl: async () => { n++; return { status: 200, json: async () => ({ error: { code: 3, message: 'execution reverted: no circuit' } }) }; } });
  await assert.rejects(revert.request('eth_call', [{}, 'latest']), /no circuit/);
  assert.equal(n, 1);
  let m = 0;
  const flaky = createRpc({ urls: ['a', 'b'], fetchImpl: async () => (++m === 1 ? { status: 429, json: async () => ({ message: 'rate' }) } : { status: 200, json: async () => ({ result: '0xc4' }) }) });
  assert.equal(await flaky.request('eth_chainId', []), '0xc4');
});

test('http: health, tools, tool call, static files and traversal protection', async () => {
  const srv = createServer(createApp(tools));
  await new Promise((ok) => srv.listen(0, ok));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    assert.equal((await (await fetch(`${base}/api/health`)).json()).chain.chainId, 196);
    assert.ok((await (await fetch(`${base}/api/tools`)).json()).length >= 7);
    const r = await fetch(`${base}/api/tools/tapeout_simulate`, { method: 'POST', body: JSON.stringify({ netlistHex: XOR, nIn: 2, nOut: 1, inputsHex: '0x02' }) });
    assert.equal((await r.json()).outputsHex, '0x01');
    assert.equal((await fetch(`${base}/api/tools/tapeout_simulate`, { method: 'POST', body: '{bad' })).status, 400);
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /Bastion Warden/);
    assert.equal((await fetch(`${base}/core/tap02.js`)).status, 200);
    assert.notEqual((await fetch(`${base}/core/..%2f..%2fREADME.md`)).status, 200);
    assert.notEqual((await fetch(`${base}/..%2fserver%2fpackage.json`)).status, 200);
  } finally {
    srv.close();
  }
});
