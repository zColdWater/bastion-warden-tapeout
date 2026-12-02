// Bastion Warden web UI. Runs fully in the browser against X Layer RPC (read-only),
// reusing the exact same modules as the server, MCP tools and tests (served at ./core/).
//
// Every async handler that can be re-triggered by rapid input goes through createLatest(): a newer request
// aborts the in-flight RPC calls of the older one and stale responses are dropped, so a slow ALLOW for an old
// input can never overwrite the DENY of a newer input (see server/test/latest.test.js).

import { createRpc, createTapeOutClient, XLAYER } from './core/xlayer.js';
import { auditCircuit, VERDICT_CODE } from './core/audit.js';
import { compilePolicy, checkConformance, BASTION_POLICY } from './core/compiler.js';
import { decide, INPUT_BITS } from './core/guard.js';
import { protocolStatus, listProcessors } from './core/tools.js';
import { sha256, keccak256, selector } from './core/hash.js';
import { createLatest, withSignal } from './core/latest.js';
import { breakerBeat } from './core/breaker.js';
import { BASTION_XLAYER, createRegistryClient, loadLeaderboard } from './core/registry.js';

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (a) => (a && a.length > 14 ? `${a.slice(0, 8)}...${a.slice(-6)}` : a || '');
const explorerAddr = (a) => `${XLAYER.explorer}/address/${a}`;
const explorerTx = (h) => `${XLAYER.explorer}/tx/${h}`;
const link = (a) => `<a class="mono" href="${esc(explorerAddr(a))}" target="_blank" rel="noopener">${esc(short(a))}</a>`;
const txLink = (h, text) => `<a class="mono" href="${esc(explorerTx(h))}" target="_blank" rel="noopener">${esc(text || short(h))}</a>`;
const num = (n) => Number(n).toLocaleString('en-US');
const rpc = createRpc();
/** TapeOut client pinned to the current block; its RPC calls are cancelled when `signal` aborts. */
const pinned = async (signal) => {
  const r = withSignal(rpc, signal);
  return createTapeOutClient(r, { block: await r.request('eth_blockNumber', []) });
};
const isAbort = (e) => e && e.name === 'AbortError';

const POLICY = { cpu: BASTION_XLAYER.policyProcessor, id: BASTION_XLAYER.policyCircuitId };
const BREAKER = { cpu: BASTION_XLAYER.breakerProcessor, id: BASTION_XLAYER.breakerCircuitId };

// Live circuits on X Layer (ours first, then ecosystem circuits audited and attested in BastionRegistry).
const PRESETS = [
  { label: 'ShipBastion policy #215/6 (ours)', cpu: POLICY.cpu, id: POLICY.id },
  { label: 'ShipBastion breaker #215/7 (ours, LATCH)', cpu: BREAKER.cpu, id: BREAKER.id },
  { label: 'OnlyTestXLayer #1 (XOR)', cpu: '0x839bdd6fa7a66416a609a735e11de5411b98574e', id: 1 },
  { label: 'OnlyTestXLayer #4 (sequential)', cpu: '0x839bdd6fa7a66416a609a735e11de5411b98574e', id: 4 },
  { label: 'TapeOk #3 (9 in / 5 out)', cpu: '0xc87e52ee14a51b6ec9ddcb23a9c0aaf498515123', id: 3 },
  { label: 'OrderGuard #22 (dead pins)', cpu: '0x57f319cf056f72f48cf1dbb670f2a3db007aa355', id: 22 },
  { label: 'PolicyRouter #4 (constant output)', cpu: '0x11ff9976c86e4c868a803bc9b5e1ba7749226f99', id: 4 },
  { label: 'My 4004 #4 (1,204 gates)', cpu: '0x526b96238cc418d909005e2e2d79e327da4bd0f7', id: 4 },
];

// ---------------------------------------------------------------- tabs
function showTab(name) {
  document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x.dataset.tab === name));
  document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${name}`));
}
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));
const scrollToTabs = () => document.querySelector('.tabs').scrollIntoView({ behavior: 'smooth', block: 'start' });

// ---------------------------------------------------------------- network badge
(async () => {
  try {
    const c = await pinned();
    const [id, n] = await Promise.all([c.chainId(), c.cpuCount()]);
    $('netDot').classList.add(id === 196 ? 'ok' : 'bad');
    $('netLabel').textContent = `X Layer ${id} - block ${parseInt(c.block, 16).toLocaleString('en-US')} - ${n} TapeOut processors`;
  } catch (e) {
    $('netDot').classList.add('bad');
    $('netLabel').textContent = `RPC unreachable: ${e.message}`;
  }
})();

// ---------------------------------------------------------------- judge proof bar (every badge re-verified live)
const GUARD_SEL = { processor: selector('processor()'), policyId: selector('policyId()'), policyStatus: selector('policyStatus()') };
const DECISION_TOPIC = keccak256('Decision(bytes32,address,uint256,bytes1,bytes1,bool,bool)');
const word = (hex, i) => hex.replace(/^0x/, '').slice(i * 64, i * 64 + 64);

function setBadge(id, ok, text, extra) {
  const el = $(id);
  el.classList.remove('ok', 'bad');
  el.classList.add(ok ? 'ok' : 'bad');
  el.querySelector('[data-dot]').className = `dot ${ok ? 'ok' : 'bad'}`;
  el.querySelector('[data-status]').textContent = text;
  if (extra) el.querySelector('[data-sourcify]').textContent = extra;
}

async function sourcifyMatch(address) {
  try {
    const r = await fetch(`${BASTION_XLAYER.sourcifyApi}/${address}`, { cache: 'no-cache' });
    const j = await r.json();
    return j.match || j.runtimeMatch || 'not verified';
  } catch {
    return 'unreachable';
  }
}

async function verifyProofBar() {
  const block = await rpc.request('eth_blockNumber', []);
  const reg = createRegistryClient(rpc, { block });
  const call = (to, data) => rpc.request('eth_call', [{ to, data }, block]);
  const jobs = [
    (async () => {
      const s = await reg.circuitStatus(POLICY.cpu, POLICY.id);
      setBadge('pbPolicy', s === 'CLEARED', `circuitStatus ${s}`);
      return s === 'CLEARED';
    })(),
    (async () => {
      const [s, info] = await Promise.all([reg.circuitStatus(BREAKER.cpu, BREAKER.id), reg.getCircuitAttestation(BREAKER.cpu, BREAKER.id)]);
      setBadge('pbBreaker', s === 'CLEARED' && info.nState === 1, `circuitStatus ${s}`);
      $('pbBreaker').title = `1 LATCH + 4 REF to circuit 6; ${info.nState} state bit; ${info.gateCount} gates`;
      return s === 'CLEARED';
    })(),
    (async () => {
      const [n, code, sf] = await Promise.all([reg.attestationCount(), rpc.request('eth_getCode', [BASTION_XLAYER.registry, block]), sourcifyMatch(BASTION_XLAYER.registry)]);
      const ok = code.length > 2 && n > 0;
      setBadge('pbRegistry', ok, `${n} on-chain attestations`, `Sourcify: ${sf}`);
      return ok;
    })(),
    (async () => {
      const [p, id, ps, sf] = await Promise.all([
        call(BASTION_XLAYER.guard, GUARD_SEL.processor), call(BASTION_XLAYER.guard, GUARD_SEL.policyId),
        call(BASTION_XLAYER.guard, GUARD_SEL.policyStatus), sourcifyMatch(BASTION_XLAYER.guard)]);
      const cpu = '0x' + word(p, 0).slice(24);
      const pid = Number(BigInt('0x' + word(id, 0)));
      const status = Number(BigInt('0x' + word(ps, 0)));
      const ok = cpu.toLowerCase() === POLICY.cpu && pid === POLICY.id && status === 1;
      setBadge('pbGuard', ok, `policy #215/${pid} ${status === 1 ? 'CLEARED' : `status ${status}`}`, `Sourcify: ${sf}`);
      return ok;
    })(),
    (async () => {
      const rc = await rpc.request('eth_getTransactionReceipt', [BASTION_XLAYER.guardedExecuteTx]);
      const log = (rc.logs || []).find((l) => l.address.toLowerCase() === BASTION_XLAYER.guard.toLowerCase() && l.topics[0] === DECISION_TOPIC);
      const inputs = log ? '0x' + word(log.data, 1).slice(0, 2) : '?';
      const outputs = log ? '0x' + word(log.data, 2).slice(0, 2) : '?';
      const allowed = log ? BigInt('0x' + word(log.data, 3)) === 1n : false;
      const ok = Number(BigInt(rc.status)) === 1 && allowed;
      setBadge('pbExec', ok, `status ${Number(BigInt(rc.status))}: ${inputs} → ${outputs} ${allowed ? 'ALLOW' : 'not allowed'}`);
      $('pbExec').title = `Decision event in block ${num(BigInt(rc.blockNumber))}`;
      return ok;
    })(),
  ];
  const res = await Promise.allSettled(jobs);
  const okCount = res.filter((r) => r.status === 'fulfilled' && r.value).length;
  $('proofDot').className = `dot ${okCount === jobs.length ? 'ok' : 'bad'}`;
  $('proofMeta').textContent = `chainId 196 - block ${num(BigInt(block))} - ${okCount}/${jobs.length} proofs re-verified from X Layer RPC in this browser just now`;
  res.forEach((r, i) => {
    if (r.status === 'rejected') setBadge(['pbPolicy', 'pbBreaker', 'pbRegistry', 'pbGuard', 'pbExec'][i], false, `RPC error: ${r.reason.message}`);
  });
}
verifyProofBar().catch((e) => { $('proofMeta').textContent = `RPC unreachable: ${e.message}`; });

// Badge clicks on our circuits run the live audit in place (the href stays usable for "open in new tab").
for (const [id, c] of [['pbPolicy', POLICY], ['pbBreaker', BREAKER]]) {
  $(id).addEventListener('click', (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    e.preventDefault();
    openAudit(c.cpu, c.id);
  });
}

// ---------------------------------------------------------------- live registry leaderboard
const latestRegistry = createLatest();
const STATUS_CLASS = { CLEARED: 'ok', NOT_CLEARED: 'warn', NONE: 'muted', REVOKED: 'bad', NETLIST_DRIFT: 'bad', IMPLEMENTATION_DRIFT: 'bad', UNREGISTERED: 'bad' };
const shape = (a) => (a ? `${a.nIn}→${a.nOut} · ${num(a.gateCount)} gates` : '-');

function renderRegistry(lb) {
  const rank = (r) => (r.ours ? 0 : 1);
  const rows = lb.circuits.slice().sort((a, b) => rank(a) - rank(b) || ((a.event?.blockNumber ?? 0) - (b.event?.blockNumber ?? 0)));
  const seq = rows.filter((r) => r.live && r.live.nState > 0).length;
  $('regMeta').innerHTML = `<b>${lb.circuits.length} circuits</b> (${seq} sequential) + ${lb.contracts.length} contract - on-chain <code>attestationCount()</code> = ${lb.attestationCount ?? '?'}
    - ${lb.verifiedTransactions}/${lb.indexedTransactions} attestation events decoded from tx receipts${lb.complete ? ' (index complete)' : ' (newer attestations not yet indexed)'}
    - live status at block ${num(BigInt(lb.block))}`;
  $('regTable').innerHTML = `<table class="reg">
    <thead><tr><th>Circuit</th><th class="hide-sm">Shape</th><th>Verdict</th><th>Live status</th><th class="hide-sm">Attest block</th></tr></thead>
    <tbody>${rows.map((r) => {
      const ev = r.event || {};
      const st = r.live?.status || (r.error ? 'ERROR' : '?');
      const tags = `${r.ours ? '<span class="tag">ours</span>' : ''}${r.live && r.live.nState > 0 ? '<span class="tag latch-tag">latch</span>' : ''}`;
      return `<tr data-cpu="${esc(r.processor)}" data-id="${esc(r.circuitId)}" title="${esc(`${r.processor} circuit ${r.circuitId} - click to re-run the audit live`)}">
        <td class="c-name"><b>${esc(r.label)}</b>${tags}</td>
        <td class="hide-sm small nowrap">${esc(shape(r.live))}</td>
        <td class="nowrap"><span class="vb ${esc(ev.verdict || '')}">${esc(ev.verdict || '?')}</span> <span class="muted small">${esc(ev.riskScore ?? '')}</span></td>
        <td class="nowrap"><span class="st-pill ${STATUS_CLASS[st] || 'bad'}">${esc(st)}</span>${r.eventVerified ? '' : ' <span class="err small">event?</span>'}</td>
        <td class="hide-sm small nowrap">${r.tx ? txLink(r.tx, num(ev.blockNumber ?? r.block)) : '-'}</td>
      </tr>`;
    }).join('')}</tbody></table>
    <p class="muted small legend">Verdict and risk are decoded from each CircuitAttested event; live status is re-derived on-chain by circuitStatus(). PASS / WARN with risk &lt;= 30 is CLEARED as decision logic, FAIL never is; a verdict rates fitness as agent decision logic (dead pins, constant outputs, on-chain eval/step vs TAP-02), not the author's intent. Clearance lapses automatically on netlist or TapeOut implementation drift.</p>`;
}

function loadRegistry() {
  $('regRefresh').disabled = true;
  return latestRegistry.run(async ({ signal }) => {
    const r = withSignal(rpc, signal);
    const index = await (await fetch('attestations.json', { signal, cache: 'no-cache' })).json();
    const block = await r.request('eth_blockNumber', []);
    return loadLeaderboard(r, index, { block });
  }, (lb) => { renderRegistry(lb); $('regRefresh').disabled = false; },
  (e) => { $('regMeta').innerHTML = `<span class="err">Registry read failed: ${esc(e.message)}</span>`; $('regRefresh').disabled = false; });
}
$('regRefresh').addEventListener('click', loadRegistry);
$('regTable').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-cpu]');
  if (!tr || e.target.closest('a')) return;
  openAudit(tr.dataset.cpu, Number(tr.dataset.id));
});
loadRegistry();

// ---------------------------------------------------------------- auditor
const latestAudit = createLatest();
$('presets').innerHTML = PRESETS.map((p, i) => `<button class="chip" data-i="${i}" type="button">${esc(p.label)}</button>`).join('');
$('presets').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-i]');
  if (!b) return;
  const p = PRESETS[Number(b.dataset.i)];
  $('aCpu').value = p.cpu;
  $('aId').value = p.id;
  runAudit();
});
$('auditForm').addEventListener('submit', (e) => { e.preventDefault(); runAudit(); });

function openAudit(cpu, id) {
  $('aCpu').value = cpu;
  $('aId').value = id;
  showTab('audit');
  scrollToTabs();
  return runAudit();
}

async function runAudit() {
  const out = $('auditOut');
  const btn = $('aRun');
  const cpu = $('aCpu').value.trim();
  const id = Number($('aId').value);
  const samples = Number($('aSamples').value) || 16;
  btn.disabled = true;
  out.innerHTML = '<p class="spinner">Reading circuit, REF closure and protocol state at a pinned block; replaying vectors through on-chain eval/step...</p>';
  const res = await latestAudit.run(
    async ({ signal }) => auditCircuit(await pinned(signal), cpu, id, { samples, concurrency: 4 }),
    (r) => { out.innerHTML = renderReport(r); },
    (e) => { out.innerHTML = `<p class="err">Audit failed: ${esc(e.message)}</p>`; },
  );
  if (!res.stale) btn.disabled = false;
}

function renderReport(r) {
  const f = r.facts;
  const d = f.differential;
  const findings = r.findings.map((x) => `
    <li class="s-${esc(x.severity)}"><span class="sev">${esc(x.severity)}</span><span class="layer">${esc(x.layer)} - ${esc(x.id)}</span>
      <div><b>${esc(x.title)}</b></div><p>${esc(x.detail)}</p></li>`).join('');
  const kv = (rows) => `<dl class="kv">${rows.filter(Boolean).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
  const attestCmd = `cast send ${BASTION_XLAYER.registry} "attestCircuit(address,uint256,uint8,uint8,bytes32,string)" ${r.target.processor} ${r.target.circuitId} ${VERDICT_CODE[r.verdict]} ${r.riskScore} ${r.reportHash} "<report URI>" --rpc-url ${XLAYER.rpc[0]}`;
  return `
    <div class="verdict">
      <span class="badge ${esc(r.verdict)}">${esc(r.verdict)}</span>
      <div class="metric"><b>${r.riskScore}</b><span>circuit risk (0-100)</span></div>
      <div class="metric"><b>${r.protocolScore}</b><span>protocol integrity score</span></div>
      <div class="metric"><b>${d ? `${d.agree}/${d.vectors}` : '-'}</b><span>${d ? `on-chain ${esc(d.method)} matches TAP-02${d.exhaustive ? ' (exhaustive)' : ''}` : 'differential not run'}</span></div>
      <div class="metric"><b>${(r.elapsedMs / 1000).toFixed(1)}s</b><span>at block ${esc(f.block)}</span></div>
    </div>
    ${kv([
      ['Processor', `${link(r.target.processor)} ${esc(f.processorName || '')}`],
      ['Circuit', `#${esc(r.target.circuitId)}${f.circuitOwner ? ` - owner ${link(f.circuitOwner)}` : ''}`],
      f.circuitInfo && ['Shape', esc(`${f.circuitInfo.nIn} in / ${f.circuitInfo.nOut} out / ${f.circuitInfo.nState} state bits / ${f.circuitInfo.gateCount} gates`)],
      f.structure && ['Structure', esc(`${f.structure.nand} NAND, ${f.structure.latch} LATCH, ${f.structure.ref} REF, critical path ${f.structure.depth}`)],
      f.estimatedEvalGas !== undefined && ['Est. eval gas', esc(f.estimatedEvalGas.toLocaleString('en-US'))],
      f.netlistSha256 && ['Netlist sha256', esc(f.netlistSha256)],
      ['Report sha256', esc(r.reportHash)],
      ['Factory sealed', esc(String(f.factorySealed))],
      ['Beacon implementation', f.beaconImplementation ? link(f.beaconImplementation) : '-'],
    ])}
    <ul class="findings">${findings || '<li class="s-info">No findings.</li>'}</ul>
    <div class="layer">Attest on X Layer (run by an authorised BastionRegistry auditor)</div>
    <pre>${esc(attestCmd)}</pre>
    <details><summary class="muted">Full report JSON</summary><pre>${esc(JSON.stringify(r, null, 2))}</pre></details>`;
}

// ---------------------------------------------------------------- policy studio
const latestCompile = createLatest();
function resetPolicy() {
  $('pInputs').value = BASTION_POLICY.inputs.join(', ');
  $('pOutputs').value = BASTION_POLICY.outputs.map((o) => `${o.name} = ${o.expr}`).join('\n');
}
resetPolicy();
$('pReset').addEventListener('click', () => { resetPolicy(); compileUi(); });
$('pCompile').addEventListener('click', compileUi);

function compileUi() {
  const out = $('policyOut');
  return latestCompile.run(async () => {
    const inputs = $('pInputs').value.split(',').map((s) => s.trim()).filter(Boolean);
    const outputs = $('pOutputs').value.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
      const i = l.indexOf('=');
      if (i < 1) throw new Error(`line needs NAME = expression: ${l}`);
      return { name: l.slice(0, i).trim(), expr: l.slice(i + 1).trim() };
    });
    if (inputs.length > 16) throw new Error('at most 16 inputs for exhaustive verification');
    const spec = { inputs, outputs };
    const r = compilePolicy(spec);
    const conf = checkConformance(spec, r.netlist);
    return { r, conf, hash: await sha256(r.netlist) };
  }, ({ r, conf, hash }) => {
    out.innerHTML = `
      <div class="verdict">
        <span class="badge ${conf.mismatches.length ? 'FAIL' : 'PASS'}">${conf.mismatches.length ? 'MISMATCH' : 'VERIFIED'}</span>
        <div class="metric"><b>${r.gates}</b><span>NAND gates</span></div>
        <div class="metric"><b>${conf.cases}</b><span>truth-table rows proven</span></div>
        <div class="metric"><b>~${(r.gates * 2317).toLocaleString('en-US')}</b><span>est. eval gas</span></div>
      </div>
      <dl class="kv"><dt>nIn / nOut</dt><dd>${r.nIn} / ${r.nOut}</dd><dt>Netlist bytes</dt><dd>${r.netlist.length}</dd><dt>Netlist sha256</dt><dd>${esc(hash)}</dd></dl>
      <div class="layer" style="margin-top:12px">Netlist (TAP-02 records)</div>
      <pre>${esc(r.netlistHex)}</pre>
      <div class="layer">Tape out on X Layer (manual; needs TAPEOUT_FEE and NAND transistor tokens)</div>
      <pre>${esc(`cast send <PROCESSOR> "tapeout(bytes,uint32,uint32)" ${r.netlistHex} ${r.nIn} ${r.nOut} --value <TAPEOUT_FEE> --rpc-url ${XLAYER.rpc[0]}`)}</pre>`;
  }, (e) => { out.innerHTML = `<p class="err">${esc(e.message)}</p>`; });
}
compileUi();

// ---------------------------------------------------------------- agent guard (latest-wins, abortable)
const WEI = 10n ** 18n;
const toWei = (v) => {
  const [i, f = ''] = String(v || '0').split('.');
  return BigInt(i || '0') * WEI + BigInt((f + '0'.repeat(18)).slice(0, 18) || '0');
};
const POLICY_NETLIST = compilePolicy(BASTION_POLICY).netlist;
const TARGET = '0x000000000000000000000000000000000000beef';
const latestGuard = createLatest();

function guardRequest() {
  const config = {
    allowlist: $('gAllow').checked ? [TARGET] : [],
    auditedTargets: $('gAudited').checked ? [TARGET] : [],
    allowedSelectors: $('gSel').checked ? [] : ['0xffffffff'],
    perTxCap: toWei($('gTxCap').value).toString(),
    dailyCap: toWei($('gDayCap').value).toString(),
    spentToday: toWei($('gSpent').value).toString(),
    highValueThreshold: toWei($('gHigh').value).toString(),
    cosigned: $('gCosign').checked,
    paused: $('gPaused').checked,
  };
  const action = { target: TARGET, value: toWei($('gValue').value).toString(), selector: '0xa9059cbb' };
  return { config, action, chain: $('gMode').value === 'chain', cpu: $('gCpu').value.trim(), id: Number($('gId').value) };
}

function renderGuard(r, meta) {
  const bits = INPUT_BITS.map((name, i) => `<div class="bit ${r.inputs.vector[i] ? 'on' : ''}"><b>${r.inputs.vector[i]}</b>${esc(name)}</div>`).join('');
  $('guardOut').innerHTML = `
    <h3>Circuit decision</h3>
    <div class="decision ${esc(r.decision)}">${esc(r.decision)}</div>
    <div class="muted">${esc(r.source)} - inputs ${esc(r.inputs.packed)} - outputs ALLOW=${r.outputs.ALLOW} ESCALATE=${r.outputs.ESCALATE}${meta.block ? ` - block ${num(BigInt(meta.block))}` : ''}</div>
    <div class="bits">${bits}</div>
    ${r.reasons.length ? `<ul class="reasons">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="ok">BastionGuard.execute would perform the call and record spend.</p>'}
    <p class="muted">On-chain, execute() first requires BastionRegistry.isCircuitCleared(policy): the policy circuit must carry a passing audit whose netlist sha256 and TapeOut beacon implementation are unchanged.</p>`;
}

function renderHero(r, meta) {
  const outHex = `0x0${(r.outputs.ALLOW | (r.outputs.ESCALATE << 1)).toString(16)}`;
  const expect = meta.expect ? (meta.expect === r.inputs.packed ? `<span class="ok">(preset ${esc(meta.expect)} confirmed)</span>` : `<span class="err">(expected ${esc(meta.expect)})</span>`) : '';
  $('heroOut').innerHTML = `
    <div class="hero-row"><span class="hero-decision ${esc(r.decision)}">${esc(r.decision)}</span>
      <span class="mono small">${meta.chain ? `eval(${esc(meta.id)}, ${esc(r.inputs.packed)}) -> ${esc(outHex)}` : `local TAP-02 eval ${esc(r.inputs.packed)} -> ${esc(outHex)}`}</span></div>
    <div class="muted small">${meta.chain ? `X Layer block ${num(BigInt(meta.block))} - ${Math.round(meta.ms)} ms - ` : ''}${esc(r.reasons[0] || 'all 8 facts satisfied')} ${expect}</div>`;
}

function guardUi(expect) {
  const out = $('guardOut');
  $('gChainRow').hidden = $('gMode').value !== 'chain';
  const req = guardRequest();
  if (req.chain && (!/^0x[0-9a-fA-F]{40}$/.test(req.cpu) || !req.id)) {
    latestGuard.begin(); // supersede anything in flight
    out.innerHTML = '<p class="muted">Enter the processor and circuit ID of the taped-out policy circuit.</p>';
    return Promise.resolve();
  }
  if (req.chain) {
    out.classList.add('busy');
    $('heroOut').classList.add('busy');
  }
  return latestGuard.run(async ({ signal }) => {
    const t0 = performance.now();
    if (!req.chain) return { r: await decide(req.action, req.config, { netlist: POLICY_NETLIST }), meta: { chain: false, expect } };
    const client = await pinned(signal);
    const r = await decide(req.action, req.config, { client, processor: req.cpu, circuitId: req.id });
    return { r, meta: { chain: true, block: client.block, ms: performance.now() - t0, id: req.id, expect } };
  }, ({ r, meta }) => {
    out.classList.remove('busy');
    $('heroOut').classList.remove('busy');
    renderGuard(r, meta);
    renderHero(r, meta);
  }, (e) => {
    out.classList.remove('busy');
    $('heroOut').classList.remove('busy');
    if (!isAbort(e)) out.innerHTML = `<p class="err">${esc(e.message)}</p>`;
  });
}
document.querySelectorAll('#tab-guard input, #tab-guard select').forEach((el) => el.addEventListener('input', () => guardUi()));
guardUi();

// 1-click presets: the 3 decisions of the live policy circuit, without knowing any bit layout.
const GUARD_PRESETS = {
  allow: { value: '0.01', cosign: false, paused: false, expect: '0x67' },
  escalate: { value: '0.03', cosign: false, paused: false, expect: '0x77' },
  deny: { value: '0.01', cosign: false, paused: true, expect: '0xe7' },
};
function applyGuardPreset(name) {
  const p = GUARD_PRESETS[name];
  if (!p) return Promise.resolve();
  $('gValue').value = p.value;
  $('gSpent').value = '0';
  $('gTxCap').value = '0.05';
  $('gDayCap').value = '0.2';
  $('gHigh').value = '0.02';
  $('gAllow').checked = true;
  $('gAudited').checked = true;
  $('gSel').checked = true;
  $('gCosign').checked = p.cosign;
  $('gPaused').checked = p.paused;
  $('gMode').value = 'chain';
  $('gCpu').value = POLICY.cpu;
  $('gId').value = POLICY.id;
  document.querySelectorAll('[data-preset]').forEach((b) => b.classList.toggle('picked', b.dataset.preset === name));
  return guardUi(p.expect);
}
for (const box of ['heroPresets', 'guardPresets']) {
  $(box).addEventListener('click', (e) => {
    const b = e.target.closest('button[data-preset]');
    if (b) applyGuardPreset(b.dataset.preset);
  });
}

// ---------------------------------------------------------------- stateful circuit-breaker: live step() beats
let breakerState = 0;
let beatCount = 0;
let beatQueue = Promise.resolve();
let lastBeatBlock = '0x0';
const BEATS = {
  normal: { label: 'normal action', anomaly: 0, reset: 0 },
  anomaly: { label: 'anomaly raised', anomaly: 1, reset: 0 },
  reset: { label: 'cosigner reset', anomaly: 0, reset: 1 },
};
function renderLatch() {
  $('latchPill').textContent = `TRIPPED = ${breakerState}`;
  $('latchPill').className = `latch ${breakerState ? 'on' : ''}`;
}
function runBeat(kind) {
  const b = BEATS[kind];
  // Beats are intentionally serialised (each one consumes the previous state), never dropped.
  beatQueue = beatQueue.then(async () => {
    const t0 = performance.now();
    try {
      const client = await pinned();
      const prev = breakerState;
      const r = await breakerBeat({ client, processor: BREAKER.cpu, circuitId: BREAKER.id }, prev, 0x67, b.anomaly, b.reset);
      breakerState = r.tripped;
      beatCount += 1;
      renderLatch();
      const li = document.createElement('li');
      li.title = `X Layer block ${num(BigInt(client.block))} - ${Math.round(performance.now() - t0)} ms`;
      li.innerHTML = `<span class="beat-n">#${beatCount}</span><span class="beat-l">${esc(b.label)}</span>
        <span class="mono small">step(${BREAKER.id}, ${esc(r.stateHex)}, ${esc(r.inputsHex)}) → ${esc(r.newStateHex)}</span>
        <span class="vb ${esc(r.decision)}">${esc(r.decision)}</span>`;
      lastBeatBlock = client.block;
      $('beatLog').prepend(li);
      while ($('beatLog').children.length > 6) $('beatLog').lastElementChild.remove();
      $('beatMeta').textContent = `${beatCount} live step() call${beatCount > 1 ? 's' : ''}, latest at block ${num(BigInt(lastBeatBlock))}; this page carries the 1-bit state between beats`;
    } catch (e) {
      $('beatMeta').innerHTML = `<span class="err">step() failed: ${esc(e.message)}</span>`;
    }
  });
  return beatQueue;
}
$('beatButtons').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-beat]');
  if (b) runBeat(b.dataset.beat);
});
renderLatch();

// ---------------------------------------------------------------- protocol
const latestProtocol = createLatest();
$('prRun').addEventListener('click', () => {
  const out = $('protocolOut');
  out.innerHTML = '<p class="spinner">Reading factory, beacon and ERC-1967 slots...</p>';
  return latestProtocol.run(async ({ signal }) => protocolStatus(await pinned(signal)), (s) => {
    out.innerHTML = `
      <dl class="kv">
        <dt>Chain / block</dt><dd>${s.chainId} / ${s.block}</dd>
        <dt>Processor factory</dt><dd>${link(s.factory)}</dd>
        <dt>Factory owner</dt><dd>${link(s.factoryOwner)}</dd>
        <dt>Factory implementation</dt><dd>${link(s.factoryImplementation)}</dd>
        <dt>Beacon implementation</dt><dd>${link(s.beaconImplementation)}</dd>
        <dt>Registered processors</dt><dd>${s.processors}</dd>
      </dl>
      <ul class="status-list">${s.checks.map((c) => `<li><span class="st ${c.ok ? 'ok' : 'bad'}">${c.ok ? 'OK' : 'ALERT'}</span><span><b>${esc(c.id)}</b> <span class="muted">${esc(c.detail)}</span></span></li>`).join('')}</ul>`;
  }, (e) => { out.innerHTML = `<p class="err">${esc(e.message)}</p>`; });
});

// ---------------------------------------------------------------- processors
const latestExplore = createLatest();
$('exForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const out = $('exploreOut');
  out.innerHTML = '<p class="spinner">Listing processors from the factory...</p>';
  const from = Number($('exFrom').value) || 0;
  const count = Number($('exCount').value) || 12;
  return latestExplore.run(async ({ signal }) => listProcessors(await pinned(signal), { from, count }), (r) => {
    out.innerHTML = `<p class="muted">${r.total} processors registered.</p>
      <div class="table-wrap"><table><thead><tr><th>#</th><th>Processor</th><th>Name</th><th>Circuits</th></tr></thead><tbody>
      ${r.rows.map((x) => `<tr data-cpu="${esc(x.processor)}" data-n="${x.circuits}"><td>${x.index}</td><td class="mono">${esc(x.processor)}</td><td>${esc(x.name || '')}</td><td>${x.circuits}</td></tr>`).join('')}
      </tbody></table></div>`;
  }, (err) => { out.innerHTML = `<p class="err">${esc(err.message)}</p>`; });
});
$('exploreOut').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-cpu]');
  if (!tr || tr.dataset.n === '0') return;
  openAudit(tr.dataset.cpu, 1);
});

// ---------------------------------------------------------------- deep link: ?cpu=0x...&id=N runs an audit on load
{
  const q = new URLSearchParams(location.search);
  if (/^0x[0-9a-fA-F]{40}$/.test(q.get('cpu') || '') && Number(q.get('id')) > 0) openAudit(q.get('cpu'), Number(q.get('id')));
}
