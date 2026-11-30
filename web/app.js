// Bastion Warden web UI. Runs fully in the browser against X Layer RPC (read-only),
// reusing the exact same modules as the server, MCP tools and tests (served at ./core/).

import { createRpc, createTapeOutClient, XLAYER } from './core/xlayer.js';
import { auditCircuit, VERDICT_CODE } from './core/audit.js';
import { compilePolicy, checkConformance, BASTION_POLICY } from './core/compiler.js';
import { decide, INPUT_BITS } from './core/guard.js';
import { protocolStatus, listProcessors } from './core/tools.js';
import { sha256 } from './core/hash.js';

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (a) => (a && a.length > 14 ? `${a.slice(0, 8)}...${a.slice(-6)}` : a || '');
const explorerAddr = (a) => `${XLAYER.explorer}/address/${a}`;
const link = (a) => `<a class="mono" href="${esc(explorerAddr(a))}" target="_blank" rel="noopener">${esc(short(a))}</a>`;
const rpc = createRpc();
const pinned = async () => createTapeOutClient(rpc, { block: await rpc.request('eth_blockNumber', []) });

// Live circuits on X Layer found by scanning the factory (see README "Showcase circuits").
const PRESETS = [
  { label: 'OnlyTestXLayer #1 (XOR, 4 gates)', cpu: '0x839bdd6fa7a66416a609a735e11de5411b98574e', id: 1 },
  { label: 'OnlyTestXLayer #4 (sequential)', cpu: '0x839bdd6fa7a66416a609a735e11de5411b98574e', id: 4 },
  { label: 'TapeOk #3 (9 in / 5 out)', cpu: '0xc87e52ee14a51b6ec9ddcb23a9c0aaf498515123', id: 3 },
  { label: 'TapeOut Node #3 (32 in / 17 out)', cpu: '0x0acc3da75628c3fd35ac775e98def71b0ea4268d', id: 3 },
  { label: 'My 4004 #4 (1,204 gates)', cpu: '0x526b96238cc418d909005e2e2d79e327da4bd0f7', id: 4 },
];

// ---------------------------------------------------------------- tabs
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x === t));
  document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${t.dataset.tab}`));
}));

// ---------------------------------------------------------------- network badge
(async () => {
  try {
    const c = await pinned();
    const [id, n] = await Promise.all([c.chainId(), c.cpuCount()]);
    $('netDot').classList.add(id === 196 ? 'ok' : 'bad');
    $('netLabel').textContent = `X Layer ${id} - block ${parseInt(c.block, 16).toLocaleString()} - ${n} TapeOut processors`;
  } catch (e) {
    $('netDot').classList.add('bad');
    $('netLabel').textContent = `RPC unreachable: ${e.message}`;
  }
})();

// ---------------------------------------------------------------- auditor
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

async function runAudit() {
  const out = $('auditOut');
  const btn = $('aRun');
  btn.disabled = true;
  out.innerHTML = '<p class="spinner">Reading circuit, REF closure and protocol state at a pinned block; replaying vectors through on-chain eval...</p>';
  try {
    const r = await auditCircuit(await pinned(), $('aCpu').value.trim(), Number($('aId').value), { samples: Number($('aSamples').value) || 16 });
    out.innerHTML = renderReport(r);
  } catch (e) {
    out.innerHTML = `<p class="err">Audit failed: ${esc(e.message)}</p>`;
  } finally {
    btn.disabled = false;
  }
}

function renderReport(r) {
  const f = r.facts;
  const d = f.differential;
  const findings = r.findings.map((x) => `
    <li class="s-${esc(x.severity)}"><span class="sev">${esc(x.severity)}</span><span class="layer">${esc(x.layer)} - ${esc(x.id)}</span>
      <div><b>${esc(x.title)}</b></div><p>${esc(x.detail)}</p></li>`).join('');
  const kv = (rows) => `<dl class="kv">${rows.filter(Boolean).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
  const attestCmd = `cast send <BASTION_REGISTRY> "attestCircuit(address,uint256,uint8,uint8,bytes32,string)" ${r.target.processor} ${r.target.circuitId} ${VERDICT_CODE[r.verdict]} ${r.riskScore} ${r.reportHash} "<report URI>" --rpc-url ${XLAYER.rpc[0]}`;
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
      f.estimatedEvalGas !== undefined && ['Est. eval gas', esc(f.estimatedEvalGas.toLocaleString())],
      f.netlistSha256 && ['Netlist sha256', esc(f.netlistSha256)],
      ['Report sha256', esc(r.reportHash)],
      ['Factory sealed', esc(String(f.factorySealed))],
      ['Beacon implementation', f.beaconImplementation ? link(f.beaconImplementation) : '-'],
    ])}
    <ul class="findings">${findings || '<li class="s-info">No findings.</li>'}</ul>
    <div class="layer">Attest on X Layer (run manually by an authorised auditor)</div>
    <pre>${esc(attestCmd)}</pre>
    <details><summary class="muted">Full report JSON</summary><pre>${esc(JSON.stringify(r, null, 2))}</pre></details>`;
}

// ---------------------------------------------------------------- policy studio
function resetPolicy() {
  $('pInputs').value = BASTION_POLICY.inputs.join(', ');
  $('pOutputs').value = BASTION_POLICY.outputs.map((o) => `${o.name} = ${o.expr}`).join('\n');
}
resetPolicy();
$('pReset').addEventListener('click', () => { resetPolicy(); compileUi(); });
$('pCompile').addEventListener('click', compileUi);

async function compileUi() {
  const out = $('policyOut');
  try {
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
    const hash = await sha256(r.netlist);
    out.innerHTML = `
      <div class="verdict">
        <span class="badge ${conf.mismatches.length ? 'FAIL' : 'PASS'}">${conf.mismatches.length ? 'MISMATCH' : 'VERIFIED'}</span>
        <div class="metric"><b>${r.gates}</b><span>NAND gates</span></div>
        <div class="metric"><b>${conf.cases}</b><span>truth-table rows proven</span></div>
        <div class="metric"><b>~${(r.gates * 2317).toLocaleString()}</b><span>est. eval gas</span></div>
      </div>
      <dl class="kv"><dt>nIn / nOut</dt><dd>${r.nIn} / ${r.nOut}</dd><dt>Netlist bytes</dt><dd>${r.netlist.length}</dd><dt>Netlist sha256</dt><dd>${esc(hash)}</dd></dl>
      <div class="layer" style="margin-top:12px">Netlist (TAP-02 records)</div>
      <pre>${esc(r.netlistHex)}</pre>
      <div class="layer">Tape out on X Layer (manual; needs TAPEOUT_FEE and NAND transistor tokens)</div>
      <pre>${esc(`cast send <PROCESSOR> "tapeout(bytes,uint32,uint32)" ${r.netlistHex} ${r.nIn} ${r.nOut} --value <TAPEOUT_FEE> --rpc-url ${XLAYER.rpc[0]}`)}</pre>`;
  } catch (e) {
    out.innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
}
compileUi();

// ---------------------------------------------------------------- agent guard
const WEI = 10n ** 18n;
const toWei = (v) => {
  const [i, f = ''] = String(v || '0').split('.');
  return BigInt(i || '0') * WEI + BigInt((f + '0'.repeat(18)).slice(0, 18) || '0');
};
const POLICY_NETLIST = compilePolicy(BASTION_POLICY).netlist;
const TARGET = '0x000000000000000000000000000000000000beef';

async function guardUi() {
  const out = $('guardOut');
  $('gChainRow').hidden = $('gMode').value !== 'chain';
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
  try {
    let r;
    if ($('gMode').value === 'chain') {
      const cpu = $('gCpu').value.trim();
      const id = Number($('gId').value);
      if (!/^0x[0-9a-fA-F]{40}$/.test(cpu) || !id) { out.innerHTML = '<p class="muted">Enter the processor and circuit ID of the taped-out policy circuit.</p>'; return; }
      r = await decide(action, config, { client: await pinned(), processor: cpu, circuitId: id });
    } else {
      r = await decide(action, config, { netlist: POLICY_NETLIST });
    }
    const bits = INPUT_BITS.map((name, i) => `<div class="bit ${r.inputs.vector[i] ? 'on' : ''}"><b>${r.inputs.vector[i]}</b>${esc(name)}</div>`).join('');
    out.innerHTML = `
      <h3>Circuit decision</h3>
      <div class="decision ${esc(r.decision)}">${esc(r.decision)}</div>
      <div class="muted">${esc(r.source)} - inputs ${esc(r.inputs.packed)} - outputs ALLOW=${r.outputs.ALLOW} ESCALATE=${r.outputs.ESCALATE}</div>
      <div class="bits">${bits}</div>
      ${r.reasons.length ? `<ul class="reasons">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="ok">BastionGuard.execute would perform the call and record spend.</p>'}
      <p class="muted">On-chain, execute() first requires BastionRegistry.isCircuitCleared(policy): the policy circuit must carry a passing audit whose netlist sha256 and TapeOut beacon implementation are unchanged.</p>`;
  } catch (e) {
    out.innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
}
document.querySelectorAll('#tab-guard input, #tab-guard select').forEach((el) => el.addEventListener('input', guardUi));
guardUi();

// ---------------------------------------------------------------- protocol
$('prRun').addEventListener('click', async () => {
  const out = $('protocolOut');
  out.innerHTML = '<p class="spinner">Reading factory, beacon and ERC-1967 slots...</p>';
  try {
    const s = await protocolStatus(await pinned());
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
  } catch (e) {
    out.innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
});

// ---------------------------------------------------------------- processors
$('exForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const out = $('exploreOut');
  out.innerHTML = '<p class="spinner">Listing processors from the factory...</p>';
  try {
    const r = await listProcessors(await pinned(), { from: Number($('exFrom').value) || 0, count: Number($('exCount').value) || 12 });
    out.innerHTML = `<p class="muted">${r.total} processors registered.</p>
      <table><thead><tr><th>#</th><th>Processor</th><th>Name</th><th>Circuits</th></tr></thead><tbody>
      ${r.rows.map((x) => `<tr data-cpu="${esc(x.processor)}" data-n="${x.circuits}"><td>${x.index}</td><td class="mono">${esc(x.processor)}</td><td>${esc(x.name || '')}</td><td>${x.circuits}</td></tr>`).join('')}
      </tbody></table>`;
  } catch (err) {
    out.innerHTML = `<p class="err">${esc(err.message)}</p>`;
  }
});
$('exploreOut').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-cpu]');
  if (!tr || tr.dataset.n === '0') return;
  $('aCpu').value = tr.dataset.cpu;
  $('aId').value = 1;
  document.querySelector('.tab[data-tab="audit"]').click();
  runAudit();
});

// ---------------------------------------------------------------- deep link: ?cpu=0x...&id=N runs an audit on load
{
  const q = new URLSearchParams(location.search);
  if (/^0x[0-9a-fA-F]{40}$/.test(q.get('cpu') || '') && Number(q.get('id')) > 0) {
    $('aCpu').value = q.get('cpu');
    $('aId').value = Number(q.get('id'));
    runAudit();
  }
}
