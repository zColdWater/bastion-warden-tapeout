# Bastion Warden

**Verifiable audits for TapeOut circuits on X Layer, and AI-agent guardrails whose decisions are made by audited circuits.**

ShipBastion x TapeOut. Built for the X Layer TapeOut Accelerate hackathon. Targets X Layer mainnet, chainId 196.

TapeOut stores logic on chain as NAND / LATCH / REF netlists inside *processor contracts*, and anyone can evaluate them with `eval` / `step` (TAP-02). That makes circuits usable as on-chain decision logic. It also raises a new trust question: how do you know a circuit does what it claims, and that it still does after tape-out? On X Layer the processor factory is **not sealed**, and its implementation has **already been upgraded** since the TAP-10 publication (measured live, see below).

Bastion Warden answers that question in three layers:

1. **Circuit Auditor** (off-chain, deterministic). Reads any TapeOut circuit on X Layer and checks TAP-02 well-formedness, the REF closure, `circuitInfo` consistency, evaluation cost, dead input pins and constant outputs. It then replays input vectors through the processor's own `eval`/`step` and compares every output and state bit with the TAP-02 reference semantics. Small circuits are checked exhaustively. The output is a canonical report with a SHA-256 digest.
2. **BastionRegistry** (on-chain, X Layer). Holds audit attestations that the contract itself binds to `sha256(netlist(id))`, to the TapeOut beacon implementation and to factory registration (`isCPU`). `circuitStatus()` re-reads all three live. Any later netlist change, beacon upgrade or de-registration makes the clearance lapse automatically, so it fails closed.
3. **BastionGuard** (on-chain, X Layer). A smart account for an AI agent. Every outgoing call is decided by a TapeOut policy circuit: the guard computes 8 facts, packs them LSB-first and calls `processor.eval(policyId, inputs)`. Output bit 0 means ALLOW, bit 1 means ESCALATE to a human. The guard refuses to act unless the policy circuit itself is cleared in BastionRegistry. Call targets must also carry a ShipBastion attestation bound to their codehash.

Agents get all of this as **MCP tools**. People get it as a **web app** that talks to X Layer RPC directly from the browser.

---

## Live on X Layer mainnet (chainId 196)

| Item | Value |
|---|---|
| Web app | https://warden.shipbastion.com (deep link to our circuit: https://warden.shipbastion.com/?cpu=0x244fa5b479096a8f3493b3dbb9122b7db18d15c8&id=6) |
| Processor | #215 "ICAT-Flame Chip" [`0x244fa5b479096a8f3493b3dbb9122b7db18d15c8`](https://web3.okx.com/explorer/x-layer/address/0x244fa5b479096a8f3493b3dbb9122b7db18d15c8) (Transistors `0xafb261d2b3b1e443a6ee127d9c31fba6d15440c5`) |
| **Policy circuit ID** | **6** (8 in, 2 out, 0 LATCH, 25 NAND; `sha256(netlist) = 0x1ca7effe…ef4fb`, equal to `reports/shipbastion-guard-policy.json`) |
| On-chain truth table | all 256 input rows of `eval(6, x)` match the policy formula (checked through X Layer RPC) |
| BastionRegistry | [`0x7F4f2f31e088F4cDBfA78e57d09baE73c5E8e420`](https://web3.okx.com/explorer/x-layer/address/0x7F4f2f31e088F4cDBfA78e57d09baE73c5E8e420) (Sourcify exact match) |
| BastionGuard | [`0x8646e4eDe13C95D0425B4Eea84D6F4F0f06f6ecd`](https://web3.okx.com/explorer/x-layer/address/0x8646e4eDe13C95D0425B4Eea84D6F4F0f06f6ecd) (Sourcify exact match), policy = processor #215 / circuit 6 |
| Circuit audit | `reports/policy-circuit-6.json`: verdict PASS, risk 0, reportHash `0x73809fa669a9570e1e0353dc940cabcc87555d0c2bb258f2832087ebe04fc166`; `circuitStatus = CLEARED` |
| Registry ownership | two-step transfer to the ShipBastion treasury `0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0` started (pending `acceptOwnership`) |

| Step | Transaction |
|---|---|
| `mint(0, 25)` NAND on processor #215 | [`0xdd493dcb…8954`](https://web3.okx.com/explorer/x-layer/tx/0xdd493dcbf756cff13b90280f4d8ea2319ead78424d07985699846b4e45458954) |
| `tapeout(netlist, 8, 2)` -> circuit 6 | [`0xd8c66f06…cbbb`](https://web3.okx.com/explorer/x-layer/tx/0xd8c66f06dc30a3bf56921575d509301dc947ce9341178472c641fe088209cbbb) |
| Deploy BastionRegistry | [`0x00dac83e…8d01`](https://web3.okx.com/explorer/x-layer/tx/0x00dac83ecf8936ab0584c5fc37217437fb3740e95e2cf11720afbcd298148d01) |
| `attestCircuit(#215, 6, PASS, 0, …)` | [`0x9a94c1ec…8a7f`](https://web3.okx.com/explorer/x-layer/tx/0x9a94c1ec0769ab77e163472d91c81ecd5f76d3d2af86b7ca92c213f602878a7f) |
| Deploy BastionGuard | [`0x089b670c…3495`](https://web3.okx.com/explorer/x-layer/tx/0x089b670c5073b2cb9c80a2b04a1262fb39ee90148a0ae55d9200beb28a673495) |
| `attestContract(processor #215)` | [`0x0fa6dc3d…3d8b`](https://web3.okx.com/explorer/x-layer/tx/0x0fa6dc3d682348fb4960bc078518ea5f80caf42bb036bc39e5dbdc8098ee3d8b) |
| **Guarded `execute`** (agent calls `eval(6, 0x67)` through the guard; `Decision` inputs `0x67` -> outputs `0x01` ALLOW) | [`0x34d851d7…e8e3`](https://web3.okx.com/explorer/x-layer/tx/0x34d851d7a683088051403398fc9479f5ceeb1ec0553711341fa6a197ce0ea8e3) |
| Registry `transferOwnership(treasury)` | [`0xade59bd5…02ae`](https://web3.okx.com/explorer/x-layer/tx/0xade59bd5a100a1388375ca822c1671985aa41695b6c0f05ed876ba402de402ae) |

### v1.1 (2026-12-02): stateful circuit-breaker + a populated on-chain safety registry

**Circuit 7: stateful agent circuit-breaker (sequential, 1 LATCH).** `TRIPPED' = anomaly | (TRIPPED & !cosignerReset)`, `ALLOW = policy6.ALLOW & !TRIPPED'`, `ESCALATE = policy6.ESCALATE & !TRIPPED'`. Once an anomaly is reported, every action is DENY across beats (and blocks) until a human cosigner resets the latch, and an anomaly beats a reset. The netlist (`server/src/breaker.js`) is **1 LATCH + 4 TAP-02 REF elements to our audited circuit 6** with zero NAND records, so the stateful layer reuses the exact audited policy logic and cost one LATCH token to tape out.

| Item | Value |
|---|---|
| Circuit | processor #215 `0x244fa5b4…15c8`, **circuit ID 7**, 10 in / 2 out / 1 state bit / 101 gates, netlist sha256 `0x05fa50a0…dba3` |
| `mint(1,1)` LATCH | [`0xf0371a8d…0618`](https://web3.okx.com/explorer/x-layer/tx/0xf0371a8dc04ff819fc35fef8ea4919610876255edd4e2d562984e1e0fda00618) |
| `tapeout(netlist, 10, 2)` | [`0x4e9005c7…a1a2`](https://web3.okx.com/explorer/x-layer/tx/0x4e9005c7b08b4b3de34d8758b430a5ae8d4e4c1411638f7c49584ff02bbca1a2) |
| Proof | **2048/2048 (state × input) `step()` rows exhaustive on mainnet** = TAP-02 reference = declared spec (`reports/registry/shipbastion-breaker-7.json`, reportHash `0xa9b8dfad…449b`); re-proved in Solidity by `XLAYER_FORK=1 forge test --match-contract XLayerForkTest` |
| Attestation | [`0xe3954b50…8ff4`](https://web3.okx.com/explorer/x-layer/tx/0xe3954b50da21e9471010139279bd681f18d1464400a26344f22d672f620c8ff4), `circuitStatus = CLEARED` |

**BastionRegistry now holds 10 audited circuits (`attestationCount() = 11`).** Eight existing X Layer circuits from other teams were audited with the differential TAP-02 auditor (on-chain `eval`/`step` vs reference, exhaustive where `nIn + nState <= 12`) and attested on-chain. Reports: `reports/registry/*.json`.

| Circuit | Shape | Verdict | Live status | Finding | Attest tx |
|---|---|---|---|---|---|
| OnlyTestXLayer #1 `0x839b…574e` | 2→1, 4 gates | PASS 0 | CLEARED | 4/4 eval exhaustive | `0x505c87cc…2a0f` |
| OnlyTestXLayer #4 | 0→1, 2 state (REF) | PASS 3 | CLEARED | 4/4 step exhaustive | `0x879f52b9…1842` |
| TapeOk #3 `0xc87e…5123` | 9→5, 72 gates | PASS 0 | CLEARED | 512/512 eval exhaustive | `0xdfa2070e…5110` |
| ICAT-Flame Chip #1 `0x244f…15c8` | 16→24, 1,143 gates | PASS 0 | CLEARED | 128/128 eval | `0xe69dc0ce…6303` |
| OrderGuard #28 `0x57f3…a355` | 2→1, 1 LATCH | PASS 0 | CLEARED | 8/8 step exhaustive | `0x48df051a…175d` |
| OrderGuard #22 | 24→1, 37 gates | WARN 8 | CLEARED | input pins 8-15 never reach the output | `0xadfeab88…c720` |
| TrustEscrow #1 `0x9ba5…3660` | 10→5, 4 LATCH | WARN 8 | CLEARED | input pin 0 is dead | `0x1fd3d851…b515` |
| PolicyRouter #4 `0x11ff…6f99` | 6→3, 13 gates | FAIL 20 | **NOT_CLEARED** | output 2 is constant 0 | `0xa36babdd…fb3a` |

Total spent for v1.1: 0.002003 OKB (LATCH protocol fee 0.00066 + tapeout fee 0.0013 + about 0.00004 gas for 11 transactions).

**Web app (v1.1).** A "Live on X Layer mainnet" proof bar re-verifies five facts in the browser on every load: circuitStatus of circuits 6 and 7, registry code plus Sourcify `exact_match`, guard policy binding plus Sourcify, and the guarded-execute receipt with its decoded `Decision` event. A live registry leaderboard decodes every `CircuitAttested` event from its transaction receipt and re-reads `circuitStatus`. Public RPCs cap `eth_getLogs` at 100 blocks, so the page starts from the tx index `web/attestations.json` and checks it against the on-chain `attestationCount()`. One-click `Test ALLOW (0x67)` / `Test ESCALATE (0x77)` / `Test DENY (0xe7)` run live `eval` calls, and live breaker beats (`step()`) carry the latch state.

**Race fix.** During demo recording, rapid input in Agent Guard let a slow, stale on-chain response overwrite the decision for newer input: ALLOW was shown after DENY. Every async UI handler now goes through `createLatest()` (`server/src/latest.js`). It uses a monotonic request sequence plus an `AbortController` that cancels the superseded `eth_call`s at the transport, and stale responses and errors are dropped. `server/test/latest.test.js` proves that out-of-order responses are discarded. The headless-Chrome QA also fires ALLOW→ESCALATE→DENY back-to-back and asserts that the page ends on DENY.

## Architecture

```
                         X Layer mainnet (chainId 196)
 +--------------------------------------------------------------------------------+
 |  TapeOut protocol (third party, TAP-10 Deployments)                            |
 |   ProcessorFactory 0x1f09DAeF...0761  -- isCPU / cpuCount / cpuAt / isSealed   |
 |   CircuitBeacon    0xf70d1ed4...991C  -- implementation()                      |
 |   Processor (ERC-721 beacon proxy, 461 live) -- circuitInfo / netlist / eval / step
 |        ^                ^                         ^                            |
 |        | isCPU          | sha256(netlist)         | eval(policyId, inputs)     |
 |        |                | implementation()        |                            |
 |  +-----+----------------+------+         +--------+--------------------------+ |
 |  | BastionRegistry              |<--------| BastionGuard (agent smart account)| |
 |  |  attestCircuit / attestContract| cleared?|  8 facts -> TapeOut circuit ->    | |
 |  |  circuitStatus (live re-check)|         |  ALLOW / ESCALATE / DENY          | |
 |  +-------------^----------------+         +--------^--------------------------+ |
 +----------------|-------------------------------------|---------------------------+
                  | attest (auditor tx)                 | execute (agent tx)
   +--------------+-------------------------------------+-----------------------+
   | Bastion Warden core (isomorphic JS, zero dependencies, read-only RPC)       |
   |  tap02.js   TAP-02 decoder / well-formedness / beat / packing (vector-tested)|
   |  audit.js   protocol integrity + structure + differential proof + spec check|
   |  compiler.js boolean policy -> NAND netlist, exhaustive conformance proof    |
   |  guard.js   off-chain mirror of BastionGuard decisions                       |
   +-----------+----------------------+--------------------+--------------------+
               |                      |                    |
         MCP server (stdio)      HTTP API + static     Web UI (browser, calls
         7 tools for AI agents   /api/tools/*          X Layer RPC directly)
```

## What is verified, and how

| Claim | Evidence |
|---|---|
| TAP-02 semantics are implemented exactly | `server/test/tap02.test.js` runs the official `vectors.json` (sha256 pinned): 5 valid circuits including on-chain popcount #3151, sequential and REF-with-state; 8 ill-formed netlists rejected with the reference error strings; packing edge cases |
| Selectors are right | every selector is recomputed with keccak256 in tests (`nextId 0x61b8ce8c`, `eval 0x934d06ea`, `step 0xe8281a1a`, `tapeout 0x7bd3ac1d` ...) |
| Works against real X Layer circuits | `LIVE=1 node --test test/live.test.js`, `XLAYER_FORK=1 forge test --match-contract XLayerForkTest`, and the sample reports in `reports/` |
| Compiled policy circuit equals the policy | exhaustive 256-row proof in JS (`checkConformance`) **and** in Solidity (`test_policyCircuitTruthTable`, through a TAP-02 processor mock). Both pin the same netlist bytes (cross-language test) |
| Guard fails closed | Foundry tests for netlist drift, beacon upgrade, eval revert, unattested policy, changed target code, paused, caps, escalation and cosign |

### Live findings on X Layer (block ~77.2M, 2026-11-30)

- 461 processor contracts are registered with the factory `0x1f09DAeFA827f02CBb40967cc91b259763760761`.
- `isSealed() = false`. The factory owner can still upgrade the circuit implementation.
- The factory's ERC-1967 implementation slot holds `0x336e9f0f4c3fee7c8c803377e4dea00293f4ae2a`. TAP-10 lists `0x74956236Ab64eD143933040B4137E8A352e4d17b`, so the factory **was upgraded after publication**. Bastion Warden reports this as `P-FACTORY-UPGRADED`.
- The beacon implementation `0x977f2178...29B2` and the processor proxy code hash `0x57aa306f...17d5` still match TAP-10.
- `TAPEOUT_FEE` on the processors read is 0.0013 OKB.
- Sample audits: OnlyTestXLayer #1 (XOR) passed 4/4 exhaustive `eval` vectors. OnlyTestXLayer #4 (sequential, REF to processor `0xf044...349f` #102) passed 16/16 `step` vectors. TapeOk #3 (9 in, 5 out, 72 gates) passed 16/16 `eval` vectors.

## Repository layout

```
contracts/   Foundry: BastionRegistry.sol, BastionGuard.sol, ITapeOut.sol, tests, Deploy.s.sol (X Layer 196)
server/      Node >= 18, zero dependencies: TAP-02 engine, auditor, compiler, MCP server, HTTP API, CLI, tests
web/         Static UI (index.html, app.js, style.css); imports ./core/* = server/src (shared code)
reports/     Real audit reports and the compiled policy, generated from X Layer mainnet
vendor/tap-02 Official TAP-02 reference implementation and test vectors (CC0 / MIT)
```

## Quick start

```bash
# 1. Backend tests (57 hermetic tests, plus 2 live mainnet tests when LIVE=1)
cd server && node --test && LIVE=1 node --test test/live.test.js && npm run check:web

# 2. Contracts (35 tests; 5 X Layer fork tests incl. the 2048-row breaker proof when XLAYER_FORK=1)
cd ../contracts && forge test && XLAYER_FORK=1 forge test --match-contract XLayerForkTest

# 3. Web UI + HTTP API
cd ../server && npm start            # http://localhost:8787
#    deep link: http://localhost:8787/?cpu=0x839bdd6fa7a66416a609a735e11de5411b98574e&id=4

# 4. CLI
node src/cli.js status
node src/cli.js audit 0x839bdd6fa7a66416a609a735e11de5411b98574e 1
node src/cli.js compile

# 5. MCP (Claude Desktop / any MCP client): see mcp.config.example.json
node src/mcp.js
```

Forge needs `lib/forge-std`, which is vendored in `contracts/lib/forge-std` (v1.15.0).

### MCP tools

| Tool | Purpose |
|---|---|
| `tapeout_protocol_status` | factory, seal and implementation checks against TAP-10 |
| `tapeout_list_processors` | enumerate processors from the factory |
| `tapeout_audit_circuit` | full ShipBastion audit. Returns verdict, risk score, report hash and attestation args |
| `tapeout_compile_policy` | boolean rules to a TAP-02 netlist, conformance proof and the `tapeout` recipe |
| `tapeout_simulate` | local TAP-02 beat |
| `tapeout_eval_onchain` | `eval` / `step` through `eth_call` |
| `bastion_preflight_action` | an agent asks "may I do this?" before calling `BastionGuard.execute` |

Every tool is read-only. The RPC transport refuses any method outside `eth_call`, `eth_chainId`, `eth_blockNumber`, `eth_getStorageAt`, `eth_getCode` and `eth_getBalance`, and a test checks this.

## Policy circuit ABI (BastionGuard <-> TapeOut circuit)

| Bit | Input | | Bit | Output |
|---|---|---|---|---|
| 0 | allowlisted | | 0 | ALLOW |
| 1 | withinTxCap | | 1 | ESCALATE |
| 2 | withinDailyCap | | | |
| 3 | cosigned (human approved this action hash) | | | |
| 4 | highValue | | | |
| 5 | targetAudited (BastionRegistry, codehash-bound) | | | |
| 6 | selectorAllowed | | | |
| 7 | paused | | | |

```
ALLOW    = allowlisted & withinTxCap & withinDailyCap & targetAudited & selectorAllowed & !paused & (!highValue | cosigned)
ESCALATE = allowlisted & withinTxCap & withinDailyCap & targetAudited & selectorAllowed & !paused & highValue & !cosigned
```

This compiles to 25 NAND gates (estimated ~58k gas per `eval` at the TAP-02 measured ~2,317 gas per gate). The netlist is in `reports/shipbastion-guard-policy.json`.

## Deployment to X Layer mainnet (chainId 196)

Nothing in this repository broadcasts by itself. The steps below are run by the team from its own wallet.

1. **Dry run** (simulation on a fork, measured at about 1.76M gas, about 0.00007 OKB):
   `cd contracts && forge script script/Deploy.s.sol --rpc-url xlayer --sender <DEPLOYER>`
2. **Deploy BastionRegistry:**
   `OWNER=<owner> AUDITOR=<auditor> forge script script/Deploy.s.sol --rpc-url xlayer --broadcast --private-key $DEPLOYER_KEY`
3. **Tape out the policy circuit** on a processor you own (or create one through the factory, for example via tapeout.net). This needs `msg.value == TAPEOUT_FEE` (0.0013 OKB on the processors read) and 25 NAND transistor tokens:
   `cast send <PROCESSOR> "tapeout(bytes,uint32,uint32)" <netlistHex from reports/shipbastion-guard-policy.json> 8 2 --value 1300000000000000 --rpc-url https://rpc.xlayer.tech --private-key $KEY`
   Read the new id from the `Transfer` event of the tapeout receipt (most reliable). `nextId()` returns the id of the most recently minted circuit, so right after your tapeout it equals your id; **do not subtract 1**.
4. **Audit and attest it:**
   `node server/src/cli.js audit <PROCESSOR> <ID> --spec shipbastion-agent-guard-v1 --out reports/policy.json`, then
   `cast send <REGISTRY> "attestCircuit(address,uint256,uint8,uint8,bytes32,string)" <PROCESSOR> <ID> 1 <riskScore> <reportHash> "<report URL>"`
5. **Deploy BastionGuard:** run step 2 again with `POLICY_CPU=<PROCESSOR> POLICY_ID=<ID> AGENT=<agent> COSIGNER=<human>` set, or deploy it separately. Then `setAllowlist`, `setSelector` and `attestContract` for the targets.
6. **Verify on the explorer** (`https://web3.okx.com/explorer/x-layer`), and host `web/` statically after `npm run build:web` in `server/`.

## Security notes

- The TapeOut protocol is third-party, upgradeable and its factory is unsealed. Bastion Warden does not remove that risk. It makes the risk **observable** (Protocol Integrity panel, `P-*` findings) and **enforced**: guard decisions stop when the attested netlist or implementation changes.
- The registry trusts its auditor set for the *verdict*. The *binding* (netlist hash, implementation, registration, codehash) is computed on-chain and is not trusted input.
- BastionGuard limits native OKB value. ERC-20 amounts inside calldata are controlled through the target and selector allowlists and target attestations, not through value caps.
- The contracts are not externally audited. This is a hackathon build.

## License

MIT. `vendor/tap-02` is CC0 / MIT (TapeOutProtocol/TAPs).
