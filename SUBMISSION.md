# SUBMISSION: Bastion Warden (X Layer TapeOut Accelerate)

## Official facts (from https://web3.okx.com/xlayer/build-x-series, read 2026-11-30)

- Event: X Layer TapeOut Accelerate. Oct 16 to Dec 7, 2026, 23:59 UTC. The page marks the date as "provisional", with confirmation on the official event page. Online and offline Demo Day.
- Prizes: 100,000 USDT. 1 x 20,000, 5 x 10,000 and 5 x 6,000. Paid in stages after eligibility checks and agreed milestones.
- Requirement: the project "must use TapeOut circuits, contracts or onchain data on X Layer and provide the relevant addresses". Interfaces do not need to be on-chain.
- Circuit projects must submit the **processor contract address and circuit ID**.
- Websites, apps and tools must provide an **access link** and explain **which TapeOut ecosystem projects or features they use**.
- The description must cover: the product or service, target users and how to reach them, the revenue model, and why users would pay and keep using it.
- Existing projects need substantial new development during the event. Revenue is not required.
- Judging (joint X Layer and TapeOut team, no weights published): User Value and Commercial Potential; Innovation; Ecosystem Integration; Product Readiness and User Experience; Demo Video (3 minutes or less recommended).
- Form: https://forms.gle/EoDNbxQ65dev1wFd9. Support Telegram: https://t.me/+-7ouB60aYig2MmM1

## Form answers (draft, copy and paste)

**Project name:** Bastion Warden (ShipBastion x TapeOut)

**One-liner:** Verifiable audits for TapeOut circuits on X Layer, and AI-agent guardrails whose every decision is made by an audited TapeOut circuit.

**Product / service:**
- A circuit auditor (web, MCP and CLI) that checks any TapeOut circuit on X Layer bit for bit against TAP-02 using the processor's own `eval`/`step`.
- An on-chain attestation registry that binds each audit to the circuit's netlist hash and the TapeOut implementation, and revokes clearance automatically when either changes.
- BastionGuard, an agent smart account whose outgoing calls are decided by an audited TapeOut policy circuit (ALLOW, ESCALATE or DENY).

**TapeOut features used (with addresses, X Layer 196):**
- ProcessorFactory `0x1f09DAeFA827f02CBb40967cc91b259763760761`: `isCPU`, `cpuCount`, `cpuAt`, `isSealed`, ERC-1967 slot
- CircuitBeacon `0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C`: `implementation()`
- Processor contracts (any of the 461): `circuitInfo`, `netlist`, `eval`, `step`, `nextId`, `TAPEOUT_FEE`, `ownerOf`, `name`
- TAP-02 netlist format and semantics (NAND, LATCH, REF; LSB-first packing), TAP-10 deployments
- Circuits audited live: `0x839bdD6fa7A66416A609A735e11DE5411B98574e` #1 and #4, `0xc87e52ee14a51b6ec9ddcb23a9c0aaf498515123` #3, and REF target `0xf044d395c91e77459e6b2155015e14f0dd9b349f` #102
- **Our circuit:** ShipBastion agent-guard policy, 8 inputs, 2 outputs, 25 NAND. Processor #215 `0x244fa5b479096a8f3493b3dbb9122b7db18d15c8`, **circuit ID 6** (tapeout tx `0xd8c66f06dc30a3bf56921575d509301dc947ce9341178472c641fe088209cbbb`; all 256 `eval` rows verified on-chain)
- **Our contracts:** BastionRegistry `0x7F4f2f31e088F4cDBfA78e57d09baE73c5E8e420`, BastionGuard `0x8646e4eDe13C95D0425B4Eea84D6F4F0f06f6ecd` (both Sourcify-verified). Real guarded `execute`: `0x34d851d7a683088051403398fc9479f5ceeb1ec0553711341fa6a197ce0ea8e3` (inputs `0x67` -> ALLOW)

**Target users and how to reach them:**
1. TapeOut circuit authors and component sellers. A "ShipBastion verified" badge and on-chain attestation make their circuits safe to REF and to sell. Reach: TapeOut / FabX / DeWEB community and the awesome-tapeout list.
2. Teams running AI agents with on-chain wallets on X Layer (OKX.AI, A2A / MCP agent builders), who need provable spend and action limits. Reach: the MCP tool listing and the X Layer builder channels.
3. dApps that consume TapeOut circuits as logic (policy circuits, games, risk circuits), which need drift detection after the unsealed-factory upgrade risk.

**Revenue model:**
- Paid audits and attestations, per circuit and per re-attestation after drift.
- A guard subscription: per-agent monthly fee or a basis-point fee on guarded volume.
- A paid MCP API tier (rate-limited free tier).
- Certification fees for circuit marketplaces.

**Why users pay and stay:** The TapeOut factory is unsealed and was already upgraded once after its published deployment list. Every consumer of circuit logic needs continuous verification, not a one-off review. When drift happens, clearance lapses on-chain and the guard stops, so a re-audit has to be bought. The agent guard is infrastructure that stays in the transaction path.

**New development during the event:** All code in this repository was written during the event window.

**Access link:** https://warden.shipbastion.com (our circuit: https://warden.shipbastion.com/?cpu=0x244fa5b479096a8f3493b3dbb9122b7db18d15c8&id=6). Repo: https://github.com/zColdWater/bastion-warden-tapeout. Demo video: `<FILL>`

## Judging-criteria alignment

| Criterion | How Bastion Warden scores |
|---|---|
| User Value and Commercial Potential | Solves a measured, live risk: an unsealed and already upgraded factory, and circuits being used as decision logic. Clear payers: circuit sellers, agent operators and dApps. Recurring revenue comes from drift-triggered re-attestation and guard subscriptions |
| Innovation | First use of TapeOut circuits as an **AI-agent policy engine**. First **differential verifier** that replays the chain's own `eval`/`step` against TAP-02. First on-chain attestation **bound to the netlist hash and beacon implementation, with automatic revocation** |
| Ecosystem Integration | Native: calls the factory, beacon and processors on X Layer 196. Follows TAP-02 byte for byte (official vectors pass) and uses TAP-10 deployments. Contributes a policy circuit and a reusable compiler (boolean rules to tape-out-ready netlists) |
| Product Readiness and UX | Working web app (no install, browser to X Layer RPC, deep links), MCP server with 7 tools, CLI, HTTP API. 45 Node tests, 31 Foundry tests, live mainnet and fork tests, deploy-script dry run on X Layer |
| Demo Video | Script below, 3 minutes or less |

## Demo video script (3:00)

1. 0:00-0:20. The problem. The Protocol Integrity tab shows live: factory not sealed, implementation differs from TAP-10.
2. 0:20-1:10. Circuit Auditor. Click the OnlyTestXLayer #4 preset: a sequential circuit with a REF to another processor, 16/16 `step` vectors matching TAP-02, report hash. Then click TapeOk #3.
3. 1:10-1:50. Policy Studio. Show the ShipBastion policy: 25 NAND gates, 256 truth-table rows proven, and the `tapeout` command.
4. 1:50-2:35. Agent Guard. Toggle value above the high-value threshold for ESCALATE, add a cosign for ALLOW, pause for DENY. Then show `forge test`: a netlist drift or beacon upgrade blocks the agent with `PolicyNotCleared`.
5. 2:35-3:00. The MCP tool list in an agent client, the revenue model and the addresses.

## Pre-submission checklist (before Dec 7, 23:59 UTC)

- [x] Push the repository to public GitHub
- [x] Host `web/` (live at https://warden.shipbastion.com) (run `cd server && npm run build:web`, then deploy the `web/` folder to any static host; RPC CORS is open)
- [x] Deploy BastionRegistry on X Layer 196 (README, Deployment steps 1-2)
- [x] Tape out the policy circuit (processor #215, circuit 6) (step 3: 0.0013 OKB fee and 25 NAND transistor tokens), then record the processor and circuit ID
- [x] Audit and attest the policy circuit (step 4), and deploy BastionGuard (step 5)
- [x] Do one real guarded `execute` on mainnet for the demo, and record the tx hash
- [ ] Record the 3-minute demo video
- [ ] Fill in the `<FILL>` fields above and submit https://forms.gle/EoDNbxQ65dev1wFd9
- [ ] Post in the TapeOut / X Layer Telegram and tag @XLayerOfficial and @TapeOutWorld
