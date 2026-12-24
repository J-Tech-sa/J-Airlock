<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Airlock" src="brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">J-Airlock</h1>

<p align="center">
  <strong>Sovereign Apache-2.0 Bidirectional AI Operations Airlock, Reversible Tool Proxy &amp; Post-Quantum Audit Spine</strong><br>
  <code>0.0 B</code> default WAN egress · <code>$0.00</code> hosted rent · <code>1</code>-command CPU execution · <code>Ed25519 + ML-DSA-65</code> custody
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="brand/assets/badge-license.svg" height="20"></a>
  <a href="package.json"><img alt="Node.js >= 22.18" src="brand/assets/badge-node.svg" height="20"></a>
  <a href="tsconfig.base.json"><img alt="TypeScript Strict ESM" src="brand/assets/badge-typescript.svg" height="20"></a>
  <a href="packages/airlock/package.json"><img alt="Packages: 3 v1.1.0" src="brand/assets/badge-packages.svg" height="20"></a>
  <a href="SECURITY.md"><img alt="WAN Egress: 0.0 B" src="brand/assets/badge-wan.svg" height="20"></a>
  <br>
  <strong>English</strong> · <a href="README.ar.md">العربية</a> · <a href="https://github.com/J-Tech-sa/J-Airlock">GitHub</a> · <a href="https://github.com/J-Tech-sa/J-Airlock/discussions">Discussions</a> · <a href="https://starify.thej.sa/">Website</a>
</p>

---

## Contents

- [1. Quickstart and 10-Second CLI Demo](#1-quickstart-and-10-second-cli-demo)
  - [1.1 npx, pnpm dlx, and Lean CPU Installs](#11-npx-pnpm-dlx-and-lean-cpu-installs)
  - [1.2 Build from Source](#12-build-from-source)
  - [1.3 TypeScript SDK Quickstart](#13-typescript-sdk-quickstart)
- [2. Copy-Paste MCP Host Configurations](#2-copy-paste-mcp-host-configurations)
  - [2.1 Claude Desktop](#21-claude-desktop)
  - [2.2 Claude Code](#22-claude-code)
  - [2.3 Cursor](#23-cursor)
- [3. Why J-Airlock](#3-why-j-airlock)
  - [3.1 Comparison and When Not to Use J-Airlock](#31-comparison-and-when-not-to-use-j-airlock)
- [4. Architecture and Three-Package Layout](#4-architecture-and-three-package-layout)
- [5. Reference Blueprints and Core Capabilities](#5-reference-blueprints-and-core-capabilities)
- [6. Verified Benchmarks and Honest Boundaries](#6-verified-benchmarks-and-honest-boundaries)
- [7. Documentation and J-Tech Ecosystem](#7-documentation-and-j-tech-ecosystem)
- [8. Security, Privacy, and Apache-2.0 License](#8-security-privacy-and-apache-20-license)

---

> **Release `v1.1.0`:** Three coordinated `Apache-2.0` packages at [`https://github.com/J-Tech-sa/J-Airlock`](https://github.com/J-Tech-sa/J-Airlock) — **`@j-tech-sa/airlock`** (`9` headless ESM subpaths, `0` `@j-tech-sa/taac-ui`), **`@j-tech-sa/airlock-ui`** (loopback EN/AR Strict CSP console), and **`@j-tech-sa/airlock-cli`** (`j-airlock` and `airlock` bins, `10` subcommands) · **New in `v1.1.0`:** optional **NDMO** classification & retention pass-through hook (`--ndmo-classification`, `--retention-days`, `403 ERR_NDMO_CLASSIFICATION_DENIED` before `503`), `J-Sigma v1.1.0` rule provenance, hardened offline container kit (`Dockerfile`, `docker-compose.airgap.yml`, `0` runtime deps added), and **`106/106`** passing tests (`19` suites / `25` `.test.ts` files) · **Requires Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`** · **Default posture:** `0.0 B` WAN egress, `0.0 MiB` VRAM, lazy `node:sqlite`, **Saudi PDPL Article 29**, **NCA ECC-2:2024**, and **ZATCA Phase-2 Tags `1..9`** (`structuralPreCheckOnly: true`).

## 1. Quickstart and 10-Second CLI Demo

### 1.1 npx, pnpm dlx, and Lean CPU Installs

Run the offline end-to-end airlock demo (PII masking, policy denials, `409` fare-drift lock, `LIFO` rewind, and `Ed25519 + ML-DSA-65` Proof Pack) or check runtime posture with zero install scripts:

```bash
# 1. One-command offline demo and runtime health check
npx --yes --ignore-scripts @j-tech-sa/airlock-cli demo --json
pnpm dlx @j-tech-sa/airlock-cli doctor --json

# 2. Launch the localhost bilingual operations console (127.0.0.1 only)
pnpm dlx @j-tech-sa/airlock-cli ui --host 127.0.0.1 --port 4480

# 3. Lean CPU-only install omitting optional DuckDB (~93 MB) and local CUDA backend
npm install --omit=optional --ignore-scripts @j-tech-sa/airlock-cli
pnpm add --no-optional --ignore-scripts @j-tech-sa/airlock-cli
```

On `--omit=optional` / `--no-optional` installs, `demo`, `doctor`, `wrap-openapi`, `report`, `audit-verify`, `rewind`, `export-siem`, `proxy`, and `ui` all stay fully operational on lazy `node:sqlite` (`0.0 MiB` VRAM); `j-airlock replay` fails closed cleanly with `ERR_SIGMA_DUCKDB_UNAVAILABLE`.

### 1.2 Build from Source

Clone the repository, install strictly locked dependencies with lifecycle scripts disabled, build all three packages, and run the offline CLI:

```bash
git clone https://github.com/J-Tech-sa/J-Airlock.git
cd J-Airlock
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build
pnpm run typecheck
pnpm run test

node packages/airlock-cli/dist/cli-bin.js demo --json
node packages/airlock-cli/dist/cli-bin.js doctor --strict --json
```

### 1.3 TypeScript SDK Quickstart

Embed Door 1 outbound masking, Door 2 OpenAPI/MCP governance, GCC profiles, and post-quantum `.jflight` verification directly from the `9` subpaths of `@j-tech-sa/airlock`:

```typescript
import { createDoor1EgressAirlock } from '@j-tech-sa/airlock/egress';
import { createGccAirlockPolicyProfile } from '@j-tech-sa/airlock/policy';
import { exportAirlockSigmaPack } from '@j-tech-sa/airlock/recorder';

// 1. Default-OFF Door 1 egress airlock (0.0 B WAN egress)
const door1 = createDoor1EgressAirlock({
  config: { profile: 'saudi-sme' },
});
console.log({ masterEnabled: door1.toggleStore.getSnapshot().masterEnabled });

// 2. Build the saudi-sme GCC compliance profile (PDPL Art. 29 + ZATCA Tags 1..9)
const profile = createGccAirlockPolicyProfile('saudi-sme');
console.log({ profileId: profile.profileId, airgapLocked: profile.airgapLocked });

// 3. Compile all 28 ocsf-agent-v1 Sigma rules across 6 SIEM dialects (168 outputs)
const pack = exportAirlockSigmaPack();
console.log({ rules: pack.totalRules, dialects: pack.dialects.length });
```

See [core package README](packages/airlock/README.md), [UI console README](packages/airlock-ui/README.md), and [CLI README](packages/airlock-cli/README.md) for subpath and flag details.

---

## 2. Copy-Paste MCP Host Configurations

Wrap any local `stdio` MCP server using `StdioClientTransport`. Opaque mutating tools default honestly to `reversible: false` unless backed by a verified `compensate()` handler.

### 2.1 Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem-airlocked": {
      "command": "npx",
      "args": [
        "-y",
        "@j-tech-sa/airlock-cli",
        "proxy",
        "--profile",
        "saudi-sme",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "./workspace"
      ]
    }
  }
}
```

### 2.2 Claude Code

Add to `.mcp.json` in your repository root:

```json
{
  "mcpServers": {
    "repo-airlocked": {
      "type": "stdio",
      "command": "pnpm",
      "args": [
        "dlx",
        "@j-tech-sa/airlock-cli",
        "proxy",
        "--profile",
        "saudi-sme",
        "--",
        "node",
        "./my-mcp-server.js"
      ]
    }
  }
}
```

### 2.3 Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ops-airlocked": {
      "command": "j-airlock",
      "args": [
        "proxy",
        "--profile",
        "strict-airgap",
        "--",
        "node",
        "./my-mcp-server.js"
      ]
    }
  }
}
```

---

## 3. Why J-Airlock

Teams deploying AI agents in regulated environments need more than one-way regex redaction or unverified MCP wrappers. **`J-Airlock`** unifies outbound egress protection (**Door 1**), inbound tool execution governance (**Door 2**), reversible pseudonymization, SIEM telemetry, and post-quantum proof bundles inside a single `Apache-2.0` workspace:

| What Breaks Without J-Airlock | What J-Airlock Delivers | Verified Metric |
| :--- | :--- | :--- |
| **One-way `[REDACTED]` proxies break API workflows** while raw proxies leak personal identifiers | **Reversible `PiiSessionVault` Modes `1`/`2` + Arm C Checksummed Aliases:** Preserves multi-step workflows, detokenizes strictly in RAM, detects `1`-char edits, and wipes owned `Uint8Array` secrets | **`0 B` raw PII leaked** · **`100.0%` (`60/60`)** workflow completion · **`100.0%`** tamper catch |
| **Disabled cloud gates hide misconfigured sovereignty targets** or allow DNS-rebinding SSRF | **Policy-Before-Readiness (`403` before `503`) & Pinned-DNS Transport:** Non-PRC, external ZATCA VAT, metadata/CGNAT/redirect SSRF, budget, and loop breakers fail closed before outbound bytes leave | **`8/8`** default `OFF` · **`28/28`** Non-PRC · **`14/14`** SSRF · **`0.0 B` WAN** |
| **Opaque MCP servers & bloated OpenAPI specs** inflate context windows and fabricate rollback guarantees | **`Tier A` Honest `reversible: false` Proxy & `Tier B` `wrap-openapi`:** `403 ERR_NEEDS_UNDO_HANDLER`, `409 ERR_DRYRUN_STATE_DRIFT`, `UNDO_FAILED` recovery via `--resume`, and compact progressive tool catalogs | **`94.40%`–`96.12%`** OpenAPI token cut vs JSON · **`50/50`** `409` drift · **`20/20`** `UNDO_FAILED` |
| **Cloud risk judges lack calibration or output tokens** while uncalibrated regex misses real attacks | **Optional Calibrated `J-Decision-4B` RiskGate + Geometric OOD:** `0` RiskGate output tokens (`<= 7,702 MiB` edge `8 GB` SLA), Layer-0 + conformal anti-dilution abstention, CPU-only `0.0 MiB` default | **`0.00%`** unsafe auto-exec & false-deny on `test` (`540`) & `ood` (`340`) |
| **Tamperable JSON logs fail audit scrutiny** and Node `22` rejects native `ML-DSA-65` | **Pure-TS FIPS 204 `ML-DSA-65` + `Ed25519` `.jflight` & Proof Pack:** `ocsf-agent-v1` (`99` cols, `298` aliases), `28` Sigma rules × `6` dialects, optional NDMO metadata, bilingual EN/AR HTML Proof Pack, and `audit-verify` | **`168/168`** SIEM outputs · **`160/160`** ACVP KATs · **`6/6`** tamper rejects |

### 3.1 Comparison and When Not to Use J-Airlock

- **Standalone Operations Airlock (Not a Full Agent Runtime or SIEM):** J-Airlock sits around model calls and tool servers; it does not replace an enterprise SIEM platform, a full autonomous agent framework, or an identity provider.
- **CPU-First With Opt-In Local GPU:** Default installs require `0.0 MiB` VRAM and run entirely on Node.js `>= 22.18.0`. Optional local `J-Decision-4B Q4_0` scoring requires `@j-tech-sa/decision-llama` and CUDA-only `llama-server-decisions` (`<= 7,702 MiB` `8 GB` edge budget).
- **Local Structural Pre-Checks Only:** `validateZatcaStructuralPayload()` verifies ZATCA Phase-2 Tags `1..9` TLV syntax locally (`structuralPreCheckOnly: true`) and does not perform live ZATCA Fatoora portal clearance or formal legal DPIA sign-off.
- **Idempotent Upstream Compensation:** `Tier A` tools without verified `compensate()` hooks remain honestly `reversible: false`. Multi-step `Tier B` recovery (`j-airlock rewind --resume`) expects idempotent upstream cancellation routes.

---

## 4. Architecture and Three-Package Layout

```mermaid
flowchart LR
  Agent["AI Agent / MCP Host"] --> D1["Door 1: Egress Airlock (Default OFF)"]
  Agent --> D2A["Door 2 Tier A: MCP Proxy (stdio / HTTP)"]
  Agent --> D2B["Door 2 Tier B: wrap-openapi REST Proxy"]

  D1 --> Guards["403 Non-PRC, ZATCA, SSRF (Before 503)"]
  Guards --> Vault["PiiSessionVault (Modes 1 & 2, Arm C)"]
  Vault --> Adapters["8 Canonical Runtimes"]

  D2A --> Rbac["RBAC + Scrub + Honest reversible: false"]
  D2B --> Wal["dryRun 409 Drift + SqliteWalUndoLedger"]

  Adapters --> Spine["ocsf-agent-v1 + 28 Sigma Rules + 6 Dialects"]
  Rbac --> Spine
  Wal --> Spine
  Spine --> PQ[".jflight Ed25519 + ML-DSA-65 + Proof Pack"]
  PQ --> UI["@j-tech-sa/airlock-ui (127.0.0.1 Strict CSP)"]
```

| Package | Version | Exports & Binaries | Key Dependencies |
| :--- | :---: | :--- | :--- |
| [`@j-tech-sa/airlock`](packages/airlock/README.md) | `1.1.0` | `9` subpaths (`.`, `./schema`, `./policy`, `./recorder`, `./egress`, `./proxy`, `./openapi`, `./report`, `./cli`); `0` `@j-tech-sa/taac-ui` | `hono` (`4.13.28`), `yaml`, `zod`, `@modelcontextprotocol/sdk` (`1.32.3`) + peers (`taac* 0.7.0`, `decision* 1.1.0`, `sigma 1.1.0`, optional `duckdb`/`decision-llama`) |
| [`@j-tech-sa/airlock-ui`](packages/airlock-ui/README.md) | `1.1.0` | Loopback EN/AR Strict CSP Hono console (`AirlockConsoleHost`, `startDrawerServer`) | `hono` (`4.13.28`), `zod` + peers (`airlock >=1.1.0`, `taac* 0.7.0`) |
| [`@j-tech-sa/airlock-cli`](packages/airlock-cli/README.md) | `1.1.0` | Bins `j-airlock` & `airlock` (`./dist/cli-bin.js`, `0755`), `10` subcommands | Direct runtime deps for `npx`/`pnpm dlx`; optional `@j-tech-sa/decision-llama` |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for full state-machine diagrams, subpath layer ranks, CSS module boundaries, and zero-WAN trust model details. An optional hardened offline container kit ([`Dockerfile`](Dockerfile), [`.dockerignore`](.dockerignore), [`docker-compose.airgap.yml`](docker-compose.airgap.yml)) runs non-root `10001:10001` with `--read-only`, `--cap-drop=ALL`, `network_mode: "none"` by default, an opt-in `ui` profile bound strictly to `127.0.0.1:4480`, and `0` runtime dependencies added — see [`docs/DEPLOYMENT.md` §7](docs/DEPLOYMENT.md#7-offline-container-kit-and-air-gap-sha256-transfer).

---

## 5. Reference Blueprints and Core Capabilities

Three runnable offline bilingual blueprints ship with `100%` synthetic Saudi PDPL Article 29 fixtures:

| Blueprint | Focus | Run Command |
| :--- | :--- | :--- |
| [**Travel & Expense GCC**](examples/travel-expense-gcc/README.md) ([AR](examples/travel-expense-gcc/README.ar.md)) | `Tier B` OpenAPI `3.1.0`, `2,500 SAR` autonomous cap vs `3,200 SAR` `team` step-up, ZATCA Tags `1..9`, `409` fare drift, `UNDO_FAILED` + `--resume`, live console, Proof Pack | `CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --json` |
| [**SME Back-Office**](examples/sme-backoffice/README.md) ([AR](examples/sme-backoffice/README.ar.md)) | EN/AR invoices with Arabic-Indic `٠-٩` digits, external ZATCA `403`, indirect prompt-injection blocking, `6`-dialect SIEM export (`168/168`), zero-PII Proof Pack | `CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --json` |
| [**Coding Agent MCP**](examples/coding-agent-mcp/README.md) ([AR](examples/coding-agent-mcp/README.ar.md)) | Real child-process `stdio` MCP server wrapped via `StdioClientTransport`, env secret stripping, `AKIA` & PII masking, shell/CIDR blocks, honest `reversible: false` + opt-in `compensate()` | `CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/coding-agent-mcp/run.mjs --json` |

---

## 6. Verified Benchmarks and Honest Boundaries

All measurements come directly from [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) under `CUDA_VISIBLE_DEVICES=""` (`0.0 MiB` VRAM, `0.0 B` WAN, `powersave` governor, `3` warmups + `10` timed runs) and one gated CUDA `sm_120` evaluation (`<= 7,702 MiB` edge `8 GB` SLA). **Measured `v1.1.0` test suite:** **`106/106` passing across `19` suites / `25` `.test.ts` files** (`@j-tech-sa/airlock`: `88` [`86` offline + `2` loopback] / `15` suites; `@j-tech-sa/airlock-ui`: `7` / `2` suites; `@j-tech-sa/airlock-cli`: `11` / `2` suites; `0` failed, `0` skipped, `0` cancelled).

| Domain | Verified Metric | Measured Result |
| :--- | :--- | :--- |
| **Door 1 Privacy & Overhead** | `PiiSessionVault` Arm C scrub + RAM detokenize | **`0.2305 ms` med / `0.2448 ms` p95** (`c0`, `4,338.39 ops/s`) · `0.2182 ms` med (`c0-7`) |
| **Door 1 Local-Weight Probe** | `gemma-4-E4B` Arm A vs Arm C (`N = 60` EN/AR) | **`100.00%`** exact match on both · Arm C **`-41.15%` mean ms** (`1,466.55 -> 863.08 ms`) |
| **Door 2 `Tier A` & `Tier B`** | `Tier A` proxy + SQLite Sigma · `wrap-openapi` savings | **`1.1230 ms` med** (`c0`) · **`96.12%`** (`4`-ep) & **`94.40%`** (`50`-ep) vs JSON |
| **SIEM Replay (`100k` Rows)** | `SqliteSigmaEngine` vs `DuckDbSigmaEngine` (`256MB`) | **`62.2573 ms` (`1,606,237 ev/s`, `7.67x`)** on `c0-7` · **`100%` SHA-256 parity** (`28/28`) |
| **Benign ID Guard & 7-Surface** | `500,000` UUID/hex trials + pre/post DB/WAL/log sweep | **`0/500,000` false positives** (`8/8` PAN catch) · **`0` PII hits** (`5.31 MB` pre) |
| **Calibrated `4B` RiskGate** | Held-out `test` (`540`: `260 MIT` + `280 gcc`) · `ood` (`340`) | `test`: **`95.56%` acc**, `ECE15 = 0.041955`, **`0.00%` unsafe auto-exec / false-deny**, **`3,332 MiB`** VRAM |
| **OOD & Cold-Start** | Geometric OOD (`novelAttacksVsBenignTest`) · `N = 50` | **`0.971737` AUROC** · `SAC@5%` & `SAC@1%` fail closed to `Infinity` below floor |

**Key honest boundaries (full `12`-item list in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md#6-candid-tradeoffs-and-honest-boundaries)):**

- Reused `BIPIA` data lacks `EmailQA` bodies (`emailQaContextAvailable: false`); upstream `InjecAgent` benign rows contain literal `"<Attacker Instruction>"` (`AUROC 0.372396` test, mitigated by fail-closed `stepUp`); pooled `diagnosticAllOodVsAllTest` is `0.467952` (vs primary `0.971737` novel-attack separation).
- Anti-dilution `SAC@5%` certifies the deterministic Layer-0 ceiling (`0.999`: `164/540` `test`, `101/340` `ood`), and `asymmetricRisk` remains `Infinity` (`allowStepUpRate = 1.0`) until domain calibration logs clear sample floors (`N >= 104` / `N >= 528`).
- `wipeAirlockSessionRam()` zeroes owned `Uint8Array` secrets in place, while immutable V8 JavaScript strings await garbage collection.
- Live cloud Arm A vs Arm C fidelity requires authorized operator staging using synthetic canaries ([`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#8-authorized-live-cloud-staging-verification-checklist)).

---

## 7. Documentation and J-Tech Ecosystem

| Guide | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Door 1 / Door 2 topology, `9`-subpath graph, `PiiSessionVault`, rewind state machine, `ocsf-agent-v1`, `ML-DSA-65`, UI Foundation |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Offline `--frozen-lockfile --ignore-scripts`, `--omit=optional`, MCP configs, TLS 1.3 proxy, optional CUDA `4B`, offline hardened container kit & `.sha256` transfer, live-cloud staging checklist |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Complete `MIT` vs `gcc_synthetic_apache2` corpus breakdown, latency tables, calibration diagnostics, `106/106` test suite note, and honest boundaries |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | All `25` `AIRLOCK_ERROR_CODES` (incl. `ERR_NDMO_CLASSIFICATION_DENIED`), CLI/UI/crypto errors, `--resume` recovery, lazy `node:sqlite`, Strict CSP, and `audit-verify` exit codes |
| [`AGENTS.md`](AGENTS.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) | Module map, verification workflow, coding invariants, DCO, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |

Built and maintained in Riyadh, Saudi Arabia under **`J-Tech`** ([starify.thej.sa](https://starify.thej.sa/)) — **`4` `Apache-2.0` open-source foundations** plus **`2` private sovereign commercial flagships** (`$0.00` recurring vendor rent, `0.0 B` default WAN egress, **Saudi PDPL Article 29**). Protected marks per [`TRADEMARKS.md`](TRADEMARKS.md): **`J-Tech`**, **`J-Airlock`**, **`J-TaaC`**, **`J-Decision`**, **`J-Sigma`**, **`J-Agent`**, **`J-Star`**, and **`J-Cyber`**.

| Project | Role | License |
| :--- | :--- | :---: |
| **`J-Airlock`** (`@j-tech-sa/airlock*`) | Bidirectional AI operations airlock, reversible MCP/OpenAPI proxy, `.jflight` PQ custody | `Apache-2.0` |
| [**`J-TaaC`**](https://github.com/J-Tech-sa/J-TaaC) (`@j-tech-sa/taac*`) | Runtime protocol (`definePort()` / `defineTool()`), `PiiSessionVault`, undo primitives | `Apache-2.0` |
| [**`J-Decision`**](https://github.com/J-Tech-sa/J-Decision) (`@j-tech-sa/decision*`) | Calibrated System-1 decision control plane, conformal/OOD abstention, EN/AR gates | `Apache-2.0` |
| [**`J-Sigma`**](https://github.com/J-Tech-sa/J-Sigma) (`@j-tech-sa/sigma`) | Sigma-to-OCSF `6`-dialect compiler and local SQLite/DuckDB/OpenSearch evaluators | `Apache-2.0` |
| **`J-Agent`** ([starify.thej.sa](https://starify.thej.sa/)) | Private sovereign engineering organism (`الكائن التقني`, powered by `J-Star`) | Commercial / Private |
| **`J-Cyber`** ([starify.thej.sa](https://starify.thej.sa/)) | Private standalone Blue/Purple/RoE-Red SecOps control plane | Commercial / Private |

---

## 8. Security, Privacy, and Apache-2.0 License

- **Zero Telemetry & Saudi PDPL Article 29:** Door 1 defaults to `OFF` (`0.0 B` WAN egress), offline tests preload [`scripts/wan-egress-guard.mjs`](scripts/wan-egress-guard.mjs) (`14` blocked API surfaces), and all fixtures/issues must use `100%` synthetic data under **Saudi PDPL Article 29**.
- **Vulnerability Disclosure:** Report suspected vulnerabilities privately via [`SECURITY.md`](SECURITY.md) (`security@j-tech.sa`, `48h` acknowledgment / `5` business days triage) or [GitHub Security Advisories](https://github.com/J-Tech-sa/J-Airlock/security/advisories/new).
- **License, Attribution & Trademarks:** Licensed under the [Apache License 2.0](LICENSE). See [`NOTICE`](NOTICE) for full lockfile-derived attributions (including `hono`, `yaml`, `zod`, `@modelcontextprotocol/sdk`, optional `@duckdb/node-api`, and `OFL-1.1` fonts `Inter`, `Alexandria`, and `JetBrains Mono`) and [`TRADEMARKS.md`](TRADEMARKS.md) for brand guidelines.
- **Origin & Website:** Built by [**`J-Tech`**](https://starify.thej.sa/) in Riyadh, Saudi Arabia — [`https://starify.thej.sa/`](https://starify.thej.sa/).
