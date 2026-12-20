# J-Airlock Deployment Guide

> **Document:** Deployment, Hardening, and Staging Verification Guide (`v1.0.0`)
> **Authority:** J-Tech (Riyadh, Kingdom of Saudi Arabia) · **License:** [Apache-2.0](../LICENSE)
> **Default Posture:** `0.0 B` WAN egress · `$0.00` vendor hosting · `0.0 MiB` VRAM (`<= 512 MiB` idle RSS on CPU-only install)
> **Companions:** [Architecture](./ARCHITECTURE.md) · [Benchmarks](./BENCHMARKS.md) · [Troubleshooting](./TROUBLESHOOTING.md)

---

## Contents

- [1. Prerequisites and Three-Package Matrix](#1-prerequisites-and-three-package-matrix)
- [2. Locked Offline and Lean CPU Installation](#2-locked-offline-and-lean-cpu-installation)
  - [2.1 Frozen Lockfile Install Without Scripts](#21-frozen-lockfile-install-without-scripts)
  - [2.2 Lean CPU Rollout With Omit Optional](#22-lean-cpu-rollout-with-omit-optional)
  - [2.3 Health Verification via doctor](#23-health-verification-via-doctor)
- [3. MCP Host Integration Configurations](#3-mcp-host-integration-configurations)
  - [3.1 Claude Desktop Configuration](#31-claude-desktop-configuration)
  - [3.2 Claude Code Configuration](#32-claude-code-configuration)
  - [3.3 Cursor Configuration](#33-cursor-configuration)
  - [3.4 Proxy Flags and Environment Scrubbing](#34-proxy-flags-and-environment-scrubbing)
- [4. Loopback Console, TLS Reverse Proxy and Storage Permissions](#4-loopback-console-tls-reverse-proxy-and-storage-permissions)
  - [4.1 Strict Loopback Host Binding](#41-strict-loopback-host-binding)
  - [4.2 Reverse Proxy TLS 1.3 and Caller Role Authentication](#42-reverse-proxy-tls-13-and-caller-role-authentication)
  - [4.3 SQLite WAL and Flight Directory Permissions](#43-sqlite-wal-and-flight-directory-permissions)
- [5. Optional Local CUDA J-Decision-4B RiskGate](#5-optional-local-cuda-j-decision-4b-riskgate)
- [6. Air-Gap Tarball Verification, Audit Checks and Upgrades](#6-air-gap-tarball-verification-audit-checks-and-upgrades)
- [7. Authorized Live-Cloud Staging Verification Checklist](#7-authorized-live-cloud-staging-verification-checklist)
- [8. Saudi Statutory Compliance Scope](#8-saudi-statutory-compliance-scope)

---

## 1. Prerequisites and Three-Package Matrix

J-Airlock requires **Node.js `>= 22.18.0`** (for lazy `process.getBuiltinModule('node:sqlite')` support) and **pnpm `>= 10.0.0`**. The root workspace intentionally omits `"packageManager"` so CI runners using `pnpm/action-setup` never clash on version pins.

| Package | Version | Role | Required Dependencies | Optional Dependencies / Peers |
| :--- | :---: | :--- | :--- | :--- |
| `@j-tech-sa/airlock` | `1.0.0` | Headless `9`-subpath core library | `hono`, `yaml`, `zod`, `@modelcontextprotocol/sdk` (`1.32.2`) + peers (`taac`, `taac-http`, `taac-mcp`, `decision`, `decision-taac`, `sigma`) | `@duckdb/node-api` (`2.0.1-r.1`), `@j-tech-sa/decision-llama` (`>=1.1.0 <2.0.0`) |
| `@j-tech-sa/airlock-ui` | `1.0.0` | Loopback bilingual EN/AR console | `hono`, `zod` + peers (`airlock`, `taac`, `taac-http`, `taac-ui`) | None |
| `@j-tech-sa/airlock-cli` | `1.0.0` | Executable CLI (`j-airlock`, `airlock`) | Direct dependencies on all required packages above (`npx` / `pnpm dlx` ready) | `@j-tech-sa/decision-llama` (`^1.1.0`); `@duckdb/node-api` flows optionally via `@j-tech-sa/sigma` |

Package manifests: [core `package.json`](../packages/airlock/package.json), [UI `package.json`](../packages/airlock-ui/package.json), [CLI `package.json`](../packages/airlock-cli/package.json).

---

## 2. Locked Offline and Lean CPU Installation

### 2.1 Frozen Lockfile Install Without Scripts

Workspace `.npmrc` sets `ignore-scripts=true`, `save-exact=true`, `auto-install-peers=false`, and `strict-peer-dependencies=true`. Always install with lifecycle scripts disabled:

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build
pnpm run typecheck
pnpm test
```

For air-gapped environments using a pre-populated pnpm store or local vendor tarballs, add `--offline`:

```bash
pnpm install --frozen-lockfile --ignore-scripts --offline
```

### 2.2 Lean CPU Rollout With Omit Optional

For CPU-only hosts where `100k`-row DuckDB analytics and local CUDA RiskGate inference are unnecessary, omit optional dependencies:

```bash
# pnpm
pnpm add --no-optional --ignore-scripts @j-tech-sa/airlock-cli

# npm / npx staging install
npm install --omit=optional --ignore-scripts @j-tech-sa/airlock-cli
```

Skipping optional dependencies drops both `@j-tech-sa/decision-llama` and `@j-tech-sa/sigma`'s **`93 MB`** `@duckdb/node-api` native addon:

- **Memory footprint:** `0.0 MiB` VRAM and `<= 512 MiB` idle RSS target on `SqliteSigmaEngine`.
- **Fully operational subcommands:** `demo`, `doctor`, `wrap-openapi`, `report`, `audit-verify`, `rewind`, `export-siem`, `proxy`, and `ui` all operate identically on SQLite without DuckDB.
- **Fail-closed analytics behavior:** Invoking `j-airlock replay` without `@duckdb/node-api` exits `1` with `ERR_SIGMA_DUCKDB_UNAVAILABLE` and prints the reinstall hint (`pnpm add @duckdb/node-api`).

### 2.3 Health Verification via doctor

Verify runtime readiness before connecting any MCP host:

```bash
# Default check (exits 0 when required checks pass, even if optional addons warn)
j-airlock doctor --json

# Strict check (requires all checks including optional DuckDB and decision-llama to pass)
j-airlock doctor --strict --json
```

> **Lean CPU note:** On `--no-optional` / `--omit=optional` installs without `@duckdb/node-api` or `@j-tech-sa/decision-llama`, `j-airlock doctor --json` exits `0` (`ok: true`, `strictOk: false`, with `optional_duckdb` and `optional_decision_llama` set to `warn`), whereas `--strict` requires every optional check to report `pass` and exits `1` when any optional addon is omitted.

`runAirlockDoctor()` checks all `7` items offline with `0.0 B` WAN egress and `0` `ExperimentalWarning: SQLite` stderr lines:

| Check ID | Passing Status | Meaning |
| :--- | :---: | :--- |
| `node_version` | `pass` | Node.js `>= 22.18.0` detected |
| `door1_default_off` | `pass` | Door 1 `masterEnabled` starts `false` (`0.0 B` WAN) |
| `node_sqlite_lazy` | `pass` | `node:sqlite` builtin available via lazy `process.getBuiltinModule` |
| `ml_dsa_65_selftest` | `pass` | Pure-TS FIPS 204 `ML-DSA-65` signer verified (`pk 1,952 B`, `sig 3,309 B`) |
| `loopback_bind` | `pass` | Target `--host` passes strict loopback check |
| `optional_duckdb` | `pass` / `warn` | `warn` cleanly when omitted under `--no-optional` (`sqlite_only` active) |
| `optional_decision_llama` | `pass` / `warn` | `warn` cleanly when optional local CUDA backend is absent |

Run the offline end-to-end smoke (masking, policy denials, `409` drift, `LIFO` rewind, and signed Proof Pack) with:

```bash
j-airlock demo --json
```

---

## 3. MCP Host Integration Configurations

Use these copy-paste configurations to place J-Airlock in front of local `stdio` MCP servers. All snippets use `StdioClientTransport` (`reversible: false` by default on opaque upstream tools).

### 3.1 Claude Desktop Configuration

File: `claude_desktop_config.json`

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

### 3.2 Claude Code Configuration

File: `.mcp.json`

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

### 3.3 Cursor Configuration

File: `.cursor/mcp.json`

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

### 3.4 Proxy Flags and Environment Scrubbing

Supported `j-airlock proxy` (or bare `j-airlock [options] -- <mcp-cmd>`) flags from `packages/airlock-cli/src/args.ts`:

| Flag | Default | Purpose |
| :--- | :---: | :--- |
| `--profile <id>` | `saudi-sme` | Select `saudi-sme`, `gcc-enterprise`, or `strict-airgap` |
| `--db <path>` | In-memory | Path to persistent `SqliteWalUndoLedger` database file |
| `--flight <dir>` | Disabled | Directory or `.jsonl` file path for hybrid `ed25519+ml-dsa-65` `.jflight` logging |
| `--env-passthrough <list>` | Empty | Comma-separated allowlist of environment variable names forwarded to the child MCP server after `scrubAirlockEnvironment()` strips provider secrets |

See [Coding Agent MCP Blueprint](../examples/coding-agent-mcp/README.md) for a runnable local example.

---

## 4. Loopback Console, TLS Reverse Proxy and Storage Permissions

### 4.1 Strict Loopback Host Binding

Launch the live bilingual operations console on loopback:

```bash
j-airlock ui \
  --host 127.0.0.1 \
  --port 4480 \
  --profile saudi-sme \
  --db ./state/airlock-undo.sqlite \
  --flight ./state/flight/airlock.jflight.jsonl \
  --lang en \
  --theme dark
```

> **Important bind-host note:** Both `j-airlock ui` and `j-airlock demo --ui` validate `--host` first with `isLoopbackBindHost()` (which allows `127.0.0.1`, `::1`, and `localhost`) and then with `isLoopbackHost()` from `@j-tech-sa/airlock-ui/src/drawer-server.ts`, which enforces **strict `127.0.0.1` or `::1` IP literals only**. Pass `127.0.0.1` or `::1` (passing `localhost` or `0.0.0.0` fails closed with `ERR_NON_LOOPBACK_FORBIDDEN`).

### 4.2 Reverse Proxy TLS 1.3 and Caller Role Authentication

Never expose the raw loopback Hono server directly to a LAN or WAN interface. When remote operator access is required on an enterprise intranet:

1. Keep `j-airlock ui` bound strictly to `127.0.0.1:4480`.
2. Terminate **TLS 1.3** (mTLS or organization SSO / identity proxy) on a reverse proxy sitting in front of `127.0.0.1:4480`.
3. **Authenticate and overwrite `x-caller-role` at the proxy:** `@j-tech-sa/airlock-ui` maps `x-caller-role` (`admin`, `team`, `user`, `auditor`; defaults to `team` if omitted) to strict `ROLE_RANKS` (`40 > 30 > 20 > 15`). Always strip client-supplied `x-caller-role` headers at the reverse proxy and inject the verified identity's role server-side.
4. Preserve the server-emitted `Content-Security-Policy` header (`style-src-attr 'none'`), `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

### 4.3 SQLite WAL and Flight Directory Permissions

Restrict state directories to the service account (`0700` on directories, `0600` on database/WAL/key files):

```bash
mkdir -p ./state/flight
chmod 0700 ./state ./state/flight
umask 077
```

Remember that `SqliteWalUndoLedger` creates sidecar `-wal` and `-shm` files alongside the main `.sqlite` file; keep all three on the same local POSIX filesystem (avoid NFS mounts for WAL locking) and ensure backups capture consistent snapshots.

---

## 5. Optional Local CUDA J-Decision-4B RiskGate

CPU-only mode (`0.0 MiB` VRAM) is the default for all profiles. For optional local calibrated risk scoring on an `8 GB` edge GPU (`<= 7,702 MiB` VRAM budget):

- **Package:** `@j-tech-sa/decision-llama` (`>=1.1.0 <2.0.0`, optional peer/dependency).
- **Binary requirement:** Use the CUDA-only `llama-server-decisions` binary (`0` Vulkan libs linked). Never default heavy inference onto an integrated Intel GPU (`Vulkan0`).
- **Recommended runtime flags:**
  - Model: `J-Decision-4B Q4_0` (measured peak process VRAM **`3,332 MiB`** on RTX PRO 5000 `sm_120`, CUDA `13.2`, well within the `7,702 MiB` `8 GB` SLA).
  - Set `--cot-mode off` (`0` RiskGate output tokens; single-pass calibrated logprobs).
  - Export `GGML_CUDA_DISABLE_GRAPHS=1` for stable execution.
- **Default state:** The RiskGate GPU toggle in `@j-tech-sa/airlock-ui` starts strictly `OFF` (`0.0 MiB` VRAM). Enabling it without mounted weights fails closed with `503 ERR_DECISION_WEIGHTS_UNAVAILABLE`. `auditor` role attempts return `403 ERR_FORBIDDEN`.
- **Model-class distinction:** `J-Decision-4B Q4_0` is a `42/42`-layer LoRA decision-classification finetune (`0` output tokens), not a general free-form JSON generator. Generative probes use `gemma-4-E4B_q4_0-it.gguf` (`3,442 MiB` measured).
- **Calibration sample floor:** Conformal selective thresholds fail closed to `Infinity` (routing all non-Layer-0 items to `stepUp`) below **`N = 104`** calibration samples for `SAC@5%` and **`N = 528`** for `SAC@1%`. Do not expect autonomous neural auto-allow throughput until domain-specific calibration logs satisfy those floors.

---

## 6. Air-Gap Tarball Verification, Audit Checks and Upgrades

Verify package integrity, Proof Packs, and offline execution before promotion:

1. **Tarball digests & signatures:** Verify SHA-256 checksums and SRI hashes against your release manifest prior to copying `.tgz` files across an air-gap boundary.
2. **Proof Pack verification (`audit-verify`):**

```bash
j-airlock report --out ./audit-pack --profile gcc-enterprise --report-id Q4-CHECK
j-airlock audit-verify ./audit-pack --json
```

   Exit code `0` confirms valid `ed25519+ml-dsa-65` signatures, chained SHA-256 anchors, gate receipts, zero private keys stored inside `.jflight/`, PDPL Article 29 statutory hygiene, and `0.0 B` raw PII. Exit code `1` indicates tampering, downgrade, PII, or key exposure; exit code `2` indicates usage errors or missing files.

3. **Zero-WAN verification harness:** Run automated offline suites with [wan-egress-guard.mjs](../scripts/wan-egress-guard.mjs) preloaded:

```bash
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs --test
```

4. **SemVer upgrade policy:** Pin exact versions in production lockfiles (`save-exact=true`). Keep `@j-tech-sa/taac*` (`>=0.6.0 <1.0.0`), `@j-tech-sa/decision*` (`>=1.1.0 <2.0.0`), and `@j-tech-sa/sigma` (`>=1.0.0 <2.0.0`) aligned to one resolved copy per package (`strictPeerDependencies: true`) to prevent duplicate runtime registries or mismatched `TaacError` classes. Re-run `j-airlock doctor --strict --json`, `j-airlock demo --json`, and `audit-verify` after every upgrade.

---

## 7. Authorized Live-Cloud Staging Verification Checklist

Because offline verification blocks all non-loopback sockets (`0.0 B` WAN), run this staging checklist under explicit organizational authorization **using synthetic canary data only** (zero real customer PII) before enabling Door 1 in production:

- [ ] **1. Explicit Opt-In:** Set `masterEnabled: true` only inside an isolated staging workspace and confirm `J_AIRLOCK_AIRGAP_LOCK` is unset. Never enable Door 1 by default in shared templates.
- [ ] **2. Synthetic Canary Dataset:** Prepare EN/AR nested JSON fixtures (`depth 1..4`) using synthetic IDs only (for example, `1099000001`, `SA0000000000000000000001`, `+966550000001`, `300000000000003`).
- [ ] **3. Non-PRC & ZATCA Negative Tests:** Confirm blocked PRC hosts/models/IPs return `403 ERR_PRC_EXTERNAL_DENIED` and `preserveCorporateZatcaVat: true` returns `403 ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED` with `0` upstream bytes sent.
- [ ] **4. Pinned-DNS, Live TLS Certificate & HTTP `302`/`429` Checks:** Confirm `safeExternalFetch()` validates real vendor TLS certificate chains on pinned IPs, blocks `302` redirects (`403 ERR_EXTERNAL_REDIRECT_BLOCKED`), rejects URL userinfo/metadata IPs (`403`), and handles upstream `429` rate limits cleanly without bypassing policy checks.
- [ ] **5. Live Cloud Arm A vs Arm C Copy-Fidelity Probe:** Send the `depth 1..4` synthetic canary workflows against the target cloud provider using canonical `pii_ref:<16hex>` (**Arm A**) and short checksummed `@NID_1_K7` (**Arm C**). Verify `100%` exact placeholder copy-fidelity, zero silent substitution, and `0.0 B` raw canary PII in vendor request logs. *(Uncalibrated cloud APIs without token logprobs carry higher calibration error — see [Benchmarks](./BENCHMARKS.md).)*
- [ ] **6. Budget & Loop-Breaker Trip Drills:** Set low staging caps (for example, `$0.10` / `500` tokens / `2` turns) and trigger identical calls to confirm fail-closed `429 ERR_AIRLOCK_BUDGET_EXCEEDED` and `429 ERR_AIRLOCK_LOOP_TRIPPED` halts with `0.0 B` additional egress.
- [ ] **7. `allowCloudEscalation` Audit Review:** Simulate local endpoint refusal (`ECONNREFUSED`), verify failover occurs **only** when `allowCloudEscalation: true`, and inspect `.jflight/audit.jsonl` for `airlock-egress-007` (`local_to_cloud`) entries with zero raw PII.
- [ ] **8. Mandatory Teardown:** Revert `masterEnabled: false`, unset staging provider API keys, execute `wipeAirlockSessionRam()`, run `j-airlock audit-verify <staging-flight-dir> --json`, and confirm `wanEgressBytes === 0` returns to default posture.

---

## 8. Saudi Statutory Compliance Scope

J-Airlock implements technical safeguards aligned with three Saudi regulatory baselines. Keep documentation and audit evidence strictly scoped to what the software technically verifies:

- **PDPL Article 29 (Cross-Border Residency and PII Masking):** Enforces default `0.0 B` outbound WAN egress, reversible `PiiSessionVault` pseudonymization across Door 1 and Door 2, and `7`-surface zero-PII enforcement. Technical pseudonymization complements — and does not replace — formal organizational legal adequacy assessments where free-form non-PII context could indirectly identify an individual.
- **NCA ECC-2:2024:** Supports loopback isolation, strict `4`-role RBAC (`admin: 40 > team: 30 > user: 20 > auditor: 15`), strict CSP headers, environment secret scrubbing, `ocsf-agent-v1` audit telemetry, and hybrid `ed25519+ml-dsa-65` `.jflight` tamper-evident logging.
- **ZATCA Phase-2 Tags `1..9` (`structuralPreCheckOnly: true`):** Validates Base64 TLV structure and `15`-digit VAT TIN syntax (`/^[3][0-9]{13}[3]$/`) locally. This structural pre-check does **not** perform cryptographic clearance against the live ZATCA Fatoora portal.

For runnable domain examples, see [Travel & Expense GCC](../examples/travel-expense-gcc/README.md), [SME Back-Office](../examples/sme-backoffice/README.md), and [Coding Agent MCP](../examples/coding-agent-mcp/README.md).
