# J-Airlock Architecture Guide

> **Document:** Architecture Reference (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, `@j-tech-sa/airlock-cli` `v1.1.0`)
> **Authority:** J-Tech (Riyadh, Kingdom of Saudi Arabia) · **License:** [Apache-2.0](../LICENSE)
> **Default Posture:** `0.0 B` WAN egress · `$0.00` vendor hosting · `0.0 MiB` VRAM (CPU-first) · **PDPL Article 29**, **NCA ECC-2:2024**, **ZATCA Phase-2 Tags `1..9`** (`structuralPreCheckOnly: true`)
> **Companions:** [Deployment](./DEPLOYMENT.md) · [Benchmarks](./BENCHMARKS.md) · [Troubleshooting](./TROUBLESHOOTING.md)

---

## Contents

- [1. Bidirectional Airlock Topology](#1-bidirectional-airlock-topology)
  - [1.1 Door 1 Outbound Egress Airlock](#11-door-1-outbound-egress-airlock)
  - [1.2 Door 2 Inbound MCP and OpenAPI Airlock](#12-door-2-inbound-mcp-and-openapi-airlock)
  - [1.3 Precedence and Fail-Closed Execution Order](#13-precedence-and-fail-closed-execution-order)
- [2. Three-Package Workspace and Acyclic Subpath Graph](#2-three-package-workspace-and-acyclic-subpath-graph)
  - [2.1 Package Dependency Graph](#21-package-dependency-graph)
  - [2.2 Nine-Subpath Core API and Layer Ranks](#22-nine-subpath-core-api-and-layer-ranks)
- [3. Reversible Privacy Custody and RAM Wipe Lifecycle](#3-reversible-privacy-custody-and-ram-wipe-lifecycle)
  - [3.1 PiiSessionVault Stacking Modes 1 and 2](#31-piisessionvault-stacking-modes-1-and-2)
  - [3.2 Arm C Crockford Base32 Checksummed Aliases](#32-arm-c-crockford-base32-checksummed-aliases)
  - [3.3 Two-Layer Benign Identifier Guard](#33-two-layer-benign-identifier-guard)
  - [3.4 Seven-Surface Sweep and RAM Wipe Boundary](#34-seven-surface-sweep-and-ram-wipe-boundary)
- [4. Tier A and Tier B Reversibility State Machine](#4-tier-a-and-tier-b-reversibility-state-machine)
  - [4.1 State Transitions and Failure Recovery](#41-state-transitions-and-failure-recovery)
  - [4.2 Tier A Opaque MCP Honesty and Opt-In Compensation](#42-tier-a-opaque-mcp-honesty-and-opt-in-compensation)
  - [4.3 Tier B OpenAPI Wrapping and TOCTOU Drift Protection](#43-tier-b-openapi-wrapping-and-toctou-drift-protection)
- [5. Telemetry Spine, SIEM Compilation and Post-Quantum Custody](#5-telemetry-spine-siem-compilation-and-post-quantum-custody)
  - [5.1 ocsf-agent-v1 Schema Profile](#51-ocsf-agent-v1-schema-profile)
  - [5.2 Twenty-Eight Sigma Rules Across Packs A to D](#52-twenty-eight-sigma-rules-across-packs-a-to-d)
  - [5.3 Six-Dialect Compilation and Lazy SQLite vs DuckDB](#53-six-dialect-compilation-and-lazy-sqlite-vs-duckdb)
  - [5.4 Pure-TS FIPS 204 ML-DSA-65 and Hybrid Audit Ledger](#54-pure-ts-fips-204-ml-dsa-65-and-hybrid-audit-ledger)
  - [5.5 Bilingual Sovereign Proof Pack](#55-bilingual-sovereign-proof-pack)
- [6. Loopback Operations Console and Trust Model](#6-loopback-operations-console-and-trust-model)
  - [6.1 Modular Styling, Carbon Black and Paper White](#61-modular-styling-carbon-black-and-paper-white)
  - [6.2 Offline Fonts, Strict CSP and Access Control](#62-offline-fonts-strict-csp-and-access-control)
  - [6.3 Zero-WAN Trust Model](#63-zero-wan-trust-model)

---

## 1. Bidirectional Airlock Topology

J-Airlock is a standalone `Apache-2.0` bidirectional AI operations airlock that governs both outbound model/relay traffic (**Door 1**) and inbound tool execution (**Door 2**) over a single post-quantum, zero-PII audit spine. Core packages remain domain-neutral with zero dependencies on sibling commercial products.

```mermaid
flowchart LR
  Agent["AI Agent or MCP Host"] --> Door1["Door 1: Egress Airlock (Default OFF)"]
  Agent --> Door2A["Door 2 Tier A: MCP Proxy (stdio / HTTP)"]
  Agent --> Door2B["Door 2 Tier B: wrap-openapi REST Proxy"]

  subgraph D1["Outbound Governance (egress + policy)"]
    Door1 --> Prec["403 Non-PRC, ZATCA, SSRF (Before 503)"]
    Prec --> Toggle["AirlockToggleStore (masterEnabled = false)"]
    Toggle --> Vault1["PiiSessionVault (Modes 1 & 2, Arm C)"]
    Vault1 --> Caps["Budget Ledger & Loop Breaker (429)"]
    Caps --> Adapters["8 Canonical Runtime Adapters"]
  end

  subgraph D2["Tool Governance (proxy + openapi + policy)"]
    Door2A --> ScrubberA["PII Scrub + RBAC + RiskGate"]
    ScrubberA --> CompA["reversible: false (Opt-in compensate)"]
    Door2B --> DryRun["dryRun Precondition Hash (409 Drift)"]
    DryRun --> Wal["SqliteWalUndoLedger (LIFO / UNDO_FAILED)"]
  end

  Adapters --> Spine["ocsf-agent-v1 + 28 Sigma Rules + Zero-PII Pipeline"]
  CompA --> Spine
  Wal --> Spine
  Spine --> Flight[".jflight Hybrid Ed25519 + ML-DSA-65"]
  Flight --> Proof["Bilingual Sovereign Proof Pack & Loopback UI"]
```

### 1.1 Door 1 Outbound Egress Airlock

Door 1 (`createDoor1EgressAirlock()` in `@j-tech-sa/airlock/egress`) gates outbound LLM calls and remote MCP HTTP/SSE relays:

- **Default `OFF`:** `AirlockToggleStore` initializes with `masterEnabled = false` and all `8` runtime toggles disabled, holding outbound traffic at `0.0 B` WAN egress. Setting `J_AIRLOCK_AIRGAP_LOCK=1` or selecting `--profile strict-airgap` permanently locks Door 1 off.
- **Eight Canonical Runtimes (`CANONICAL_EXTERNAL_RUNTIME_IDS`):** `ollama`, `lmstudio`, `openai`, `gemini`, `anthropic`, `grok`, `openai_compatible`, and `mcp_http_sse`. Aliases such as `lm-studio`, `google`, `xai`, `openai-compatible`, and `mcp-http-sse` normalize via `normalizeExternalRuntimeId()`.
- **Local-First Routing:** `routeLocalFirstWithFailover()` attempts local endpoints first and escalates to a cloud candidate only when `allowCloudEscalation: true` is explicitly configured and the failure is a pre-egress health failure (never bypassing policy blocks).
- **Schema Metadata Stripping:** `stripSchemaMetadataDeep()` and `sanitizeOutboundToolDefinitions()` remove `$schema`, `$id`, and `strict` properties from serialized tool payloads before dispatch.
- **Budget and Loop Circuit-Breakers:** `SessionBudgetLedger` enforces `spend_cap`, `token_cap`, `turn_cap`, and `egress_cap` limits; `RunawayLoopCircuitBreaker` trips on `identical_call`, `oscillating`, and `retry_storm` patterns. Both fail closed with HTTP `429` at `0.0 B` additional WAN egress.

### 1.2 Door 2 Inbound MCP and OpenAPI Airlock

Door 2 governs tool invocations crossing between an AI agent and local or upstream systems:

- **`Tier A` MCP Proxy (`@j-tech-sa/airlock/proxy`):** Wraps opaque upstream MCP servers over `stdio` (`createTierAStdioMcpProxy()`, `StdioClientTransport` in `@j-tech-sa/airlock-cli`) or Streamable HTTP (`createTierAStreamableHttpGateway()`, `createTierAStreamableHttpProxy()`, `1 MiB` default body cap). Enforces role-based access control, PII scrubbing (including `notifications/progress` and `elicitation/create`), `AbortSignal` cancellation (`499 ERR_ABORTED`), `ocsf-agent-v1` telemetry, and optional `RiskGate` checks.
- **`Tier B` OpenAPI Wrapping (`@j-tech-sa/airlock/openapi`):** Parses local OpenAPI `3.0.x`/`3.1.x` JSON/YAML specs (`loadOpenApiDocument()` with `yaml@2.9.1`, local `#/...` `$ref` only, `2 MiB` max spec size, depth `32`, `4,096` expanded nodes) into compact J-TaaC progressive tool definitions with inferred PII tags (`wrapOpenApiToAirlockTools()`), REST proxy SSRF protection (`createAirlockRestProxyPort()`), and transactional undo via `AirlockTransactionHost`.
- **GCC Compliance Profiles (`@j-tech-sa/airlock/policy`):** `createGccAirlockPolicyProfile()` builds rule sets for `saudi-sme`, `gcc-enterprise`, and `strict-airgap` using `J-Decision` Layer-0 rules, SAR spend caps (ASCII and Arabic-Indic digits), `Asia/Riyadh` business hours (`createRiyadhBusinessHoursRule()` defaults to Sun–Thu `08:00–17:00`, configurable), UTC windows, CIDR scopes, and structural **ZATCA Phase-2 Tags `1..9`** TLV validation (`validateZatcaStructuralPayload()` returning `structuralPreCheckOnly: true`).

| Profile ID | Autonomous Cap (SAR) | Team Step-Up Cap (SAR) | Role Above Team Cap | Default `minAllowConfidence` | `airgapLocked` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `saudi-sme` | `2,500` | Unlimited (`Infinity`) | `admin` (`40`) | `0.85` | `false` |
| `gcc-enterprise` | `1,000` | `25,000` | `admin` (`40`) | `0.90` | `false` |
| `strict-airgap` | `0` | `0` | `admin` (`40`) | `0.94` | `true` |

### 1.3 Precedence and Fail-Closed Execution Order

Every Door 1 call evaluates policy denials (**HTTP `403`**) strictly **before** the disabled/air-gapped readiness check (**HTTP `503`** `ERR_AIRLOCK_EGRESS_DISABLED`), ensuring misconfigured sovereignty targets are always surfaced as explicit policy denials even when Door 1 is `OFF`:

1. `assertNonPrcAirlockTarget()` -> `403 ERR_PRC_EXTERNAL_DENIED` (`prc_host`, `prc_model`, `prc_ipv4`, `prc_ipv6`; covers Punycode, NAT64, IPv4-mapped IPv6).
2. `assertZatcaVatEgressPolicy()` -> `403 ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED` when `preserveCorporateZatcaVat: true` on external egress (`boundaryContext: 'external_egress'`).
3. `assertNdmoEgressPolicy()` -> `403 ERR_NDMO_CLASSIFICATION_DENIED` when `ndmoClassification` exceeds `maxExternalClassification` (or is unlabeled with `allowExternalForUnlabeled: false`) on external egress.
4. `validateExternalUrl()`, `assertSafeResolvedIp()`, and `safeExternalFetch()` -> `403` (`ERR_EXTERNAL_URL_INVALID`, `ERR_EXTERNAL_USERINFO_BLOCKED`, `ERR_EXTERNAL_REDIRECT_BLOCKED`, `ERR_EXTERNAL_SSRF_DENIED`) with pinned-socket dispatch preventing DNS rebinding across redirects or metadata IPs (`169.254.169.254`, `100.100.100.200`, `fe80::/10`, CGNAT `100.64.0.0/10`, reserved ports).
5. `toggleStore.assertReadyForRuntime()` -> `503 ERR_AIRLOCK_EGRESS_DISABLED` (`ERR_EXTERNAL_ABSENT` or `ERR_SOVEREIGN_AIRGAP_LOCKED`, `0` tokens generated, `0.0 B` WAN).
6. `SessionBudgetLedger` and `RunawayLoopCircuitBreaker` -> `429 ERR_AIRLOCK_BUDGET_EXCEEDED` / `429 ERR_AIRLOCK_LOOP_TRIPPED`.

---

## 2. Three-Package Workspace and Acyclic Subpath Graph

J-Airlock ships as three coordinated `Apache-2.0` ESM packages at `v1.1.0` (`"sideEffects": false`, Node `>= 22.18.0`, pnpm `>= 10.0.0`). See the live manifests: [core `package.json`](../packages/airlock/package.json), [UI `package.json`](../packages/airlock-ui/package.json), and [CLI `package.json`](../packages/airlock-cli/package.json).

### 2.1 Package Dependency Graph

```mermaid
flowchart TD
  CLI["@j-tech-sa/airlock-cli (Direct deps, bin: j-airlock / airlock)"]
  UI["@j-tech-sa/airlock-ui (Loopback Hono Console, peer: taac-ui)"]
  CORE["@j-tech-sa/airlock (Headless 9-Subpath Library, 0 taac-ui)"]
  TAAC["@j-tech-sa/taac, -http, -mcp (>=0.7.0 <1.0.0)"]
  TAACUI["@j-tech-sa/taac-ui (>=0.7.0 <1.0.0)"]
  DEC["@j-tech-sa/decision, -taac (>=1.1.0 <2.0.0)"]
  DECLLAMA["@j-tech-sa/decision-llama (Optional CUDA 4B)"]
  SIGMA["@j-tech-sa/sigma (>=1.1.0 <2.0.0)"]
  DUCK["@duckdb/node-api (Optional 2.0.1-r.1)"]

  CLI -->|direct dep| CORE
  CLI -->|direct dep| UI
  CLI -->|direct dep| TAAC
  CLI -->|direct dep| TAACUI
  CLI -->|direct dep| DEC
  CLI -->|direct dep| SIGMA
  CLI -.->|optionalDependency| DECLLAMA

  UI -->|peerDependency| CORE
  UI -->|peerDependency| TAAC
  UI -->|peerDependency| TAACUI

  CORE -->|peerDependency| TAAC
  CORE -->|peerDependency| DEC
  CORE -->|peerDependency| SIGMA
  CORE -.->|optional peer| DECLLAMA
  CORE -.->|optional peer| DUCK
```

Key isolation invariants:

- `@j-tech-sa/airlock` declares **`0` `@j-tech-sa/taac-ui` dependencies or peers**, keeping the core library strictly headless.
- `@j-tech-sa/airlock` declares all J-TaaC, J-Decision, J-Sigma, and optional `@duckdb/node-api` / `@j-tech-sa/decision-llama` packages in `peerDependencies` (avoiding duplicate SDK instances inside host applications). Direct `dependencies` are limited to `hono` (`4.13.28`), `yaml`, `zod`, and `@modelcontextprotocol/sdk` (`1.32.3`, exact pin matching `@j-tech-sa/taac-mcp` for nominal `Server` class type identity).
- `@j-tech-sa/airlock-cli` lists all runtime SDKs as direct `dependencies` so one-command `npx` or `pnpm dlx` launches work without requiring callers to pre-install peers. Only `@j-tech-sa/decision-llama` is an `optionalDependencies` entry (`@duckdb/node-api` flows optionally through `@j-tech-sa/sigma`).

### 2.2 Nine-Subpath Core API and Layer Ranks

Every subpath barrel uses pure `export *` re-exports inside an acyclic directed graph (`0` cycles, `0` deep relative imports):

| Subpath | Rank | Frozen Baseline Entries | Current `api-snapshot.json` Leaf Count | Primary Responsibility |
| :--- | :---: | :---: | :---: | :--- |
| `./schema` | `0` | `73` | `85` | Config Zod schemas (`jitless`), `25`-key `AIRLOCK_ERROR_CODES` (incl. `ERR_NDMO_CLASSIFICATION_DENIED`), `ocsf-agent-v1` (`99` cols, `298` aliases), NDMO schemas, canonical `PdplUnmaskedPiiError` re-export |
| `./policy` | `1` | `85` | `94` | PRC tables, Non-PRC guard, pinned-DNS SSRF + transport, `ndmo-classification.ts`, ZATCA/env scrubber, budget ledger, loop breaker, GCC profiles, `AirlockRiskGateHost` |
| `./recorder` | `1` | `100` | `152` | `28` Sigma rules (`Packs A..D`), `6`-dialect exporter w/ optional `J-Sigma v1.1.0` rule provenance, SQLite/DuckDB replay, `benign-id-guard.ts`, `7`-surface sweep, `.jflight` (optional `ndmoGovernance`), pure-TS FIPS 204 `ML-DSA-65` |
| `./egress` | `2` | `77` | `78` | Door 1 airlock, `AirlockToggleStore`, `PiiSessionVault` Modes `1`/`2`, Arm C alias table, `8` runtime adapters, local-first router, admin tools |
| `./openapi` | `2` | `56` | `56` | Door 2 `Tier B` `wrap-openapi`, REST proxy, schema builder, `AirlockTransactionHost`, `SqliteWalUndoLedger`, LIFO rewind & `--resume` |
| `./report` | `2` | `49` | `55` | Bilingual static Proof Pack HTML/Markdown generator (`ndmo-proof-pack.ts`), Strict CSP assets, `audit-verify` (`ERR_INVALID_NDMO_METADATA`), `runOneBitTamperSelfTest()` |
| `./proxy` | `3` | `38` | `38` | Door 2 `Tier A` `stdio`/Streamable HTTP MCP proxy, opt-in `compensate()` registry, elicitation guard, `Tier B` HTTP host |
| `./cli` | `4` | `13` | `13` | Programmatic `runAirlockDemo()`, `runAirlockDoctor()`, MCP snippet builders, and re-exports (`6` overlapping leaf symbols) |
| `.` *(root)* | `5` | *(aggregates)* | `558` | Unified `export *` barrel across the `7` library subpaths (`571 - 13 = 558`, excludes `./cli` side effects) |

> **Snapshot reconciliation note:** In `packages/airlock/api-snapshot.json`, the frozen baseline header records `frozenTotalEntries: 491` (`485` unique symbols across the `8` leaf subpaths excluding the `6` `./cli` re-exports). Including `v1.1.0` optional NDMO helpers (`./schema`, `./policy`, `./report`) and internal module barrel exports in `./recorder` (`152` vs `100`) and `./egress` (`78` vs `77`), the current `subpaths` leaf sum is `571`, and the root `.` barrel exposes `558` symbols (excluding `./cli`'s `13` entries).

---

## 3. Reversible Privacy Custody and RAM Wipe Lifecycle

Under **Saudi PDPL Article 29**, J-Airlock ensures natural-person identifiers never cross external model boundaries or touch persistent audit artifacts in raw form.

### 3.1 PiiSessionVault Stacking Modes 1 and 2

`createStackedOutboundPrivacyPort()` in `@j-tech-sa/airlock/egress` runs two ordered scrubbing passes backed by `@j-tech-sa/taac`'s `PiiSessionVault`:

- **Mode 1 (`stackingMode: 'mode1'`, default):** Runs `PiiSessionVault` **first** to mint reversible handles (`pii_ref:<16hex>` or Arm C short aliases) for PDPL personal data, then invokes an optional `OutboundPrivacyPort` (`externalPort` / `secondaryRedactor`) as a contextual catch-all. `assertExactPlaceholderMultisetAndOrder()` verifies that every minted placeholder survives the secondary scrubber intact; any mutation or drop fails closed with `400 ERR_PII_HANDLE_CORRUPTED`.
- **Mode 2 (`stackingMode: 'mode2'`, opt-in `detectSpans()`):** Calls `detectSpans()` on the external privacy port. Reversible non-secret spans (`reversible: true`) enter `PiiSessionVault` for RAM restoration; secret spans (`reversible: false` or secret classes) are replaced one-way (`[REDACTED_SECRET]`) and never enter reversible storage.
- **Arabic-Indic Normalization:** `normalizeArabicIndicPdplRuns()` converts Eastern Arabic-Indic digits (`٠-٩`) to ASCII before identifier detection so masked IDs, phones, IBANs, and SAR amounts behave identically across English and Arabic inputs.

### 3.2 Arm C Crockford Base32 Checksummed Aliases

`SessionHandleAliasTable` (`packages/airlock/src/egress/alias-table.ts`) supports short, typo-resistant wire aliases alongside canonical `pii_ref:<16hex>` vault handles (`24` characters):

- **Format:** `@<CAT3>_<SEQ32>_<CHECK2>` (for example, `@NID_1_K7`), where `<CAT3>` is a `3`-character category prefix (`NID`, `IQM`, `IBN`, `PHN`, `EML`, `TIN`, `CRD`, `NAM`, `ADR`, `IP4`, `MAC`, `AWS`, `JWT`, `SEC`, `PII`), `<SEQ32>` is Crockford Base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), and `<CHECK2>` is a `2`-character positional checksum computed by `computeCrockfordCheck2()` (`verifyShortChecksummedSyntax()`).
- **Tamper Defense:** A `1`-character mutation on a checksummed alias fails checksum verification immediately with `400 ERR_PII_HANDLE_CORRUPTED` rather than silently resolving to a sibling identity. Inbound streaming chunks are restored strictly in RAM via `restoreTokensInRam()`.

### 3.3 Two-Layer Benign Identifier Guard

Random UUIDs (`8-4-4-4-12` hex) and `16`-hex-char handles (`undo_<16hex>`, `tok_<16hex>`) occasionally contain decimal substrings that trigger Luhn `credit_card` checks or `9665` + `8`-digit `phone` regex matches. `packages/airlock/src/recorder/benign-id-guard.ts` eliminates these false positives without weakening detection:

1. **Layer 1 (Mint Hygiene):** `mintCleanUuid()` and `mintCleanHexToken()` retry newly generated `evt_`, `undo_`, `tok_`, and UUID identifiers up to `16` times (with verified structural fallback) so generated IDs never collide with Luhn or `phone`-in-UUID patterns.
2. **Layer 2 (Context-Aware Filter):** `isBenignIdentifierLuhnMatch()`, `filterBenignIdentifierPiiMatches()`, and `scrubPreservingBenignIds()` suppress `credit_card` hits strictly inside bounded UUID or handle tokens lacking card context (`card`, `pan`, etc.), and suppress `phone` hits **strictly** inside `UUID_TOKEN_RE` lacking phone context (`phone`, `tel`, `mob`, `mobile`, `whatsapp`, `cell`, `جوال`, `هاتف`). Bare PANs, bare phone numbers, and context-labeled UUIDs remain `100%` fail-closed.

### 3.4 Seven-Surface Sweep and RAM Wipe Boundary

`sweepSevenSurfaces()` and `assertZeroPiiSevenSurfaces()` (`@j-tech-sa/airlock/recorder`) scan all `7` persistence and diagnostic surfaces (`db`, `db_wal`, `jsonl`, `json`, `stdout`, `stderr`, `error`) and raise `PdplUnmaskedPiiError` (`ERR_PDPL_UNMASKED_PII`, canonically re-exported from `@j-tech-sa/decision-taac`) on any unmasked finding.

At session close, `wipeAirlockSessionRam()` clears `PiiSessionVault`, resets `SessionHandleAliasTable` maps, and executes `.fill(0)` on J-Airlock-owned `Uint8Array` session secrets (post-wipe detokenization fails closed with `ERR_PII_HANDLE_CORRUPTED`).

> **Honest runtime boundary:** Standard JavaScript immutable `string` primitives already allocated on the V8 heap cannot be overwritten in place and remain in process memory until V8 garbage collection reclaims them.

---

## 4. Tier A and Tier B Reversibility State Machine

### 4.1 State Transitions and Failure Recovery

`AirlockTransactionHost` persists transaction recovery records in `SqliteWalUndoLedger` (`journal_mode = wal`, `busy_timeout = 5000`, `synchronous = 1` / `NORMAL`) using the four statuses defined in `packages/airlock/src/openapi/rewind-recovery.ts`: `COMMITTED`, `UNDO_PENDING`, `UNDO_FAILED`, and `UNDONE`.

```mermaid
stateDiagram-v2
  [*] --> DRY_RUN: dryRun computes preconditionStateHash
  DRY_RUN --> DRIFT_409: State hash changed before execute
  DRIFT_409 --> DRY_RUN: Operator re-runs preview
  DRY_RUN --> COMMITTED: execute with approval token
  COMMITTED --> UNDO_PENDING: rewind begins LIFO unwind
  UNDO_PENDING --> UNDONE: All undo steps succeed
  UNDO_PENDING --> UNDO_FAILED: Upstream rejects step - 500 COMPENSATION_FAILED
  UNDO_FAILED --> UNDO_PENDING: j-airlock rewind --resume txId
  UNDONE --> [*]
```

### 4.2 Tier A Opaque MCP Honesty and Opt-In Compensation

Third-party MCP servers rarely expose transactional `dryRun()` or `undo()` primitives. J-Airlock refuses to fabricate rollback guarantees:

- **Default `reversible: false`:** Any mutating `Tier A` tool without a verified compensation hook is marked `irreversible` (`DEFAULT_IRREVERSIBLE_REASON` in `proxy-stdio.ts`), emits no undo token, and rejects naive undo requests.
- **Opt-In `compensate()` Registry:** Operators may register a verified `TierACompensateHandler` via `TierACompensateRegistry` (`createTierARegisterCompensationTool()`, `createTierAListCompensationsTool()`). Only tools with verified handlers advertise `reversible: true` and enter the `taac_undo` -> `UNDONE` path.

### 4.3 Tier B OpenAPI Wrapping and TOCTOU Drift Protection

For REST APIs wrapped by `wrapOpenApiToAirlockTools()` (`@j-tech-sa/airlock/openapi`):

- **Scaffold Safety:** Mutating endpoints lacking an explicit `undo()` handler or `irreversibleReason` are marked `needs_undo_handler` and fail closed with `403 ERR_NEEDS_UNDO_HANDLER` until implemented or explicitly classified.
- **TOCTOU Lock:** `dryRun()` captures `preconditionStateHash`. If upstream state changes before `execute()` commits (for example, during human review), the transaction halts with `409 ERR_DRYRUN_STATE_DRIFT`.
- **Idempotent Resume:** During multi-step saga rewind (reverse LIFO order), if step `k` fails with an upstream `5xx` error, `persistMidChainFailedGroupRecord()` records `UNDO_FAILED` (`COMPENSATION_FAILED`) with exact `rolledBackUndoTokens` and `uncompensatedUndoTokens` — never emitting a false `UNDONE`. Re-running `j-airlock rewind --db <path> --resume <txId> --role team` resumes idempotently from the first uncompensated step (`409 ERR_UNDO_RESUME_CONFLICT` guards conflicting resume cursors).

---

## 5. Telemetry Spine, SIEM Compilation and Post-Quantum Custody

### 5.1 ocsf-agent-v1 Schema Profile

`OCSF_AGENT_SCHEMA_PROFILE` (`id: 'ocsf-agent-v1'` in `@j-tech-sa/airlock/schema`) extends `ocsf-extended-v1` with **`99` SQL columns**, `36` new allowlisted unmapped keys (including `ndmo_classification` and `ndmo_retention_days`), and **`298` total unmapped aliases** (including `ndmo.classification` and `ndmo.retention_days`; `allowArbitraryUnmappedKeys: false`). Unmapped or disallowed keys fail closed inside `AirlockSigmaEvaluator` (`ERR_SIGMA_DISALLOWED_FIELD`, `ERR_SIGMA_UNMAPPED_FIELD`).

### 5.2 Twenty-Eight Sigma Rules Across Packs A to D

All `28` `Apache-2.0` Sigma-for-Agents rules target `product: j-airlock` and partition cleanly across `4` packs (`7` rules each) inside `packages/airlock/src/recorder/rules-pack-{a,b,c,d}.ts`:

| Pack | Category | Rule Names (`7` per Pack = `28` Total) |
| :--- | :--- | :--- |
| **Pack A** (`rules-pack-a.ts`) | `egress_airlock` | `airlock-egress-001` (Non-PRC), `airlock-egress-002` (ZATCA VAT external), `airlock-egress-003` (SSRF metadata), `airlock-egress-004` (Secrets / `AKIA[0-9A-Z]{16,}`), `airlock-egress-005` (PII handle corruption), `airlock-egress-006` (Air-gap non-zero WAN canary), `airlock-egress-007` (Restricted local-to-cloud escalation) |
| **Pack B** (`rules-pack-b.ts`) | `mcp_airlock` | `airlock-mcp-001` (EN/AR indirect prompt injection), `airlock-mcp-002` (Shell chaining), `airlock-mcp-003` (Path traversal / credential reads), `airlock-mcp-004` (Unscoped CIDR), `airlock-mcp-005` (Base64 obfuscation), `airlock-mcp-006` (Secret exfiltration via tool sink), `airlock-mcp-007` (Uncompensated destructive `Tier A` call) |
| **Pack C** (`rules-pack-c.ts`) | `openapi_airlock` | `airlock-biz-001` (SAR spend cap / split tx), `airlock-biz-002` (Off-hours `Asia/Riyadh`), `airlock-biz-003` (Rapid mutation loop), `airlock-biz-004` (`409` dry-run drift), `airlock-biz-005` (`ERR_NEEDS_UNDO_HANDLER`), `airlock-biz-006` (`COMPENSATION_FAILED`), `airlock-biz-007` (Bulk PII tokenization) |
| **Pack D** (`rules-pack-d.ts`) | `policy_gate` | `airlock-pol-001` (Budget breaker trip), `airlock-pol-002` (Loop breaker open), `airlock-pol-003` (`auditor` mutation / RBAC), `airlock-pol-004` (ZATCA TLV structural failure), `airlock-pol-005` (RiskGate OOD / trap / deny), `airlock-pol-006` (`ERR_PDPL_UNMASKED_PII`), `airlock-pol-007` (`.jflight` tamper / algorithm downgrade) |

### 5.3 Six-Dialect Compilation and Lazy SQLite vs DuckDB

`exportAirlockSigmaPack()` compiles all `28` rules across `6` dialects (`168` total outputs, `0` warnings): `sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, and `qradar_aql`. Optional `J-Sigma v1.1.0` rule provenance fields (`sourceSha256`, `level`, `tags`, and `schemaProfileId`) are passed through on `CompiledAirlockSiemRule` and `CompiledRuleOutputSchema` when supplied (`168/168` outputs populated).

- **Default Engine (`SqliteSigmaEngine`):** Uses Node `22`'s built-in `node:sqlite` resolved lazily via `process.getBuiltinModule('node:sqlite')` inside initialization rather than top-level static imports, eliminating `ExperimentalWarning: SQLite` noise on startup and `--help`/`--json` commands.
- **Optional Analytics Engine (`DuckDbSigmaEngine`):** Loaded dynamically via `@j-tech-sa/sigma/duckdb` only when `j-airlock replay` or `runDuckDbReplay()` runs (`memoryLimit: '256MB'` default). Omitting `@duckdb/node-api` keeps core workflows operational and causes `replay` to fail closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE`. Both engines produce identical SHA-256 match digests (`verifySqliteDuckDbParity()`).

### 5.4 Pure-TS FIPS 204 ML-DSA-65 and Hybrid Audit Ledger

Because Node `v22.22.3` rejects native `ML-DSA-65` key generation (`ERR_INVALID_ARG_VALUE`), `@j-tech-sa/airlock/recorder` ships a zero-dependency pure-TypeScript FIPS 204 implementation using `node:crypto` `shake128`/`shake256` (`ml-dsa-65-{primitives,keygen,sign,adapter}.ts`):

- **Exact Key and Signature Sizes:** `ML_DSA_65_PUBLIC_KEY_BYTES = 1,952`, `ML_DSA_65_SECRET_KEY_BYTES = 4,032`, `ML_DSA_65_SIGNATURE_BYTES = 3,309`, `ML_DSA_65_SEED_BYTES = 32`, `ML_DSA_65_MAX_CONTEXT_BYTES = 255`.
- **Hybrid Custody Envelope (`.jflight`):** `createJFlightRecorder()` signs every ledger entry with `sigAlg: 'ed25519+ml-dsa-65'`, storing public keys only under `.jflight/keys/` (`ed25519.pub.pem` + `ML-DSA-65` public key), chained SHA-256 hashes in `.jflight/audit.jsonl`, anchor manifests in `.jflight/anchor-manifest.json`, and decision receipts in `.jflight/gate-receipts.json`. Algorithm downgrade under `gcc-enterprise` or `strict-airgap` triggers `airlock-pol-007` and `ERR_SIGALG_DOWNGRADE`.
- **Self-Test Coverage:** Verified against `160/160` NIST ACVP FIPS 204 KAT vectors (`25` KeyGen, `90` SigGen, `45` SigVer) plus `6/6` tamper/downgrade vectors via `runOneBitTamperSelfTest()`.

### 5.5 Bilingual Sovereign Proof Pack

`generateSovereignProofPack()` (`@j-tech-sa/airlock/report`) emits self-contained English and Arabic audit bundles (`proof-pack.en.html`, `proof-pack.ar.html`, `summary.md`, `summary.json`, `.jflight/`, offline fonts, CSS, and brand PNGs). When optional `ndmoClassification` or `retentionDays` are provided (`report/ndmo-proof-pack.ts`), `ndmoGovernance` is stamped into `summary.json`, `summary.md`, `proof-pack.{en,ar}.html`, and `ocsfSample.unmapped_attrs`. All rendered strings pass through structured `{ text } | { code }` segments (`proof-pack-segments.ts`) with odd-backtick-safe inline code formatting, HTML/Markdown escaping, and `0` raw Markdown backticks in HTML/DOM output. `verifySovereignProofPack()` (`j-airlock audit-verify <dir>`) re-verifies signatures, digests, zero private keys in `.jflight/`, PDPL Article 29 statutory hygiene, optional `ndmoGovernance` (`v1.0.0` packs without it remain valid; malformed or empty `ndmoGovernance` fails with exit `1` `ERR_INVALID_NDMO_METADATA`), and `0.0 B` raw PII.

---

## 6. Loopback Operations Console and Trust Model

`@j-tech-sa/airlock-ui` provides a standalone, domain-agnostic loopback (`127.0.0.1` / `::1`) operations console (`startDrawerServer()`, `AirlockConsoleHost`) backed directly by `AirlockTransactionHost` and `JFlightRecorder`. It registers seven generic J-TaaC tools (`airlock.actions.{list,inspect,approve,reject,revert,resume,rerun}`) and defaults to an empty state with zero hardcoded demo IDs.

### 6.1 Modular Styling, Carbon Black and Paper White

Styles live in five focused CSS modules (`598` total lines, each well below the `400`-line limit) under `packages/airlock-ui/src/styles/` (build-copied to `dist/styles/`):

| Stylesheet | Lines | Role |
| :--- | :---: | :--- |
| `jt-tokens.css` | `73` | Canonical Carbon Black dark and Paper White light design tokens (`--jt-ink-3: #7A7A7A` AA, `--jt-brand: #0284C7`, neutral toast shadow) |
| `jt-base.css` | `129` | Base reset, offline `@font-face` rules, typography, RTL spacing (`Alexandria` `line-height: 1.75`, `letter-spacing: 0`) |
| `jt-chrome.css` | `145` | `100dvh` frame, `42px` topbar, `224px` sidebar, `28px` statusbar, adaptive inspector widths (`compact`/`default`/`wide`/`hidden`) |
| `jt-components.css` | `193` | Table, filter chips, monochrome buttons, inputs, `<select>`, `<details>`, `6px` status dots, toast, mobile `>= 44×44 px` touch targets |
| `jt-taac-bridge.css` | `58` | Scoped bridge layered under `jt.components` for dynamic `/styles/taac-ui.css` (`toTaacUiStylesheet(NEUTRAL_THEME, { includeVars: false, layer: 'jt.components' })`) |

The console adopts exactly `10` structural UI parts (`01–05`, `08–12`): topbar (`01`), sidebar (`02`), statusbar with bottom-start `logo-cyan{-rev}.png` lockup (`03`), resizable inspector (`04`), operations table (`05`), filter bar (`08`), status dots and micro-tags (`09`), monochrome buttons/tabs (`10`), form controls and `<details>` (`11`), and toasts (`12`). Parts `06` (chat composer) and `07` (login/TOTP screens) are intentionally excluded.

### 6.2 Offline Fonts, Strict CSP and Access Control

All assets ship locally inside `packages/airlock-ui/assets/` and `packages/airlock/assets/` under `OFL-1.1` (zero CDN requests):

- **Fonts:** `inter-latin.woff2` (`48,256 B`), `alexandria-arabic.woff2` (`31,348 B`), `alexandria-latin.woff2` (`30,140 B`), `jetbrains-mono-latin.woff2` (`31,340 B`), plus `inter-OFL.txt`, `alexandria-OFL.txt`, and `jetbrains-mono-OFL.txt`.
- **Brand Marks:** `logo-cyan.png` (`51,338 B`) and `logo-cyan-rev.png` (`51,049 B`).
- **Strict CSP (`STRICT_CONSOLE_CSP` and `STRICT_PROOF_PACK_CSP`):**

```text
default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'; connect-src 'self' http://127.0.0.1:*
```

No inline `<style>` tags, no `style=` attributes, no `url("data:...")`, and no keyboard shortcut traps exist anywhere in the console or Proof Pack. Dynamic bidirectional values wrap IDs and metrics inside `<bdi dir="ltr">` with Western `0–9` numerals.

- **Strict 4-Role RBAC (`ROLE_RANKS`):** `admin (40) > team (30) > user (20) > auditor (15)`. The `auditor` role is strictly read-only: any mutating action or GPU toggle attempt returns `403 ERR_FORBIDDEN`. Step-up approvals enforce explicit checkbox confirmation (`403 ERR_STEPUP_REQUIRED` in the console runtime; `ERR_STEP_UP_REQUIRED` in `AirlockRiskGateHost`).

### 6.3 Zero-WAN Trust Model

| Boundary | Enforcement Mechanism | Result |
| :--- | :--- | :--- |
| Default Process Network | Door 1 `masterEnabled = false`; offline test preload [wan-egress-guard.mjs](../scripts/wan-egress-guard.mjs) blocks `14` API surfaces across `12` families | `0.0 B` WAN egress |
| Console Bind Host | `isLoopbackHost()` in `drawer-server.ts` accepts strict `127.0.0.1` and `::1` IP literals only (`ERR_NON_LOOPBACK_FORBIDDEN` otherwise) | No LAN/WAN exposure |
| Static Asset Serving | `resolvePackageRoot()` walks up to `@j-tech-sa/airlock-ui` `package.json`; `readSafeStaticAsset()` checks `realpath()` + `startsWith(realBase + path.sep)` | Zero path traversal |
| Optional GPU Toggle | `J-Decision-4B Q4_0` defaults `OFF` (`0.0 MiB` VRAM); enabling without mounted weights fails closed (`503 ERR_DECISION_WEIGHTS_UNAVAILABLE`) | CPU-first stability |
