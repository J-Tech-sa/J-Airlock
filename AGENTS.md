# AGENTS.md — Engineering Standards & AI Agent Guide for `J-Airlock`

> **Maintainer:** `J-Tech` Systems Architecture Board (Saudi Arabia)  
> **Project:** **`J-Airlock`** (`v1.1.0` — *Sovereign Apache-2.0 Bidirectional AI Operations Airlock — Door 1 Egress, Door 2 MCP & OpenAPI Proxy, `ocsf-agent-v1`, `28` Sigma Rules, Pure-TS `ML-DSA-65`, and Bilingual Loopback Console*)  
> **Primary Documentation:** [`README.md`](./README.md) · [`README.ar.md`](./README.ar.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`SECURITY.md`](./SECURITY.md) · [`TRADEMARKS.md`](./TRADEMARKS.md) · [`CHANGELOG.md`](./CHANGELOG.md)

Every external developer and AI coding agent working in this repository MUST read [`README.md`](./README.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`SECURITY.md`](./SECURITY.md), and [`TRADEMARKS.md`](./TRADEMARKS.md) before proposing changes or writing code, and MUST follow the architecture map, commands, and engineering invariants below.

---

## 1. Three-Package Architecture & Dependency DAG

This monorepo ships three strictly acyclic `Apache-2.0` ESM packages (`"sideEffects": false`, Node.js `>= 22.18.0`, `pnpm >= 10.0.0`):

```text
@j-tech-sa/airlock-cli  ──>  @j-tech-sa/airlock-ui  ──>  @j-tech-sa/airlock
          │                            │                          │
          └── direct deps              └── peer: taac-ui          └── headless (0 taac-ui)
              (npx / pnpm dlx)             (loopback only)            9 ESM subpaths
```

| Path | Package | Key Responsibility |
| :--- | :--- | :--- |
| [`packages/airlock/`](./packages/airlock/) | `@j-tech-sa/airlock` | Headless core library exporting `9` subpaths (`.`, `./schema`, `./policy`, `./recorder`, `./egress`, `./proxy`, `./openapi`, `./report`, `./cli`). Keeps `0` `@j-tech-sa/taac-ui` dependencies and `0` `openapi-types`. |
| [`packages/airlock-ui/`](./packages/airlock-ui/) | `@j-tech-sa/airlock-ui` | Standalone localhost (`127.0.0.1` / `::1`) bilingual EN/AR Hono console projecting live `AirlockTransactionHost` and `JFlightRecorder` state with Strict CSP (`style-src-attr 'none'`), `5` CSS modules (`<= 400` LOC each), offline `OFL-1.1` fonts, and `7` generic `J-TaaC` tools. |
| [`packages/airlock-cli/`](./packages/airlock-cli/) | `@j-tech-sa/airlock-cli` | Executable CLI (`j-airlock` and `airlock` bins at `./dist/cli-bin.js`, mode `0755`) with direct runtime dependencies (`@j-tech-sa/decision-llama` optional) and `10` subcommands (`demo`, `doctor`, `wrap-openapi`, `report`, `audit-verify`, `export-siem`, `replay`, `rewind`, `ui`, `proxy`). |
| [`examples/`](./examples/) | Reference blueprints | Three runnable offline EN/AR blueprints: `travel-expense-gcc`, `sme-backoffice`, and `coding-agent-mcp`. |
| [`docs/`](./docs/) | Technical guides | `ARCHITECTURE.md`, `DEPLOYMENT.md`, `BENCHMARKS.md`, and `TROUBLESHOOTING.md`. |
| [`brand/assets/`](./brand/assets/) | Local brand assets | `4` canonical PNG logos and `5` offline SVG badges (`0` external URLs). |
| [`scripts/`](./scripts/) | Build & gate tooling | `lint-file-sizes.mjs`, `lint-architecture.mjs`, `audit-spdx.mjs`, `verify-dts-contract.mjs`, `verify-oss-gates.mjs`, `pack-release-lib.mjs`, `pack-release.mjs`, and `wan-egress-guard.mjs`. |
| [`Dockerfile`](./Dockerfile) | Container kit | Digest-pinned multi-stage air-gap container (`10001:10001`, `--read-only`, `--cap-drop=ALL`, `network_mode: "none"` default, opt-in `ui` profile in `docker-compose.airgap.yml`). |

### Core Subpath Layer Ranks (`packages/airlock/src/`)

| Subpath | Rank | Contents |
| :--- | :---: | :--- |
| `./schema` | `0` | Config Zod schemas (`jitless`), `25`-key `AIRLOCK_ERROR_CODES` (incl. `ERR_NDMO_CLASSIFICATION_DENIED`), `ocsf-agent-v1` (`99` cols, `298` aliases), NDMO schemas, canonical `PdplUnmaskedPiiError` re-export |
| `./policy` | `1` | Non-PRC tables/guard, pinned-DNS SSRF + transport, `ndmo-classification.ts`, ZATCA/env scrubber, budget ledger, loop breaker, GCC profiles (`saudi-sme`, `gcc-enterprise`, `strict-airgap`), `AirlockRiskGateHost` |
| `./recorder` | `1` | `28` Sigma rules (`Packs A..D`), `6`-dialect exporter (`J-Sigma v1.1.0` provenance), SQLite/DuckDB replay, `benign-id-guard.ts`, `7`-surface zero-PII sweep, `.jflight` (optional `ndmoGovernance`), pure-TS FIPS 204 `ML-DSA-65` |
| `./egress` | `2` | Door 1 airlock (default `OFF`), `AirlockToggleStore`, `PiiSessionVault` Modes `1`/`2`, Arm C Crockford aliases, `8` runtime adapters, local-first router, RAM wipe |
| `./openapi` | `2` | Door 2 `Tier B` `wrap-openapi`, REST proxy, schema builder, `AirlockTransactionHost`, `SqliteWalUndoLedger`, LIFO rewind and `--resume` |
| `./report` | `2` | Bilingual static Proof Pack generator (`ndmo-proof-pack.ts`, `proof-pack.{en,ar}.html`, `summary.{md,json}`), Strict CSP asset stager, `audit-verify` (`ERR_INVALID_NDMO_METADATA`), `runOneBitTamperSelfTest()` |
| `./proxy` | `3` | Door 2 `Tier A` `stdio`/Streamable HTTP MCP proxy, opt-in `compensate()` registry (`reversible: false` default), elicitation guard, `Tier B` HTTP host |
| `./cli` | `4` | Programmatic `runAirlockDemo()`, `runAirlockDoctor()`, MCP snippet builders, and shared re-exports (no argv side effects) |
| `.` | `5` | Unified `export *` barrel aggregating the `7` library subpaths (excludes `./cli` runtime side effects) |

Each domain directory carries a concise `FLOW.md` (`<= 70` lines) and uses pure `export *` barrels (`<= 60` LOC) with `0` cycles and `0` deep `../../../` imports.

---

## 2. Build, Test, Verification & Pack Commands

Prerequisites: **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`**. Root `package.json` intentionally omits `"packageManager"`. `.npmrc` sets `ignore-scripts=true`, `save-exact=true`, `auto-install-peers=false`, and `strict-peer-dependencies=true`.

```bash
# 1. Locked install without lifecycle scripts
pnpm install --frozen-lockfile --ignore-scripts

# 2. Build all 3 packages (copies static CSS/JS assets, sets 0755 on dist/cli-bin.js)
pnpm run build

# 3. Typecheck build + test projects
pnpm run typecheck

# 4. Run offline and 127.0.0.1 loopback test suites (0.0 B WAN; v1.1.0: 106/106, 19 suites / 25 .test.ts)
pnpm run test

# 5. Enforce LOC, DAG, SPDX, frozen .d.ts snapshot, and OSS repository gates
pnpm run lint:sizes
pnpm run lint:arch
pnpm run audit:spdx
pnpm run verify:dts -- --check
pnpm run verify:gates

# 6. Pack and audit all 3 deterministic tarballs (delete .tarballs/ after local checks)
pnpm run pack:release -- --skip-build
rm -rf .tarballs
```

> Note: `pnpm run lint:sizes` enforces `warnings=0 errors=0`, and `hono` stays pinned on `4.x` (`pnpm-workspace.yaml` + `.github/dependabot.yml` `semver-major` ignore) to match `@j-tech-sa/taac-http@0.7.0` and `@modelcontextprotocol/sdk@1.32.3`.

Run the three offline blueprints under `scripts/wan-egress-guard.mjs`:

```bash
CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --json
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --json
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/coding-agent-mcp/run.mjs --json
```

Quick CLI smoke checks (`0.0 B` WAN, `0.0 MiB` VRAM):

```bash
node packages/airlock-cli/dist/cli-bin.js --version
node packages/airlock-cli/dist/cli-bin.js --help
node packages/airlock-cli/dist/cli-bin.js demo --json
node packages/airlock-cli/dist/cli-bin.js doctor --json
```

---

## 3. Standing Engineering Invariants

1. **Zero-WAN Default & Lazy Built-Ins:**
   - Door 1 starts with `masterEnabled = false` (`0.0 B` WAN egress). Policy denials (`403`, including `ERR_NDMO_CLASSIFICATION_DENIED`) execute strictly before readiness rejections (`503 ERR_AIRLOCK_EGRESS_DISABLED`).
   - Load `node:sqlite` lazily via `process.getBuiltinModule('node:sqlite')` (never top-level static imports) so non-SQLite commands emit `0` `ExperimentalWarning: SQLite` lines on `stderr`.
   - Load `@duckdb/node-api` lazily via `@j-tech-sa/sigma/duckdb`; omitting optional dependencies (`--no-optional` / `--omit=optional`) must leave every command except `replay` operational, with `replay` failing closed via `ERR_SIGMA_DUCKDB_UNAVAILABLE`.
2. **Saudi PDPL Article 29 Synthetic Fixtures:**
   - Every fixture, test, example, screenshot, and issue reproduction MUST use `100%` synthetic anonymized data (for example, `1099000001`, `2099000002`, `١٠٩٩٠٠٠٠٠١`, `SA0000000000000000000001`, `+966550000001`, `300000000000003`, `*.invalid`).
   - Enforce zero raw personal data across all `7` persistence and diagnostic surfaces (`db`, `db_wal`, `jsonl`, `json`, `stdout`, `stderr`, `error`).
   - Structural ZATCA validation covers Tags `1..9` locally (`structuralPreCheckOnly: true`).
3. **Permissive Non-PRC Licensing & SPDX Headers:**
   - Runtime, optional, peer, and dev dependencies must declare only `Apache-2.0`, `MIT`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`, `0BSD`, `Unlicense`, or `CC0-1.0` (bundled fonts under `assets/fonts/` use `OFL-1.1`).
   - Every `.ts`, `.tsx`, `.mjs`, and `.js` source file must include `// SPDX-License-Identifier: Apache-2.0` within lines `1–3`.
4. **Modularity, Barrel Hygiene & Behavioral Tests:**
   - Target `<= 400` LOC per source file (`600` hard ceiling), `<= 400` LOC per CSS file, `<= 150` LOC per function (`250` hard ceiling), `<= 60` LOC for `index.ts` re-export barrels, and `<= 70` lines per `FLOW.md`.
   - Write behavioral tests using `node:test` and `node:assert/strict`; never write source-grepping tests calling `readFileSync` inside `__tests__/`.
5. **Security, UI, Accessibility & Strict CSP:**
   - Enforce `ROLE_RANKS` (`admin: 40 > team: 30 > user: 20 > auditor: 15`) with read-only `auditor` rejections (`403 ERR_FORBIDDEN`).
   - Bind the console strictly to `127.0.0.1` or `::1` (`ERR_NON_LOOPBACK_FORBIDDEN` otherwise).
   - Keep `STRICT_CONSOLE_CSP` and `STRICT_PROOF_PACK_CSP` intact (`style-src-attr 'none'`, zero `<style>` tags, zero `style=` attributes, zero `url("data:...")`, zero external CDNs, and zero keyboard-shortcut markup or global shortcut traps).
   - Wrap Latin IDs, codes, metrics, and UTC timestamps in `<bdi dir="ltr">` with Western `0–9` numerals for Arabic RTL parity.
6. **Honest Reversibility & Post-Quantum Custody:**
   - Mark opaque third-party `Tier A` MCP tools `reversible: false` by default unless backed by a verified `compensate()` handler.
   - Persist partial mid-rewind failures as `UNDO_FAILED` (`COMPENSATION_FAILED`), never as false `UNDONE`.
   - Keep pure-TS FIPS 204 `ML-DSA-65` (`pk 1,952 B`, `sk 4,032 B`, `sig 3,309 B`) paired with `Ed25519` (`ed25519+ml-dsa-65`), rejecting private keys inside `.jflight/` and algorithm downgrades.
7. **Eight Canonical Brand Marks (English Latin Letters Only):**
   - Per [`TRADEMARKS.md`](./TRADEMARKS.md) and [`NOTICE`](./NOTICE), always write **`J-Tech`**, **`J-Airlock`**, **`J-TaaC`**, **`J-Decision`**, **`J-Sigma`**, **`J-Agent`**, **`J-Star`**, and **`J-Cyber`** in **English Latin letters** across code, manifests, docs, UIs, receipts, and logs.
8. **Clean Packaging & Zero-Leak Repository:**
   - Keep packed `.tgz` archives free of `.map`, `src/`, `tests/`, `AGENTS.md`, `README.*.md`, `workspace:*`, machine-local paths, and secrets.
   - Never commit `.tarballs/` or `*.tgz` files. Update `packages/airlock/api-snapshot.json` (`491` frozen / `485` unique, `558` root exports) only on intentional public API changes verified with `pnpm run verify:dts`.
   - Do not modify upstream dependency pins without running `pnpm run audit:spdx` to verify single-instance SDK resolution across `node_modules/.pnpm`.
