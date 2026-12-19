# Changelog

All notable changes to **`J-Airlock`** (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, and `@j-tech-sa/airlock-cli`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added

- **Three-Package `Apache-2.0` Workspace (`v1.0.0`):**
  - **`@j-tech-sa/airlock`:** Headless `9`-subpath core ESM library (`.`, `./schema`, `./policy`, `./recorder`, `./egress`, `./proxy`, `./openapi`, `./report`, `./cli`) with zero `@j-tech-sa/taac-ui` dependency, `sideEffects: false`, and strict TypeScript declarations verified under both `NodeNext` and `Bundler` resolution (`491` frozen contract entries / `485` unique symbols).
  - **`@j-tech-sa/airlock-ui`:** Standalone localhost (`127.0.0.1` / `::1`) bilingual EN/AR operations console (`AirlockConsoleHost`, `startDrawerServer`, `createDrawerHonoApp`) projecting live `AirlockTransactionHost` and `JFlightRecorder` state with Carbon Black and Paper White themes, `5` modular CSS files (`598` LOC total), offline `OFL-1.1` fonts (`Inter`, `Alexandria`, `JetBrains Mono`), bottom-start `logo-cyan{-rev}.png` lockup, Strict CSP (`style-src-attr 'none'`), and `7` generic `J-TaaC` console tools (`airlock.actions.{list,inspect,approve,reject,revert,resume,rerun}`).
  - **`@j-tech-sa/airlock-cli`:** One-command executable CLI (`j-airlock` and `airlock` bins at `./dist/cli-bin.js`, mode `0755`) with direct runtime dependencies for `npx` / `pnpm dlx` execution and `10` subcommands (`demo`, `doctor`, `wrap-openapi`, `report`, `audit-verify`, `export-siem`, `replay`, `rewind`, `ui`, `proxy`).
- **Door 1 Outbound Egress Airlock (`@j-tech-sa/airlock/egress` & `./policy`):**
  - Default-`OFF` `AirlockToggleStore` (`masterEnabled = false`, `0.0 B` WAN egress, `J_AIRLOCK_AIRGAP_LOCK=1` / `strict-airgap` hard lock).
  - Policy-before-readiness precedence (`403` before `503 ERR_AIRLOCK_EGRESS_DISABLED`): Non-PRC host/model/IPv4/IPv6/Punycode/NAT64 blocking (`403 ERR_PRC_EXTERNAL_DENIED`), external ZATCA corporate VAT preservation blocking (`403 ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED`), and pinned-socket SSRF protection (`safeExternalFetch()`, redirect/userinfo/metadata blocking).
  - Reversible `PiiSessionVault` stacking (**Mode 1** vault-first + multiset integrity check; **Mode 2** opt-in `detectSpans()`), Arabic-Indic digit normalization, Arm C Crockford Base32 checksummed aliases (`@NID_1_K7`), `8` canonical runtime adapters (`ollama`, `lmstudio`, `openai`, `gemini`, `anthropic`, `grok`, `openai_compatible`, `mcp_http_sse`), local-first failover, schema metadata stripping, budget/loop circuit breakers (`429`), and RAM wipe (`wipeAirlockSessionRam()`).
- **Door 2 Inbound MCP Proxy and OpenAPI Wrapping (`@j-tech-sa/airlock/proxy` & `./openapi`):**
  - **`Tier A` MCP Proxy:** `stdio` (`StdioClientTransport` in `@j-tech-sa/airlock-cli`) and Streamable HTTP (`1 MiB` body cap) proxying with RBAC, PII scrubbing (`notifications/progress`, `elicitation/create`), `AbortSignal` (`499`), honest `reversible: false` default on opaque mutating tools, and opt-in `TierACompensateRegistry` (`compensate()`).
  - **`Tier B` OpenAPI Wrapping:** Local OpenAPI `3.0.x`/`3.1.x` JSON/YAML parsing (`yaml@2.9.1`, `#/...` `$ref` only, `2 MiB` / depth `32` / `4,096` nodes), PII field inference, fail-closed `needs_undo_handler` scaffolding (`403 ERR_NEEDS_UNDO_HANDLER`), `dryRun()` precondition hash locking (`409 ERR_DRYRUN_STATE_DRIFT`), `SqliteWalUndoLedger` persistence (`COMMITTED`, `UNDO_PENDING`, `UNDO_FAILED`, `UNDONE`), and idempotent `j-airlock rewind --resume` recovery (`409 ERR_UNDO_RESUME_CONFLICT`).
  - **GCC Policy Profiles:** `saudi-sme`, `gcc-enterprise`, and `strict-airgap` profiles combining `J-Decision` Layer-0 rules, SAR spend caps, `Asia/Riyadh` business hours, UTC windows, CIDR scopes, and structural **ZATCA Phase-2 Tags `1..9`** TLV validation (`structuralPreCheckOnly: true`).
- **Telemetry Spine, SIEM Compilation, Post-Quantum Custody & Proof Pack (`@j-tech-sa/airlock/recorder` & `./report`):**
  - `ocsf-agent-v1` schema profile (`99` SQL columns, `34` new unmapped keys, `294` total allowlisted aliases, `allowArbitraryUnmappedKeys: false`).
  - `28` `Apache-2.0` Sigma-for-Agents rules across Packs A–D compiled across `6` dialects (`sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql` — `168/168` outputs).
  - Lazy `node:sqlite` loading (`process.getBuiltinModule('node:sqlite')`) for `0` `ExperimentalWarning: SQLite` noise on startup and non-SQLite commands, plus optional `@duckdb/node-api` (`2.0.1-r.1`) analytics (`ERR_SIGMA_DUCKDB_UNAVAILABLE` when omitted under `--omit=optional` / `--no-optional`).
  - Two-layer `benign-id-guard.ts` eliminating Luhn and phone-in-UUID false positives (`0/500,000` FPs) while preserving strict detection on bare/contextual identifiers.
  - Pure TypeScript FIPS 204 `ML-DSA-65` signer (`pk 1,952 B`, `sk 4,032 B`, `sig 3,309 B`) paired with `Ed25519` hybrid `.jflight` audit envelopes (`ed25519+ml-dsa-65`), `160/160` NIST ACVP KAT verification, `6`-vector tamper self-test (`runOneBitTamperSelfTest()`), and bilingual self-contained Sovereign Proof Packs (`proof-pack.{en,ar}.html`, `summary.{md,json}`) verified by `j-airlock audit-verify`.
- **Three Runnable Bilingual Blueprints & Four Documentation Guides:**
  - `examples/travel-expense-gcc/`, `examples/sme-backoffice/`, and `examples/coding-agent-mcp/` with EN/AR guides and `100%` synthetic Saudi PDPL Article 29 fixtures.
  - `docs/ARCHITECTURE.md`, `docs/DEPLOYMENT.md`, `docs/BENCHMARKS.md`, and `docs/TROUBLESHOOTING.md`.
- **Deterministic Packaging, Release Governance & Verification Gates:**
  - Modular packager (`scripts/pack-release-lib.mjs`, `scripts/pack-release.mjs`) producing reproducible `.tarballs/*.tgz` archives with pack-time `v1.0.0` GitHub URL rewriting, `README.*.md` exclusion, `0755` CLI mode check, static-asset presence checks, `.sha256` sidecars, and `manifest.json` (`schemaVersion: 2`).
  - Repository gate verifier (`scripts/verify-oss-gates.mjs`), `4` canonical PNG brand marks + `5` offline SVG badges (`brand/assets/`), SHA-pinned GitHub Actions workflows (`ci.yml`, `codeql.yml`, `release.yml` with CycloneDX `.cdx.json` SBOM and SLSA provenance attestations), `CODEOWNERS`, `dependabot.yml`, `codeql-config.yml`, and bilingual root `README.md` / `README.ar.md`.

### Security

- Strict fail-closed `4`-role RBAC (`admin: 40 > team: 30 > user: 20 > auditor: 15`) with read-only `auditor` enforcement (`403 ERR_FORBIDDEN`).
- Strict CSP (`default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'; connect-src 'self' http://127.0.0.1:*`), strict loopback bind (`127.0.0.1` / `::1` only), and `realpath()` static-asset confinement.
- `7`-surface zero-PII sweep (`db`, `db_wal`, `jsonl`, `json`, `stdout`, `stderr`, `error`) aligned with **Saudi PDPL Article 29** cross-border residency and pseudonymization safeguards, plus environment secret scrubbing (`scrubAirlockEnvironment()`) and `14`-surface offline network guard (`scripts/wan-egress-guard.mjs`).
- Zero-dependency pure-TS FIPS 204 `ML-DSA-65` implementation addressing Node `v22.22.3` native rejection while blocking algorithm downgrade attacks (`ERR_SIGALG_DOWNGRADE`).
