# Changelog

All notable changes to **`J-Airlock`** (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, and `@j-tech-sa/airlock-cli`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-23

### Added

- **Optional NDMO Classification & Retention Pass-Through Hook (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-cli`):**
  - Added `NDMO_DATA_CLASSIFICATIONS` (`public`, `restricted`, `confidential`, `top_secret`), `NDMO_CLASSIFICATION_RANKS`, `NdmoDataClassificationSchema`, `NdmoRetentionDaysSchema` (`0..36500` integer days), `NdmoGovernanceHook`, and `NdmoClassificationPolicy` in `@j-tech-sa/airlock/schema`.
  - Added `NDMO_CLASSIFICATION_DENIED: 'ERR_NDMO_CLASSIFICATION_DENIED'` (`403`) to `AIRLOCK_ERROR_CODES` (`24 -> 25`) and exported `NdmoClassificationDeniedError`.
  - Added `packages/airlock/src/policy/ndmo-classification.ts` with `assertNdmoEgressPolicy()` enforcing `403 ERR_NDMO_CLASSIFICATION_DENIED` strictly before `503 ERR_AIRLOCK_EGRESS_DISABLED` across Door 1 `invoke`, `stream`, and `invokeMcpRelay`, plus `AirlockRiskGateHost` rule integration.
  - Extended `ocsf-agent-v1` to `99` SQL columns, `36` new allowlisted unmapped keys (`+ndmo_classification`, `+ndmo_retention_days`), and `298` total unmapped aliases (`+ndmo.classification`, `+ndmo.retention_days`, `allowArbitraryUnmappedKeys: false`).
  - Added optional `ndmoGovernance` on `JFlightOcsfRecord` covered by `recordSha256` (preserving identical hashes for `v1.0.0` records without it).
  - Added `packages/airlock/src/report/ndmo-proof-pack.ts` stamping optional `ndmoGovernance` into `summary.json`, `summary.md`, and `proof-pack.{en,ar}.html` (`0` raw backticks, `<bdi dir="ltr">`). Updated `verifySovereignProofPack()` (`j-airlock audit-verify`) to remain backward-compatible with `v1.0.0` packs lacking `ndmoGovernance` while failing closed (`exitCode: 1`, `ERR_INVALID_NDMO_METADATA`) on malformed or empty `ndmoGovernance`.
  - Added optional `--ndmo-classification <tier>` and `--retention-days <days>` flags on `j-airlock report` (exit `2` on invalid values).
- **`J-Sigma v1.1.0` Rule Provenance Pass-Through (`@j-tech-sa/airlock/recorder`):**
  - Propagated optional `sourceSha256`, `level`, `tags`, and `schemaProfileId` fields onto `CompiledAirlockSiemRule` and `CompiledRuleOutputSchema` when supplied (`28 × 6 = 168` compiled outputs populated).
- **Hardened Offline Container Kit (`Dockerfile`, `.dockerignore`, `docker-compose.airgap.yml`, `docs/DEPLOYMENT.md` §7):**
  - Added multi-stage digest-pinned `Dockerfile` (`node:22.24.0-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298`, non-root `10001:10001`, read-only `/app`, `npm`/`npx`/`corepack`/`yarn` stripped, `J_AIRLOCK_AIRGAP_LOCK=1`, `NO_PROXY=*`, lean `--no-optional` default, optional `PNPM_TGZ`/`PNPM_STORE_TAR` offline build args, `0` runtime dependencies added).
  - Added `.dockerignore` and `docker-compose.airgap.yml` (`network_mode: "none"` default service plus opt-in `ui` profile on `internal: true` network bound strictly to `127.0.0.1:4480`).
  - Documented offline vendored builds, `.sha256` air-gap image transfer, and hardened runtime flags in `docs/DEPLOYMENT.md` §7.
- **`J-TaaC v0.7.0` W3C `traceparent` Compatibility & Measured Suite Total:**
  - Verified `generateTraceId`, `isValidTraceId`, `parseTraceparent`, and `resolveTraceContext` compatibility from `@j-tech-sa/taac@0.7.0`.
  - Documented the measured aggregate unit/integration test suite result: **`106/106` passing across `19` suites / `25` `.test.ts` files** (`@j-tech-sa/airlock`: `88` [`86` offline + `2` loopback] / `15` suites; `@j-tech-sa/airlock-ui`: `7` / `2` suites; `@j-tech-sa/airlock-cli`: `11` / `2` suites; `0` failed, `0` skipped, `0` cancelled).

### Changed

- Bumped all three packages to `1.1.0` (`@j-tech-sa/airlock-ui` peer `@j-tech-sa/airlock >=1.1.0 <2.0.0`, `CLI_VERSION = '1.1.0'`, `drawer-server.ts` `openApiVersion: '1.1.0'`, `brand/assets/badge-packages.svg` `3 v1.1.0`, `packages/airlock-cli/NOTICE` internal `^1.1.0`).
- Upgraded upstream dependencies with `0` transitive version bumps, additions, or removals in `pnpm-lock.yaml`: `@j-tech-sa/taac{,-http,-mcp,-ui}` `0.6.0 -> 0.7.0` (fixing the `0.x` SemVer trap `^0.6.0 -> ^0.7.0` in `@j-tech-sa/airlock-cli`), `@j-tech-sa/sigma` `1.0.0 -> 1.1.0`, `hono` `4.13.27 -> 4.13.28` (pinned on `4.x`), and `@modelcontextprotocol/sdk` `1.32.2 -> 1.32.3` (superseding Dependabot PR `#10`). Updated all `4` `NOTICE` files and `pnpm-workspace.yaml` `minimumReleaseAgeExclude` (`5` newly published `@j-tech-sa/*` packages; obsolete `@j-tech-sa/sigma@1.0.0` removed).
- Updated `packages/airlock/api-snapshot.json` (`frozenTotalEntries: 491`, `frozenUniqueEntries: 485`, `rootExportCount: 558` — all `491` frozen / `485` unique baseline contract entries preserved).
- Updated `scripts/pack-release.mjs` to validate dynamic `^${pkg.version}` workspace ranges instead of hardcoded `'^1.0.0'`.

### Fixed

- Fixed TypeScript SDK Quickstart calls in `README.md`, `README.ar.md`, and `packages/airlock/README.md` to use `createGccAirlockPolicyProfile('saudi-sme')` (positional string argument matching the actual signature instead of `{ profileId: 'saudi-sme' }`).
- Updated `SECURITY.md` supported versions (`1.1.x` supported, `1.0.x` maintenance) and `.github/ISSUE_TEMPLATE/bug_report.yml` package version placeholder (`"1.1.0"`).
- Updated cross-document links to `docs/DEPLOYMENT.md#8-authorized-live-cloud-staging-verification-checklist` after inserting `§7` Offline Container Kit.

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
