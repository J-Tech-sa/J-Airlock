# `src/recorder/` Flow Map (Layer 1)

- **Role:** Unified `ocsf-agent-v1` telemetry custody, 28 `Apache-2.0` Sigma-for-Agents starter rules, live `SqliteSigmaEngine` & optional lazy `DuckDbSigmaEngine` replay, 6-dialect SIEM export, 2-layer Luhn benign-ID guard, 3-stage PDPL Article 29 zero-PII pipeline & 7-surface PII sweep, pure-TS NIST FIPS 204 `ML-DSA-65` signer, and hybrid `ed25519+ml-dsa-65` `.jflight` FlightRecorder.
- **Entrypoints:**
  - `benign-id-guard.ts`: `mintCleanUuid()`, `mintCleanHexToken()`, `isBenignIdentifierLuhnMatch()`, `filterBenignIdentifierPiiMatches()`, `scrubPreservingBenignIds()`.
  - `rules-pack-{a,b,c,d}.ts` & `jflight-ocsf-schema.ts`: `ALL_AIRLOCK_SIGMA_RULES` (`28`), `assertNoLogsourceCategoryCollisions()`, `buildJFlightOcsfRecord()` (binds optional `ndmoGovernance` into `recordSha256`), `verifyJFlightRecordBinding()`.
  - `telemetry-sink.ts`: `assertZeroRawPiiInRecord()`, `AirlockTelemetrySink`, `InMemoryAirlockTelemetrySink` (optional `ndmo_classification` / `ndmo_retention_days` stamping).
  - `sigma-evaluator.ts` & `siem-exporter.ts`: `AirlockSigmaEvaluator`, `createSqliteAirlockTelemetrySink()`, `exportAirlockSigmaPack()` (optional `J-Sigma v1.1.0` rule provenance pass-through), `createExportSiemPackTool()`.
  - `replay-event-gen.ts` & `duckdb-replay.ts`: `generateSyntheticOcsfReplayEvents()`, `runDuckDbReplay()`, `verifySqliteDuckDbParity()`.
  - `pii-sweep.ts` & `zero-pii-pipeline.ts`: `SEVEN_PII_SURFACES`, `sweepSevenSurfaces()`, `assertZeroPiiSevenSurfaces()`, `createZeroPiiPipeline()`, `assertZeroRawPiiInText()`.
  - `flight-recorder.ts` & `ml-dsa-65-{primitives,keygen,sign,adapter}.ts`: `createJFlightRecorder()`, `createMlDsa65SignerAdapter()`, `generateMlDsa65KeyPair()`, `mlDsa65Sign()`.
- **Invariants:**
  - DAG Rank `1`: imports only `../schema/` (Rank `0`) and sibling recorder modules (`0` cycles).
  - Zero bare `node:sqlite` or direct `@duckdb/node-api` static imports; `PdplUnmaskedPiiError` imported canonically from `@j-tech-sa/decision-taac` via `../schema/index.js`.
  - Secret buffers zeroized in `finally` / `destroy()`; `0.0 B` raw PII persisted across all 7 surfaces.
- **Verify:** `pnpm run typecheck && pnpm run build && pnpm run lint:sizes && pnpm run lint:arch && pnpm run audit:spdx && pnpm test`
