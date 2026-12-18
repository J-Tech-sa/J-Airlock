# @j-tech-sa/airlock — Core Package Module DAG

Strict acyclic 9-subpath ESM library (zero UI-package imports, zero third-party OpenAPI type packages, zero bare `node:sqlite` imports).

- `schema/` (rank 0): Config, 24-key `AIRLOCK_ERROR_CODES`, `ocsf-agent-v1` profile, canonical `PdplUnmaskedPiiError`.
- `policy/` (rank 1): Non-PRC, pinned-socket SSRF, ZATCA/env guard, budget ledger, loop breaker, GCC profiles & RiskGate host.
- `recorder/` (rank 1): 28 Sigma rules, SIEM 6-dialect export, SQLite/DuckDB replay, Luhn guard, 7-surface sweep, `.jflight` + pure-TS FIPS 204 `ML-DSA-65`.
- `egress/` (rank 2): Door 1 default-OFF egress airlock, `PiiSessionVault` Modes 1–2, 8 runtime adapters, local-first router.
- `openapi/` (rank 2): Door 2 `Tier B` `wrap-openapi`, REST proxy, `SqliteWalUndoLedger`, LIFO rewind & `--resume`.
- `report/` (rank 2): Static bilingual Proof Pack HTML/Markdown generator, Strict CSP assets, `audit-verify`, 1-bit tamper self-test.
- `proxy/` (rank 3): Door 2 `Tier A` MCP `stdio`/HTTP proxy, opt-in `compensate()`, elicitation guard, `Tier B` host.
- `cli/` (rank 4): Programmatic `demo`, `doctor`, MCP snippet helpers & CLI re-exports (excluded from root `index.ts`).
- `index.ts` (rank 5): Root `export *` barrel over the 7 library subpaths (no CLI side effects).
