# `packages/airlock-cli/src/commands/FLOW.md`

Focused subcommand handlers with zero god files and zero direct `node:sqlite` or `@duckdb/node-api` imports.

## Modules

- `demo-doctor.ts`: `demo` (offline PII, policy denials, `409` drift, 2-step `LIFO` rewind, Proof Pack, optional `--ui`) and `doctor`.
- `openapi-report.ts`: `wrap-openapi`, `report`, and `audit-verify`.
- `siem-replay.ts`: `export-siem` (6 dialects, `168/168`) and `replay` (DuckDB optional addon with `ERR_SIGMA_DUCKDB_UNAVAILABLE` fail-closed error).
- `rewind-ui.ts`: `rewind` (`auditor` denied `403`, lazy `SqliteWalUndoLedger`) and `ui` (loopback-first validation, lazy `startDrawerServer`).
- `proxy-stdio.ts`: `proxy` stdio MCP child bridge (`scrubAirlockEnvironment`, `StdioClientTransport`, `createTierAStdioMcpProxy`, honest `reversible: false` default).
