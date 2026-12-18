# `src/cli/` Flow Map (Layer 4)

- **Role:** Programmatic CLI helper subpath (`@j-tech-sa/airlock/cli`) consumed by `@j-tech-sa/airlock-cli` with zero argv side effects on import and zero UI toolkit dependency.
- **Entrypoints:**
  - `demo.ts`: `runAirlockDemo()` — `< 5 s` offline demo (`0.0 B` WAN, `0.0 MiB` VRAM) exercising `PiiSessionVault` masking + RAM wipe, Non-PRC & ZATCA denials, and verified `.jflight` Sovereign Proof Pack generation.
  - `doctor.ts`: `runAirlockDoctor()` — offline environment & posture probe (Node `>= 22.18.0`, Door 1 default-OFF, lazy `node:sqlite` check via `isBuiltin` with `0 B` stderr, optional DuckDB / `decision-llama` probes, pure-TS ML-DSA-65 `1,952 B` / `3,309 B` self-check, loopback check).
  - `mcp-snippets.ts`: `createMcpClientSnippetBundle()` — ready-to-paste Claude Desktop, Claude Code, and Cursor MCP stdio proxy configurations.
  - `index.ts`: Pure re-export barrel exposing the 7 local symbols + 6 exact sibling command helpers (`parseAirlockRewindArgv`, `runAirlockRewindCommand`, `generateSovereignProofPack`, `verifySovereignProofPack`, `createProofPackToolRegistry`, `createExportSiemPackTool`).
- **Invariants:**
  - DAG Rank `4`: imports only from lower-rank subpaths (`schema`, `policy`, `recorder`, `openapi`, `report`); never re-exported from root `src/index.ts`.
  - Zero static `node:sqlite` imports and zero direct `@duckdb/node-api` imports.
- **Verify:** `pnpm run typecheck && pnpm run build && pnpm run lint:sizes && pnpm run lint:arch && pnpm run audit:spdx && pnpm test`
