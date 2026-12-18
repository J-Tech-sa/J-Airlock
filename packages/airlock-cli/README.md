# `@j-tech-sa/airlock-cli`

> **J-Airlock** — Bidirectional AI Operations Airlock CLI (`Apache-2.0`, `0.0 B` WAN default, `$0.00` rent, `1`-command CPU execution).
> Built by J-Tech (Riyadh, KSA). Supports **PDPL Art. 29** cross-border residency and PII masking, **NCA ECC-2:2024**, and **ZATCA Phase-2 Tags `1..9`**.

## Contents

- [Install and Quick Start](#install-and-quick-start)
- [Commands](#commands)
- [MCP Client Snippets](#mcp-client-snippets)
- [Safety Defaults](#safety-defaults)

## Install and Quick Start

````bash
pnpm dlx @j-tech-sa/airlock-cli demo --json
pnpm dlx @j-tech-sa/airlock-cli doctor --json
pnpm dlx @j-tech-sa/airlock-cli ui --host 127.0.0.1 --port 4480
````

Both `j-airlock` and `airlock` executables resolve to the same CLI entrypoint.

## Commands

| Command | Purpose |
| :--- | :--- |
| `j-airlock demo [--json] [--ui] [--profile <id>] [--out <dir>] [--host <h>] [--port <n>]` | Offline PII masking, policy denial, `409` drift, 2-step `LIFO` rewind, and signed Proof Pack demo |
| `j-airlock doctor [--json] [--strict] [--host <h>]` | Runtime, default-OFF egress, lazy SQLite, ML-DSA-65, and loopback checks |
| `j-airlock wrap-openapi <spec> [--out <dir>] [--profile <id>] [--json]` | Compile OpenAPI spec into guarded `J-TaaC` tools and compact catalog |
| `j-airlock report [--out <dir>] [--profile <id>] [--report-id <id>] [--window <utc>] [--json]` | Generate ML-DSA-65 signed Sovereign Proof Pack |
| `j-airlock audit-verify <dir> [--json]` | Verify Proof Pack hash chain, signatures, and zero raw PII |
| `j-airlock export-siem [--dialect <id\|all>] [--out <dir>] [--json]` | Export `28` `ocsf-agent-v1` Sigma rules across `6` SIEM dialects (`168/168`) |
| `j-airlock replay [--input <jsonl>] [--memory-limit <lim>] [--json]` | Replay OCSF JSONL or `.jflight` records via optional DuckDB addon |
| `j-airlock rewind [--resume [<txId>]] [<txId>] [--db <path>] [--role <role>] [--tenant <id>] [--json]` | Resume or execute `LIFO` rollback against `SqliteWalUndoLedger` (`auditor` denied) |
| `j-airlock ui [--host 127.0.0.1] [--port <n>] [--db <path>] [--flight <dir>] [--profile <id>] [--lang en\|ar] [--theme dark\|light]` | Start loopback-only Sovereign Console |
| `j-airlock [proxy] [--profile <id>] [--db <path>] [--flight <dir>] [--env-passthrough <list>] -- <mcp-cmd> [args...]` | Wrap an upstream stdio MCP server with PII scrubbing, RBAC, and `.jflight` telemetry |

## MCP Client Snippets

### Claude Desktop (`claude_desktop_config.json`)

````json
{
  "mcpServers": {
    "j-airlock": {
      "command": "npx",
      "args": ["-y", "@j-tech-sa/airlock-cli", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
````

### Claude Code (`.mcp.json`)

````json
{
  "mcpServers": {
    "j-airlock": {
      "command": "npx",
      "args": ["-y", "@j-tech-sa/airlock-cli", "--profile", "gcc-enterprise", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
````

### Cursor (`.cursor/mcp.json`)

````json
{
  "mcpServers": {
    "j-airlock": {
      "command": "npx",
      "args": ["-y", "@j-tech-sa/airlock-cli", "--profile", "saudi-sme", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
````

## Safety Defaults

- **0.0 B WAN default:** Door 1 outbound cloud egress stays `OFF` unless explicitly opted in.
- **0 B stderr on core commands:** `node:sqlite` and `@j-tech-sa/airlock-ui` load lazily only inside `rewind`, `ui`, and `demo --ui`.
- **Honest reversibility:** Upstream stdio MCP tools without `readOnlyHint: true` default to `mutates: true` and `reversible: false`.
- **Loopback-only console:** `ui` rejects non-loopback hosts such as `0.0.0.0` with `ERR_NON_LOOPBACK_FORBIDDEN`.
- **Optional DuckDB:** `replay` fails closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE` if `@duckdb/node-api` is unavailable.
