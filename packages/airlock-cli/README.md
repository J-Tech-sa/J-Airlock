<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="../../brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Airlock" src="../../brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">@j-tech-sa/airlock-cli</h1>

<p align="center">
  <strong>One-command CLI for J-Airlock — Sovereign Bidirectional AI Operations Airlock</strong><br>
  <code>0.0 B</code> default WAN egress · <code>$0.00</code> hosted rent · <code>j-airlock</code> &amp; <code>airlock</code> bins · Direct deps for <code>npx</code> / <code>pnpm dlx</code>
</p>

<p align="center">
  <a href="../../LICENSE"><img alt="License: Apache-2.0" src="../../brand/assets/badge-license.svg" height="20"></a>
  <a href="../../package.json"><img alt="Node.js >= 22.18" src="../../brand/assets/badge-node.svg" height="20"></a>
  <a href="../../tsconfig.base.json"><img alt="TypeScript Strict ESM" src="../../brand/assets/badge-typescript.svg" height="20"></a>
  <a href="package.json"><img alt="Packages: 3 v1.1.0" src="../../brand/assets/badge-packages.svg" height="20"></a>
  <a href="../../SECURITY.md"><img alt="WAN Egress: 0.0 B" src="../../brand/assets/badge-wan.svg" height="20"></a>
</p>

---

## Install and Quick Start

Requires **Node.js `>= 22.18.0`**. Both `j-airlock` and `airlock` resolve to `./dist/cli-bin.js` (`0755`):

```bash
# Run without pre-installing peers
npx --yes --ignore-scripts @j-tech-sa/airlock-cli demo --json
pnpm dlx @j-tech-sa/airlock-cli doctor --json
pnpm dlx @j-tech-sa/airlock-cli ui --host 127.0.0.1 --port 4480

# Lean CPU install omitting optional DuckDB (~93 MB) and local CUDA backend
npm install --omit=optional --ignore-scripts @j-tech-sa/airlock-cli
pnpm add --no-optional --ignore-scripts @j-tech-sa/airlock-cli
```

## Commands

| Command | Purpose |
| :--- | :--- |
| `j-airlock demo [--json] [--ui] [--profile <id>] [--out <dir>] [--host <h>] [--port <n>]` | Offline PII masking, policy denial, `409` drift, 2-step `LIFO` rewind, and signed Proof Pack demo |
| `j-airlock doctor [--json] [--strict] [--host <h>]` | Runtime, default-`OFF` egress, lazy SQLite, `ML-DSA-65`, optional addons, and loopback checks |
| `j-airlock wrap-openapi <spec> [--out <dir>] [--profile <id>] [--json]` | Compile local OpenAPI `3.0.x`/`3.1.x` spec into guarded `J-TaaC` tools and compact catalog |
| `j-airlock report [--out <dir>] [--profile <id>] [--report-id <id>] [--window <utc>] [--ndmo-classification <tier>] [--retention-days <days>] [--json]` | Generate `Ed25519 + ML-DSA-65` signed bilingual Sovereign Proof Pack (optional NDMO tier & `0..36500` retention days; exit `2` on invalid values) |
| `j-airlock audit-verify <dir> [--json]` | Verify Proof Pack hash chain, signatures, zero private keys, PDPL Art. 29 hygiene, and zero raw PII |
| `j-airlock export-siem [--dialect <id\|all>] [--out <dir>] [--json]` | Export `28` `ocsf-agent-v1` Sigma rules across `6` SIEM dialects (`168/168`) |
| `j-airlock replay [--input <jsonl>] [--memory-limit <lim>] [--json]` | Replay OCSF JSONL or `.jflight` records via optional DuckDB addon |
| `j-airlock rewind [--resume [<txId>]] [<txId>] [--db <path>] [--role <role>] [--tenant <id>] [--summary-json <p>] [--jflight-jsonl <p>] [--json]` | Resume or execute `LIFO` rollback against `SqliteWalUndoLedger` (`auditor` denied) |
| `j-airlock ui [--host 127.0.0.1] [--port <n>] [--db <path>] [--flight <dir>] [--profile <id>] [--lang en\|ar] [--theme dark\|light]` | Start loopback-only Sovereign Console |
| `j-airlock [proxy] [--profile <id>] [--db <path>] [--flight <dir>] [--env-passthrough <list>] -- <mcp-cmd> [args...]` | Wrap an upstream `stdio` MCP server with PII scrubbing, RBAC, and `.jflight` telemetry |

Global flags: `-h` / `--help`, `-v` / `--version`.

## MCP Client Snippets

### Claude Desktop (`claude_desktop_config.json`)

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

### Claude Code (`.mcp.json`)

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

### Cursor (`.cursor/mcp.json`)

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

## Safety Defaults & Documentation

- **`0.0 B` WAN default:** Door 1 outbound cloud egress stays `OFF` unless explicitly opted in.
- **Lazy `node:sqlite`:** Zero `ExperimentalWarning: SQLite` stderr noise on startup and non-SQLite commands.
- **Honest reversibility:** Opaque `stdio` MCP tools without `readOnlyHint: true` default to `mutates: true` and `reversible: false`.
- **Loopback-only console:** Rejects `0.0.0.0` and `localhost` with `ERR_NON_LOOPBACK_FORBIDDEN` (use `127.0.0.1` or `::1`).
- **Optional DuckDB:** `replay` fails closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE` if `@duckdb/node-api` is omitted.
- **Aligned `v1.1.0` runtime dependencies:** Bundles `@j-tech-sa/taac* ^0.7.0`, `@j-tech-sa/sigma ^1.1.0`, `hono ^4.13.28`, and `@modelcontextprotocol/sdk 1.32.3` (`@j-tech-sa/decision-llama` optional).
- **Guides:** [Architecture](../../docs/ARCHITECTURE.md) · [Deployment](../../docs/DEPLOYMENT.md) · [Benchmarks](../../docs/BENCHMARKS.md) · [Troubleshooting](../../docs/TROUBLESHOOTING.md) · [Coding Agent Blueprint](../../examples/coding-agent-mcp/README.md).

## License

Licensed under [Apache-2.0](../../LICENSE). See [NOTICE](../../NOTICE) for lockfile-derived attributions.
