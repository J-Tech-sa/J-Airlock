<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="../../brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Airlock" src="../../brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">@j-tech-sa/airlock</h1>

<p align="center">
  <strong>Headless 9-subpath core library for J-Airlock — Sovereign Bidirectional AI Operations Airlock</strong><br>
  <code>0.0 B</code> default WAN egress · <code>0</code> UI dependencies · Lazy <code>node:sqlite</code> · Pure-TS FIPS 204 <code>ML-DSA-65</code>
</p>

<p align="center">
  <a href="../../LICENSE"><img alt="License: Apache-2.0" src="../../brand/assets/badge-license.svg" height="20"></a>
  <a href="../../package.json"><img alt="Node.js >= 22.18" src="../../brand/assets/badge-node.svg" height="20"></a>
  <a href="../../tsconfig.base.json"><img alt="TypeScript Strict ESM" src="../../brand/assets/badge-typescript.svg" height="20"></a>
  <a href="package.json"><img alt="Packages: 3 v1.1.0" src="../../brand/assets/badge-packages.svg" height="20"></a>
  <a href="../../SECURITY.md"><img alt="WAN Egress: 0.0 B" src="../../brand/assets/badge-wan.svg" height="20"></a>
</p>

---

## Install

Requires **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`**. Install with peer dependencies and lifecycle scripts disabled:

```bash
pnpm add --ignore-scripts \
  @j-tech-sa/airlock \
  @j-tech-sa/taac \
  @j-tech-sa/taac-http \
  @j-tech-sa/taac-mcp \
  @j-tech-sa/decision \
  @j-tech-sa/decision-taac \
  @j-tech-sa/sigma
```

Optional peer dependencies:
- `@duckdb/node-api@2.0.1-r.1` for `100k`-row DuckDB analytics replay (`ERR_SIGMA_DUCKDB_UNAVAILABLE` when omitted).
- `@j-tech-sa/decision-llama>=1.1.0 <2.0.0` for optional local CUDA `J-Decision-4B` RiskGate scoring (`0.0 MiB` VRAM default).

`@j-tech-sa/airlock` declares **zero** `@j-tech-sa/taac-ui` dependencies or peers.

## Nine ESM Subpaths

| Subpath | Purpose |
| :--- | :--- |
| `@j-tech-sa/airlock` | Unified `export *` barrel aggregating the `7` library subpaths below (excludes `./cli` side effects) |
| `@j-tech-sa/airlock/schema` | Zod schemas (`jitless`), `25`-key `AIRLOCK_ERROR_CODES` (incl. `ERR_NDMO_CLASSIFICATION_DENIED`), `ocsf-agent-v1` profile (`99` cols, `298` aliases), NDMO classification/retention schemas, canonical `PdplUnmaskedPiiError` |
| `@j-tech-sa/airlock/policy` | Non-PRC guards, pinned-DNS SSRF transport, NDMO classification & retention guard (`403` before `503`), ZATCA/env scrubber, budget & loop breakers, GCC profiles, `AirlockRiskGateHost` |
| `@j-tech-sa/airlock/recorder` | `28` Sigma rules (`Packs A..D`), `6`-dialect SIEM exporter w/ optional `J-Sigma v1.1.0` rule provenance, SQLite/DuckDB replay, benign ID guard, `7`-surface sweep, `.jflight` (optional `ndmoGovernance`), pure-TS `ML-DSA-65` |
| `@j-tech-sa/airlock/egress` | Door 1 airlock (default `OFF`), `PiiSessionVault` Modes `1`/`2`, Arm C Crockford aliases, `8` runtime adapters, local-first router, RAM wipe |
| `@j-tech-sa/airlock/proxy` | Door 2 `Tier A` `stdio`/Streamable HTTP MCP proxy, opt-in `compensate()` registry (`reversible: false` default), `Tier B` HTTP host |
| `@j-tech-sa/airlock/openapi` | Door 2 `Tier B` `wrap-openapi`, REST proxy, `AirlockTransactionHost`, `SqliteWalUndoLedger`, LIFO rewind & `--resume` |
| `@j-tech-sa/airlock/report` | Self-contained EN/AR Proof Pack generator (`proof-pack.{en,ar}.html`, `summary.{md,json}`, optional `ndmoGovernance`), `audit-verify` (`ERR_INVALID_NDMO_METADATA`), `runOneBitTamperSelfTest()` |
| `@j-tech-sa/airlock/cli` | Programmatic `runAirlockDemo()`, `runAirlockDoctor()`, MCP snippet builders, and shared re-exports |

## Quick Usage

```typescript
import { createDoor1EgressAirlock } from '@j-tech-sa/airlock/egress';
import { createGccAirlockPolicyProfile } from '@j-tech-sa/airlock/policy';
import { exportAirlockSigmaPack } from '@j-tech-sa/airlock/recorder';

const door1 = createDoor1EgressAirlock({ config: { profile: 'saudi-sme' } });
const profile = createGccAirlockPolicyProfile('saudi-sme');
const siemPack = exportAirlockSigmaPack();

console.log({
  masterEnabled: door1.toggleStore.getSnapshot().masterEnabled,
  profileId: profile.profileId,
  compiledOutputs: siemPack.totalRules * siemPack.dialects.length,
});
```

## Documentation & Compliance

- [Architecture Guide](../../docs/ARCHITECTURE.md)
- [Deployment Guide](../../docs/DEPLOYMENT.md)
- [Benchmarks & Honest Boundaries](../../docs/BENCHMARKS.md)
- [Troubleshooting & Error Codes](../../docs/TROUBLESHOOTING.md)
- Reference blueprints: [Travel & Expense GCC](../../examples/travel-expense-gcc/README.md) · [SME Back-Office](../../examples/sme-backoffice/README.md) · [Coding Agent MCP](../../examples/coding-agent-mcp/README.md)
- Privacy posture: **Saudi PDPL Article 29** cross-border residency & PII masking (`0.0 B` WAN default), **NCA ECC-2:2024**, and local structural **ZATCA Phase-2 Tags `1..9`** (`structuralPreCheckOnly: true`).

## License

Licensed under [Apache-2.0](../../LICENSE). See [NOTICE](../../NOTICE) for lockfile-derived third-party and `OFL-1.1` font attributions (`Inter`, `Alexandria`, `JetBrains Mono` bundled under `assets/fonts/`).
