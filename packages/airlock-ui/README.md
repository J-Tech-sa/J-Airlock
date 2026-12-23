<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="../../brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Airlock" src="../../brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">@j-tech-sa/airlock-ui</h1>

<p align="center">
  <strong>Localhost bilingual (EN/AR) operations console for J-Airlock</strong><br>
  Strict CSP (<code>style-src-attr 'none'</code>) · Carbon Black &amp; Paper White · Offline <code>OFL-1.1</code> fonts · Loopback only (<code>127.0.0.1</code> / <code>::1</code>)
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

Requires **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`** (`@j-tech-sa/airlock >=1.1.0 <2.0.0`, `@j-tech-sa/taac* >=0.7.0 <1.0.0`, `hono 4.13.28`, `openApiVersion: '1.1.0'`):

```bash
pnpm add --ignore-scripts \
  @j-tech-sa/airlock-ui \
  @j-tech-sa/airlock \
  @j-tech-sa/taac \
  @j-tech-sa/taac-http \
  @j-tech-sa/taac-ui
```

For one-command launch without manual peer wiring, run `pnpm dlx @j-tech-sa/airlock-cli ui --host 127.0.0.1 --port 4480` (or use the opt-in `ui` profile in [`docker-compose.airgap.yml`](../../docker-compose.airgap.yml); see [Deployment §7](../../docs/DEPLOYMENT.md#7-offline-container-kit-and-air-gap-sha256-transfer)).

## Key Features

- **Strict Loopback Binding:** `startDrawerServer()` and `createDrawerHonoApp()` accept `127.0.0.1` and `::1` IP literals only (`ERR_NON_LOOPBACK_FORBIDDEN` otherwise). Terminate TLS 1.3 and overwrite `x-caller-role` at a trusted reverse proxy if exposing across an intranet.
- **Live Host Projection & Calm Empty State:** `AirlockConsoleHost` and `projectHostStateToConsoleRecords()` bind directly to `AirlockTransactionHost` and `JFlightRecorder` with zero hardcoded demo IDs.
- **Lifecycle Controls & Role Enforcement:** Actions (`approve`, `reject`, `revert`, `resume`, `rerun`) render from server-computed `allowedOps`, `reviewKind`, `status`, and `reversible`. `auditor` (rank `15`) is strictly read-only (`403 ERR_FORBIDDEN`).
- **Seven Generic `J-TaaC` Tools:** Exposed under `/taac` (`airlock.actions.{list,inspect,approve,reject,revert,resume,rerun}`).
- **Fail-Closed Optional GPU Gate:** `POST /api/gpu-gate` defaults `OFF` (`0.0 MiB` VRAM), returns `503 ERR_DECISION_WEIGHTS_UNAVAILABLE` when weights are absent, and `403 ERR_FORBIDDEN` for `auditor`.
- **Offline Assets & Strict CSP:** Ships `5` modular CSS files (`dist/styles/`), client script (`dist/client/console-client.js`), local `OFL-1.1` fonts (`Inter`, `Alexandria`, `JetBrains Mono`), and brand PNGs under `assets/` with zero external CDN requests and zero inline style attributes.

## Quick Usage

```typescript
import { startDrawerServer } from '@j-tech-sa/airlock-ui';

const handle = await startDrawerServer({
  host: '127.0.0.1',
  port: 4480,
  profileId: 'saudi-sme',
});
console.log({ url: handle.url });
await handle.close();
```

## Documentation & Compliance

- [Architecture Guide](../../docs/ARCHITECTURE.md)
- [Deployment & Reverse-Proxy Guide](../../docs/DEPLOYMENT.md)
- [Troubleshooting Guide](../../docs/TROUBLESHOOTING.md)
- [Travel & Expense Live Console Blueprint](../../examples/travel-expense-gcc/README.md)
- Aligned with **Saudi PDPL Article 29** zero-PII rendering, `dir="auto"` / `<bdi dir="ltr">`, and Western `0–9` numerals.

## License

Licensed under [Apache-2.0](../../LICENSE). Bundled fonts under `assets/fonts/` are licensed under SIL `OFL-1.1` (see [NOTICE](../../NOTICE)).
