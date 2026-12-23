# `src/` J-Airlock UI Console Flow Map

- **Role:** Standalone localhost (`127.0.0.1` / `::1`) bilingual EN/AR operations console (`@j-tech-sa/airlock-ui`) powered by `@j-tech-sa/airlock`, `@j-tech-sa/taac`, `@j-tech-sa/taac-http`, and `@j-tech-sa/taac-ui`.
- **Entrypoints:**
  - `i18n.ts`: EN/AR bundle, `formatI18nTemplate`, bidi escaping, and plain-language hygiene scanner (PDPL Art. 29 only).
  - `drawer-data.ts`: Console record types, `computeAllowedOps`, and live `projectHostStateToConsoleRecords` projection from `AirlockTransactionHost` recovery records plus `JFlightRecorder` anchor metadata.
  - `drawer-tools.ts`: Seven generic `J-TaaC` console tools (`airlock.actions.{list,inspect,approve,reject,revert,resume,rerun}`) delegating via ports to `AirlockConsoleHost`.
  - `drawer-actions.ts`, `drawer-runtime.ts`: `AirlockConsoleHost` (alias `DrawerConsoleRuntime`) with lazy `@j-tech-sa/taac/node` ledger creation, empty-state default, `allowedOps`-gated action handlers, and fail-closed `toggleGpuGate`.
  - `dryrun-view.ts`, `recovery-card.ts`, `drawer-app.ts`: Strict-CSP SSR HTML with calm empty-state rendering when no actions exist.
  - `drawer-server.ts`, `client/console-client.js`: Upward `resolvePackageRoot`, `dist/`-first static serving, `/taac` HTTP adapter (`openApiVersion: '1.1.0'`), `POST /api/gpu-gate`, and `403 ERR_FORBIDDEN` enforcement.
- **Invariants:** Zero hardcoded demo IDs, zero bare SQLite imports, Strict CSP (`style-src-attr 'none'`), offline fonts/PNGs, `0.0 B` WAN, `0.0 MiB` GPU.
