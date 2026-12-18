# @j-tech-sa/airlock-ui

Localhost bilingual (EN/AR) operations console for **J-Airlock**, built on the Carbon Black / Paper White J-Tech UI Foundation with Strict CSP (`style-src-attr 'none'`), offline fonts and brand marks, zero WAN egress, and read-only `auditor` enforcement (`403 ERR_FORBIDDEN`).

## Features

- Loopback-only (`127.0.0.1` / `::1`) Hono server (`startDrawerServer` / `createDrawerHonoApp`).
- Live projection from `AirlockTransactionHost` and `JFlightRecorder` (`projectHostStateToConsoleRecords`) with calm empty-state rendering.
- Action lifecycle driven strictly by `allowedOps`, `reviewKind`, `status`, and `reversible` (`approve`, `reject`, `revert`, `resume`, `rerun`).
- Fail-closed optional GPU decision gate (`POST /api/gpu-gate`, defaults OFF, `503` when weights are unavailable, `403` for `auditor`).
- Seven `J-TaaC` console tools (`airlock.actions.{list,inspect,approve,reject,revert,resume,rerun}`) exposed under `/taac`.

## License

Apache-2.0. Bundled fonts are licensed under SIL OFL-1.1 (see `NOTICE`).
