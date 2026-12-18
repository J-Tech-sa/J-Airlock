# schema/ — Contracts, Errors & OCSF-Agent Profile

Pure leaf contracts (DAG rank 0, zero internal airlock imports).

- `config.ts`: External runtime IDs, Door 1/2 config schemas, `OutboundPrivacyPort`, `AirlockTelemetryEventInput`, and `ROLE_RANKS` / `Role` re-export from `@j-tech-sa/taac`.
- `errors.ts`: 24-key `AIRLOCK_ERROR_CODES` (`ERR_AIRLOCK_EGRESS_DISABLED`) and typed `AirlockError` hierarchy.
- `ocsf-agent-profile.ts`: `ocsf-agent-v1` schema profile, `createOcsfAgentSchemaRegistry()`, and `.jflight` reversibility receipt schemas.
- `index.ts`: Barrel re-exporting all modules plus canonical `PdplUnmaskedPiiError` from `@j-tech-sa/decision-taac`.
