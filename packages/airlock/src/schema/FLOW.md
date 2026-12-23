# schema/ — Contracts, Errors & OCSF-Agent Profile

Pure leaf contracts (DAG rank 0, zero internal airlock imports).

- `config.ts`: External runtime IDs, Door 1/2 config schemas, optional `NDMO` classification & `retentionDays` hooks, `OutboundPrivacyPort`, `AirlockTelemetryEventInput`, and `ROLE_RANKS` / `Role` re-export from `@j-tech-sa/taac`.
- `errors.ts`: 25-key `AIRLOCK_ERROR_CODES` (`ERR_AIRLOCK_EGRESS_DISABLED`, `ERR_NDMO_CLASSIFICATION_DENIED`) and typed `AirlockError` hierarchy.
- `ocsf-agent-profile.ts`: `ocsf-agent-v1` schema profile (`99` cols, `36` new unmapped keys, `298` aliases), `createOcsfAgentSchemaRegistry()`, and `.jflight` reversibility & optional `ndmoGovernance` receipt schemas.
- `index.ts`: Barrel re-exporting all modules plus canonical `PdplUnmaskedPiiError` from `@j-tech-sa/decision-taac`.
