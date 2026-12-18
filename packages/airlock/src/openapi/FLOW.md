# openapi/ — Door 2 Tier B OpenAPI Wrapper & Rewind Host

DAG rank 2 (imports `../schema/index.js`, `../policy/index.js`, `../recorder/index.js`, and `@j-tech-sa/taac*`).

- `loader.ts`: Safe YAML/JSON OpenAPI 3.0/3.1 loader with prototype-key, alias, depth, and byte-size guards (zero third-party OpenAPI type packages).
- `rest-proxy.ts`: Non-PRC and redirect-blocking wrapper around `@j-tech-sa/taac-http` `createRestProxyPort`.
- `schema-builder.ts` / `wrap-openapi.ts`: OpenAPI schema to jitless Zod v4 compiler, PII tagging, compact catalog metrics, and `wrapOpenApiToAirlockTools`.
- `rewind-recovery.ts` / `transaction-host.ts`: `AirlockTransactionHost`, `SqliteWalUndoLedger` pragma verifier, Rule-W recovery cards, `TOCTOU 409 -> LIFO`, `UNDO_FAILED --resume`, and `runAirlockRewindCommand`.
