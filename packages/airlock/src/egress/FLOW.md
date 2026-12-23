# egress/ — Door 1 Default-OFF Bidirectional Egress Airlock

DAG rank 2 (imports `../schema/index.js`, `../policy/index.js`, and `../recorder/index.js`).

- `types.ts`: Wire protocol kinds, invocation requests/results, `StackedPrivacyHandle`, `ExternalAddonPortLike`.
- `toggle-store.ts`: Default-OFF master & 8-runtime toggles, `J_AIRLOCK_AIRGAP_LOCK` (+ `extraAirgapEnvKeys`), atomic 0600 persistence.
- `alias-table.ts` / `privacy-helpers.ts` / `privacy-stack.ts`: Mode 1 `PiiSessionVault` + opt-in Mode 2 `detectSpans()` / generic `secondaryRedactor`, Crockford short-checksummed aliases, RAM detokenization & wipe.
- `stream-parsers.ts` / `adapter-payloads.ts` / `runtime-adapters.ts`: 8 external runtime payload builders, SSE/NDJSON/JSON-RPC parsers, pinned-socket dispatch.
- `router-helpers.ts` / `router.ts` / `router-stream.ts`: Local-first failover, pre-route 403 policy precedence (Non-PRC, ZATCA, optional `NDMO`) before scrubbing and 503, pre-flight caps/loop breaker, streaming tool-turn RAM loop.
- `taac-admin-tools.ts` / `door1-airlock.ts`: Reversible `J-TaaC` admin tools and `Door1EgressAirlock` / `ExternalAddonPortLike` / `OutboundPrivacyPort` facades.
