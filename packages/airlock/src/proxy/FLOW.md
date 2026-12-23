# proxy/ — Door 2 Tier A MCP Proxy & Tier B Host

DAG rank 3 (imports `../schema/index.js`, `../recorder/index.js`, `../openapi/index.js`, and `@j-tech-sa/taac*`).

- `compensate-registry.ts` / `compensate-tools.ts`: Opt-in verified `Tier A` `compensate()` hooks (`reversible: false` by default) and `J-TaaC` management tools.
- `elicitation-guard.ts`: Fail-closed step-up elicitation guard with PII scrubbing and `AbortSignal` racing.
- `tier-a-bridge.ts` / `tier-a-runtime.ts`: Bridged `Tier A` MCP tool synthesis, PII scrub, RiskGate hook, governed runtime facade, and OCSF telemetry.
- `tier-a-stdio.ts` / `tier-a-http-gateway.ts`: In-process `stdio` MCP proxy and Streamable HTTP gateway (DNS rebinding guard, `allowUnverifiedClaimsForDev: false`).
- `tier-b-host.ts`: `Tier B` OpenAPI Hono host with `/airlock/rewind`, 4-role RBAC enforcement, bounded JSON body checks, and zero-PII responses.
- `mcp-globals.d.ts`: Ambient `HeadersInit` declaration for strict dual `NodeNext`/`Bundler` builds.
