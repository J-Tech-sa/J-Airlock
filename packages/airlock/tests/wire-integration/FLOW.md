# Loopback Wire Integration (`tests/wire-integration/`)

- `loopback-mock-servers.ts`: Ephemeral `127.0.0.1:0` `node:http` servers emitting real chunked TCP responses for all 8 runtimes (`ollama`, `lmstudio`, `openai`, `grok`, `openai_compatible`, `gemini`, `anthropic`, `mcp_http_sse`), plus `POST /redirect-302` and `POST /slow-stream` (tracks server-side abort & socket close).
- `wire-parsers.ts`: Request builders and streaming/buffered normalized parsers (`start`, `thinking_delta`, `text_delta`, `toolcall_delta`, `finish`) using `LoopbackWireProtocolKind` for all 8 wire protocols.
- `loopback-wire-suite.ts`: Executes `runLoopbackWireSuite()` over real OS TCP sockets through `safeExternalFetch` under `J_AIRLOCK_ALLOW_LOOPBACK=1` (`0.0 B` WAN), covering 8/8 runtimes, `302` block, `AbortSignal` teardown, pinned-IP + DNS-rebinding rejections, and fail-closed WAN/DNS guard checks.
- `loopback-8-runtimes.test.ts`: Test harness executed by `pnpm run test:loopback`.
- `index.ts`: Pure re-export barrel (`<= 60` LOC).
