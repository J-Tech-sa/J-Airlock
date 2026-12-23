# J-Airlock Troubleshooting Guide

> **Document:** Error Code Reference and Operational Diagnostics (`v1.1.0`)
> **Authority:** J-Tech (Riyadh, Kingdom of Saudi Arabia) · **License:** [Apache-2.0](../LICENSE)
> **Scope:** All `25` canonical `AIRLOCK_ERROR_CODES` plus CLI, UI, policy, and verifier diagnostics
> **Companions:** [Architecture](./ARCHITECTURE.md) · [Deployment](./DEPLOYMENT.md) · [Benchmarks](./BENCHMARKS.md)

---

## Contents

- [1. Canonical Error Codes Reference (25 Codes)](#1-canonical-error-codes-reference-25-codes)
- [2. Operational CLI, UI, Policy and Crypto Error Codes](#2-operational-cli-ui-policy-and-crypto-error-codes)
- [3. Partial Rewind Recovery After Failed Undo](#3-partial-rewind-recovery-after-failed-undo)
- [4. Node 22 SQLite, Optional DuckDB and Pure-TS ML-DSA-65](#4-node-22-sqlite-optional-duckdb-and-pure-ts-ml-dsa-65)
- [5. pnpm Isolation, Peer Overrides and Missing packageManager](#5-pnpm-isolation-peer-overrides-and-missing-packagemanager)
- [6. Strict CSP, Offline Assets, RTL BiDi and Loopback Errors](#6-strict-csp-offline-assets-rtl-bidi-and-loopback-errors)
- [7. Proof Pack audit-verify Exit Codes and Tamper Self-Test](#7-proof-pack-audit-verify-exit-codes-and-tamper-self-test)

---

## 1. Canonical Error Codes Reference (25 Codes)

Source of truth: `packages/airlock/src/schema/errors.ts`. Every `AirlockError` subclass reports `wanEgressBytes: 0` inside `details` on fail-closed rejection:

| # | Constant Key | Verbatim Error Code | HTTP | Typical Cause | Resolution |
| :-: | :--- | :--- | :---: | :--- | :--- |
| 1 | `EGRESS_DISABLED` | `ERR_AIRLOCK_EGRESS_DISABLED` | `503` | Door 1 `masterEnabled` is `false`, runtime toggle is `false`, or air-gap lock is active (`0` tokens generated) | Keep `OFF` by default; enable explicitly in authorized staging only when `J_AIRLOCK_AIRGAP_LOCK` is unset and profile is not `strict-airgap` |
| 2 | `EXTERNAL_ABSENT` | `ERR_EXTERNAL_ABSENT` | `503` | Reason code inside `AirlockEgressDisabledError` when external runtime/adapter is disabled or absent | Enable the target runtime toggle explicitly via `AirlockToggleStore` or route to a local model |
| 3 | `SOVEREIGN_AIRGAP_LOCKED` | `ERR_SOVEREIGN_AIRGAP_LOCKED` | `503` | Reason code when `J_AIRLOCK_AIRGAP_LOCK=1` or `--profile strict-airgap` locks Door 1 off | Intentional air-gap lock; switch profile or unset `J_AIRLOCK_AIRGAP_LOCK` only in authorized non-airgap environments |
| 4 | `PRC_EXTERNAL_DENIED` | `ERR_PRC_EXTERNAL_DENIED` | `403` | Outbound URL, model ID, IPv4, IPv6, Punycode, or NAT64 address matched Non-PRC residency rules (`prc_host`, `prc_model`, `prc_ipv4`, `prc_ipv6`) | Evaluated before `503`; replace the target provider or model with an approved non-PRC endpoint |
| 5 | `ZATCA_VAT_PRESERVE_EXTERNAL_DENIED` | `ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED` | `403` | Caller set `preserveCorporateZatcaVat: true` on external egress under **PDPL Article 29** | Remove the preserve flag so identifiers are masked, or process strictly with `boundaryContext: 'internal_onprem'` |
| 6 | `EXTERNAL_URL_INVALID` | `ERR_EXTERNAL_URL_INVALID` | `403` | Empty URL, non-`http://`/`https://` scheme, or non-canonical IPv4 literal in Door 1 `validateExternalUrl()` | Supply a canonical `https://` URL (or `http://` only for permitted local endpoints) |
| 7 | `EXTERNAL_USERINFO_BLOCKED` | `ERR_EXTERNAL_USERINFO_BLOCKED` | `403` | Door 1 URL authority contained embedded userinfo (`user:pass@host`) | Move credentials out of the URL into explicit request headers |
| 8 | `EXTERNAL_REDIRECT_BLOCKED` | `ERR_EXTERNAL_REDIRECT_BLOCKED` | `403` | Upstream returned a `3xx` redirect on a pinned-socket `safeExternalFetch()` call | Configure the final canonical endpoint directly to avoid cross-host redirect SSRF |
| 9 | `EXTERNAL_SSRF_DENIED` | `ERR_EXTERNAL_SSRF_DENIED` | `403` | Target resolved to link-local metadata IP (`169.254.169.254`, `100.100.100.200`, `fe80::/10`), private/CGNAT IP, reserved port, or DNS-rebinding shift | Remove metadata/private targets, or explicitly enable `allowPrivateNetworkGateway` only for approved on-premises RFC-1918 endpoints |
| 10 | `BUDGET_EXCEEDED` | `ERR_AIRLOCK_BUDGET_EXCEEDED` | `429` | `SessionBudgetLedger` hit `spend_cap`, `token_cap`, `turn_cap`, or `egress_cap` | Review session usage, adjust caps via an `admin`/`team` role if legitimate, or start a new session |
| 11 | `LOOP_TRIPPED` | `ERR_AIRLOCK_LOOP_TRIPPED` | `429` | `RunawayLoopCircuitBreaker` opened due to `identical_call`, `oscillating`, or `retry_storm` | Inspect repeating tool calls; fix root cause before authorized `team`/`admin` breaker reset |
| 12 | `PII_HANDLE_CORRUPTED` | `ERR_PII_HANDLE_CORRUPTED` | `400` | Secondary scrubber altered/dropped a vault placeholder, an Arm C Crockford checksum failed, or detokenization ran after `wipeAirlockSessionRam()` | Check secondary redactor placeholder preservation and verify the session has not been wiped |
| 13 | `UNKNOWN_PII_REF` | `ERR_UNKNOWN_PII_REF` | `400` | Model or caller referenced a `pii_ref:<16hex>` handle absent from the active `PiiSessionVault` | Confirm single-session scoping and avoid reusing handles from prior wiped sessions |
| 14 | `PDPL_UNMASKED_PII` | `ERR_PDPL_UNMASKED_PII` | `400` / `403` | Raw **PDPL Article 29** PII reached telemetry, `.jflight`, or `7`-surface sweep (`PdplUnmaskedPiiError` re-exported from `@j-tech-sa/decision-taac`) | Ensure `PiiSessionVault` runs before logging or exporting; inspect `error.field` and `error.categories` |
| 15 | `FORBIDDEN` | `ERR_FORBIDDEN` | `403` | Read-only `auditor` (rank `15`) attempted a mutation, breaker reset, rewind, or GPU gate toggle | Switch to an authorized `team` (`30`) or `admin` (`40`) caller role |
| 16 | `EXTERNAL_RUNTIME_FAILED` | `ERR_EXTERNAL_RUNTIME_FAILED` | `500` / `502` / `503` | Upstream transport failure, malformed Sigma rule YAML, duplicate rule ID/name, or `7`-surface sweep error wrapper | Inspect `cause`/`details`, validate upstream health, and confirm unique Sigma rule IDs/names |
| 17 | `WAN_EGRESS_NONZERO` | `ERR_WAN_EGRESS_NONZERO` | `500` | Offline test guard ([wan-egress-guard.mjs](../scripts/wan-egress-guard.mjs)) blocked an unexpected outbound socket, DNS, TLS, HTTP, UDP, `fetch`, or `WebSocket` call | Remove unintended network calls from offline paths; use `J_AIRLOCK_ALLOW_LOOPBACK=1` only for `127.0.0.1`/`::1` loopback tests |
| 18 | `DRYRUN_STATE_DRIFT` | `ERR_DRYRUN_STATE_DRIFT` | `409` | Live upstream state hash changed between `dryRun()` preview and `execute()` commit | Re-run preview (`rerun`), review the updated diff, and re-confirm before executing |
| 19 | `NEEDS_UNDO_HANDLER` | `ERR_NEEDS_UNDO_HANDLER` | `403` | Mutating `Tier B` OpenAPI tool still carries `needs_undo_handler` without a verified `undo()` or `irreversibleReason` | Implement a verified `undo()` handler or explicitly document `irreversibleReason` |
| 20 | `COMPENSATION_FAILED` | `ERR_COMPENSATION_FAILED` | `500` | Upstream endpoint rejected a rollback step during LIFO rewind, transitioning the saga to `UNDO_FAILED` | Leave the ledger intact (never mark `UNDONE`); once upstream recovers, run `j-airlock rewind --resume` |
| 21 | `PROXY_SSRF_DENIED` | `ERR_PROXY_SSRF_DENIED` | `403` | `Tier B` REST proxy target failed URL/host allowlist or SSRF validation (`createAirlockRestProxyPort()`) | Configure `allowedHosts` explicitly and avoid metadata/private target URLs |
| 22 | `RBAC_DENIED` | `ERR_RBAC_DENIED` | `403` | Caller role rank insufficient for SAR spend step-up or unknown `callerRole` supplied | Pass a valid role (`admin: 40`, `team: 30`, `user: 20`, `auditor: 15`) with sufficient rank for the operation |
| 23 | `ABORTED` | `ERR_ABORTED` | `499` | Caller triggered `AbortSignal` before completion | Expected cancellation behavior; retry with a new idempotency key if still needed |
| 24 | `UNDO_RESUME_CONFLICT` | `ERR_UNDO_RESUME_CONFLICT` | `409` | Conflicting `--resume` cursor or concurrent resume attempted on the same `UNDO_FAILED` transaction | Ensure only one operator runs `rewind --resume` per transaction ID and re-check ledger status |
| 25 | `NDMO_CLASSIFICATION_DENIED` | `ERR_NDMO_CLASSIFICATION_DENIED` | `403` | Request `ndmoClassification` exceeded `maxExternalClassification` (or was unlabeled with `allowExternalForUnlabeled: false`) on external egress | Evaluated before `503`; keep classified data on local/on-prem runtimes (`boundaryContext: 'internal_onprem'`) or adjust `ndmoPolicy` explicitly when authorized |

---

## 2. Operational CLI, UI, Policy and Crypto Error Codes

Additional typed error codes emitted outside `packages/airlock/src/schema/errors.ts`:

| Error Code | Emitted By | HTTP / Exit | Cause and Fix |
| :--- | :--- | :---: | :--- |
| `ERR_SIGMA_DUCKDB_UNAVAILABLE` | `airlock-cli` (`replay`) | Exit `1` | `@duckdb/node-api` is missing (typically after `--no-optional` / `--omit=optional`). Install with `pnpm add @duckdb/node-api` or use default SQLite commands |
| `ERR_NON_LOOPBACK_FORBIDDEN` | `airlock-cli` (`ui`, `demo --ui`), `airlock-ui` (`drawer-server.ts`) | Exit `1` | `--host` was not a permitted loopback literal. Use `127.0.0.1` or `::1` (note: `@j-tech-sa/airlock-ui`'s `isLoopbackHost()` rejects `localhost` and `0.0.0.0`) |
| `ERR_DECISION_WEIGHTS_UNAVAILABLE` | `airlock-ui` (`drawer-runtime.ts`) | `503` | Operator enabled the RiskGate GPU toggle without optional local weights mounted. Leave toggle `OFF` (`0.0 MiB` VRAM) or mount `J-Decision-4B Q4_0` weights |
| `ERR_STEP_UP_REQUIRED` / `ERR_STEPUP_REQUIRED` | `risk-gate-host.ts` / `drawer-actions.ts` | `403` | Step-up confirmation required before applying. Check the confirmation box in the console UI or pass `stepUpConfirmed: true` after authorized review |
| `ERR_INVALID_SPEND_AMOUNT` | `sar-spend-cap-rule.ts` | `403` | Negative, `NaN`, `Infinity`, or malformed SAR/halala amount in context metadata. Pass a valid non-negative finite number or ASCII/Arabic-Indic digit string |
| `ERR_INVALID_AIRLOCK_PROFILE` | `gcc-profiles.ts` | Throw | Unsupported profile string. Pass `saudi-sme`, `gcc-enterprise`, or `strict-airgap` |
| `ERR_AIRLOCK_UI_PACKAGE_ROOT_NOT_FOUND` | `drawer-server.ts` | Throw | `resolvePackageRoot()` could not locate `@j-tech-sa/airlock-ui`'s `package.json` within `6` parent directories. Reinstall cleanly or pass explicit `packageRoot` |
| `ERR_MISSING_MCP_COMMAND` | `airlock-cli` (`args.ts`, `proxy-stdio.ts`) | Exit `2` / `1` | Missing `-- <mcp-cmd> [args...]` separator or command name on `proxy`. Example: `j-airlock proxy -- node ./server.js` |
| `ERR_INVALID_DIALECT` | `airlock-cli` (`siem-replay.ts`) | Exit `2` | Unknown `--dialect` value. Use `all` or comma-separated values from `sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql` |
| `ERR_INVALID_PROFILE`, `ERR_INVALID_ROLE`, `ERR_INVALID_PORT`, `ERR_INVALID_LANG`, `ERR_INVALID_THEME`, `ERR_INVALID_ARGUMENT` | `airlock-cli` (`args.ts`) | Exit `2` | Invalid flag value (valid `--lang`: `en\|ar`; `--theme`: `dark\|light`; `--port`: `0..65535`; `--role`: `admin\|team\|user\|auditor`) |
| `ERR_MISSING_SPEC`, `ERR_MISSING_DIR`, `ERR_UNKNOWN_COMMAND`, `ERR_UNKNOWN_FLAG`, `ERR_SPEC_READ_FAILED`, `ERR_REPLAY_INPUT_INVALID` | `airlock-cli` (`args.ts`, commands) | Exit `2` | CLI syntax or input-file error. Run `j-airlock --help` for exact command signatures |
| `ERR_DEMO_FAILED`, `ERR_DOCTOR_FAILED`, `ERR_OPENAPI_WRAP_FAILED`, `ERR_REPORT_FAILED`, `ERR_AUDIT_VERIFY_FAILED`, `ERR_EXPORT_SIEM_FAILED`, `ERR_REPLAY_FAILED`, `ERR_REWIND_FAILED`, `ERR_UI_SERVER_FAILED`, `ERR_PROXY_START_FAILED`, `ERR_PROXY_RUNTIME_FAILED`, `ERR_CLI_FATAL` | `airlock-cli` (commands, `cli-bin.ts`) | Exit `1` | Subcommand runtime failure; run with `--json` for structured error details |
| `ERR_UNKNOWN_ACTION`, `ERR_DRAWER_ACTION_FAILED`, `ERR_MISSING_CONSOLE_HOST_PORT` | `airlock-ui` (`drawer-server.ts`, `drawer-tools.ts`) | `404` / `500` | Unsupported `/api/actions/:id/:op` op (allowed: `approve`, `reject`, `revert`, `resume`, `rerun`) or missing console host port |
| `ERR_PAYLOAD_TOO_LARGE`, `ERR_UNSUPPORTED_MEDIA_TYPE` | `tier-b-host.ts` | `413` / `415` | `Tier B` HTTP body exceeded limit or `Content-Type` was not `application/json` |
| `ERR_LOCAL_TRUNK_UNAVAILABLE` | `router-helpers.ts` | Internal | Local inference endpoint unreachable; escalates only if `allowCloudEscalation: true` |
| `ERR_RIYADH_CLOCK_NON_FINITE`, `ERR_RIYADH_CLOCK_FORMAT`, `ERR_RIYADH_HOURS_CONFIG` | `riyadh-hours-rule.ts` | Throw | Invalid `nowMs()` epoch or invalid `startHour`/`endHour` window (start must precede end) |
| `ERR_INVALID_NDMO_CLASSIFICATION`, `ERR_INVALID_NDMO_RETENTION_DAYS` | `ndmo-classification.ts`, `airlock-cli` (`report`) | Throw / Exit `2` | Invalid NDMO tier (valid: `public`, `restricted`, `confidential`, `top_secret`) or invalid retention days (must be integer `0..36500`) |
| `ERR_SIGMA_DISALLOWED_FIELD`, `ERR_SIGMA_UNMAPPED_FIELD` | `telemetry-sink.ts` | Throw | Event included a key outside the `99` columns and `298` aliases of `ocsf-agent-v1` |
| `ERR_FLIGHT_RECORDER_*` (`DESTROYED`, `ED_PUBKEY`, `PATH`, `SALT`) | `flight-recorder.ts` | Throw | Invalid recorder path/key/salt or call after `recorder.destroy()` |
| `ERR_MLDSA65_*` (`INVALID_MESSAGE`, `INVALID_CONTEXT`, `CONTEXT_TOO_LONG`, `INVALID_PK_LENGTH`, `INVALID_SIGNATURE_LENGTH`, `CONFLICTING_PROVIDER`, `CUSTOM_SIGNER_REQUIRED`, `CONFLICTING_KEY_SOURCE`, `KEYPAIR_MISMATCH`, `REJ_NTT_EXHAUSTED`, `REJ_BOUNDED_EXHAUSTED`, `SAMPLE_IN_BALL_EXHAUSTED`) | `ml-dsa-65-*.ts` | Throw | Pure-TS FIPS 204 input validation error (`pk` `1,952 B`, `sig` `3,309 B`, context `<= 255 B`) |

---

## 3. Partial Rewind Recovery After Failed Undo

When a multi-step `Tier B` saga rewind fails mid-chain (for example, an upstream vendor returns HTTP `500` during cancellation), J-Airlock persists `UNDO_FAILED` (`COMPENSATION_FAILED`) in `SqliteWalUndoLedger` with exact `rolledBackUndoTokens` and `uncompensatedUndoTokens`. It never reports a false `UNDONE`.

1. **Wait for the upstream endpoint to recover**, verifying its cancel/`DELETE` route is idempotent.
2. **Resume idempotently with `team` (`30`) or `admin` (`40`) role:**

```bash
j-airlock rewind \
  --db ./state/airlock-undo.sqlite \
  --resume <txId> \
  --role team \
  --tenant default-tenant \
  --json
```

3. **Verify zero duplicate compensations:** Already rolled-back steps are skipped automatically. Running two concurrent resumes against the same `<txId>` fails closed with `409 ERR_UNDO_RESUME_CONFLICT`. Passing `--role auditor` fails closed with `403 ERR_FORBIDDEN` (exit `1`).

See [Travel & Expense GCC](../examples/travel-expense-gcc/README.md) for a runnable `UNDO_FAILED` + `--resume` walkthrough.

---

## 4. Node 22 SQLite, Optional DuckDB and Pure-TS ML-DSA-65

- **Node 22 `node:sqlite` Lazy Loader (`0` `ExperimentalWarning: SQLite`):** All packages avoid static top-level `import ... from 'node:sqlite'` statements and resolve `node:sqlite` lazily via `process.getBuiltinModule('node:sqlite')` inside initialization. If you see `ExperimentalWarning: SQLite` in a custom script importing `@j-tech-sa/sigma/sqlite` directly, upgrade Node to `>= 22.18.0` or pass `--no-warnings=ExperimentalWarning`.
- **Optional `@duckdb/node-api` Missing (`ERR_SIGMA_DUCKDB_UNAVAILABLE`):** Expected on lean `--no-optional` / `--omit=optional` CPU installs. Confirm via `j-airlock doctor --json` (`optional_duckdb.status === "warn"`). To enable `100k`-row `j-airlock replay`, run `pnpm add @duckdb/node-api`.
- **Native Node 22 `ML-DSA-65` Rejection (`ERR_INVALID_ARG_VALUE`):** Node `v22.22.3` rejects native `crypto.generateKeyPairSync('ml-dsa-65')` with `ERR_INVALID_ARG_VALUE`. This does **not** affect J-Airlock because `@j-tech-sa/airlock/recorder` uses its built-in zero-dependency pure-TS FIPS 204 SHAKE signer (`160/160` NIST ACVP KAT vectors). Run `j-airlock doctor --strict --json` to confirm `ml_dsa_65_selftest: pass`.

---

## 5. pnpm Isolation, Peer Overrides and Missing packageManager

- **`nodeLinker: isolated` & Single-Instance Peers:** Workspace `pnpm-workspace.yaml` enables `nodeLinker: isolated`, `autoInstallPeers: false`, `strictPeerDependencies: true`, and `blockExoticSubdeps: true`, plus exact overrides for `hono` (`4.13.28`), `zod` (`4.6.7`), `yaml` (`2.9.1`), `@modelcontextprotocol/sdk` (`1.32.3`), and `@duckdb/node-api` (`2.0.1-r.1`), and `minimumReleaseAgeExclude` for the `5` newly published `@j-tech-sa/*` packages (`taac{,-http,-mcp,-ui}@0.7.0`, `sigma@1.1.0`). `hono` remains pinned on `4.x` (`pnpm-workspace.yaml` + `.github/dependabot.yml` `semver-major` ignore) to match `@j-tech-sa/taac-http@0.7.0` and `@modelcontextprotocol/sdk@1.32.3`. If `tsc` reports incompatible `Server`, `TaacError`, or `ZodType` types, check `pnpm list --depth=Infinity` to confirm exactly one installed version per SDK.
- **`ignore-scripts=true`:** `.npmrc` blocks lifecycle install scripts globally for supply-chain safety. Do not remove this flag unless explicitly auditing a native addon rebuild.
- **Why Root `package.json` Omits `"packageManager"`:** Omitting `"packageManager"` avoids version-mismatch crashes with `pnpm/action-setup` in CI while enforcing `"engines": { "pnpm": ">=10.0.0" }`.
- **Offline Local Tarball Overrides:** During local air-gapped development, `pnpm-workspace.yaml` `overrides:` can point to local `.tgz` files with `pnpm install --frozen-lockfile --ignore-scripts --offline`. Never publish a package tarball containing `workspace:*` or local filesystem override paths.

---

## 6. Strict CSP, Offline Assets, RTL BiDi and Loopback Errors

- **Strict CSP Violations (`style-src-attr 'none'`):** Both `@j-tech-sa/airlock-ui` and the Proof Pack enforce `default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'; connect-src 'self' http://127.0.0.1:*`. Move any custom CSS out of `style=` attributes or `<style>` tags into external stylesheets served from `'self'`. Never reference external CDNs or `url("data:...")`.
- **Missing `/styles/taac-ui.css` or Offline Fonts:** `drawer-server.ts` serves `/styles/taac-ui.css` dynamically via `toTaacUiStylesheet(NEUTRAL_THEME, { includeVars: false, layer: 'jt.components' })` and serves local `OFL-1.1` fonts (`inter-latin.woff2`, `alexandria-*.woff2`, `jetbrains-mono-latin.woff2`) from `assets/fonts/`. Confirm `pnpm run build` ran the asset copy step (`dist/styles/`, `dist/client/`, `dist/report/styles/`, `dist/report/client/`).
- **Bidirectional / RTL Ordering Glitches:** Wrap Latin IDs, error codes, currency figures, and UTC timestamps inside `<bdi dir="ltr"><code>...</code></bdi>` so Arabic RTL layout never reverses minus signs, colons, or path slashes. Keep Western `0–9` numerals for telemetry consistency.
- **`ERR_NON_LOOPBACK_FORBIDDEN` When Passing `localhost`:** `isLoopbackHost()` in `@j-tech-sa/airlock-ui` accepts strict IP literals `127.0.0.1` and `::1` only. Replace `--host localhost` or `--host 0.0.0.0` with `--host 127.0.0.1`.

---

## 7. Proof Pack audit-verify Exit Codes and Tamper Self-Test

Run offline Proof Pack verification:

```bash
j-airlock audit-verify ./audit-pack --json
```

| Exit Code | Status | Conditions & Verifier Codes (`audit-verify.ts`) |
| :---: | :---: | :--- |
| **`0`** | `PASS` | All signatures (`ed25519+ml-dsa-65`), SHA-256 chain anchors, gate receipts, summary digests, zero private keys in `.jflight/`, **PDPL Article 29** hygiene, and `0.0 B` raw PII verified |
| **`1`** | `FAIL` | Tamper, downgrade, PII, or secret detected: `ERR_PRIVATE_KEY_STORED`, `ERR_PRIVATE_KEY_CONTENT`, `ERR_SIGALG_DOWNGRADE`, `ERR_SCHEMA_VERSION`, `ERR_JSONL_PARSE`, `ERR_EMPTY_AUDIT_LOG`, `ERR_GATE_RECEIPTS_SCHEMA`, `ERR_VERDICT_SHA256_MISMATCH`, `ERR_GATE_RECEIPT_SHA256_MISMATCH`, `ERR_RECEIPT_BINDING_MISMATCH`, `ERR_PDPL_UNMASKED_PII`, `ERR_BANNED_STATUTE_REF`, `ERR_INVALID_ED25519_KEY`, `ERR_INVALID_MLDSA65_PK`, `ERR_INVALID_ANCHOR_MANIFEST`, `ERR_INVALID_GATE_RECEIPTS`, `ERR_SUMMARY_DIGEST_MISMATCH`, `ERR_INVALID_SUMMARY_JSON`, `ERR_INVALID_NDMO_METADATA` |
| **`2`** | `USAGE` | Invalid path or missing pack/files: `ERR_USAGE`, `ERR_NOT_DIRECTORY`, `ERR_MISSING_PACK_DIR`, `ERR_MISSING_FILE` |

To verify tamper detection programmatically, call `runOneBitTamperSelfTest()` from `@j-tech-sa/airlock/report`, which tests `6` adversarial vectors (`one_bit_audit_jsonl`, `one_bit_mldsa65_sig`, `one_bit_mldsa65_pk`, `truncated_key_and_sig`, `deleted_first_and_last_envelope`, and `downgrade_ed25519_only`) and asserts all `6/6` reject with exit code `1`. If baseline verification itself fails, it throws `ERR_TAMPER_SELFTEST_BASELINE`.
