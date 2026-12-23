# Security Policy

> **Authority:** `J-Tech` Systems Architecture Board (Saudi Arabia)

**`J-Airlock`** (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, `@j-tech-sa/airlock-cli`) governs outbound AI model/relay egress (**Door 1**), inbound MCP and OpenAPI tool execution (**Door 2**), reversible `PiiSessionVault` pseudonymization, post-quantum `.jflight` custody, and a localhost bilingual console. We treat fail-closed policy precedence, zero raw PII persistence, Strict CSP, loopback isolation, and `0.0 B` default WAN egress as core security invariants.

---

## Supported Versions

| Version | Security Support | Release State |
| :--- | :--- | :--- |
| **`1.1.x`** | Supported | Current release baseline (`Apache-2.0`) |
| **`1.0.x`** | Maintenance | Previous release; upgrade to `1.1.x` recommended |
| **`< 1.0.0`** | Unsupported | Pre-release; upgrade to `1.1.x` |

---

## Private Vulnerability Reporting (`0` Pre-Patch Public Disclosure)

**Do NOT open public GitHub issues, pull requests, or forum posts for suspected security vulnerabilities before a coordinated patch is released.**

Report suspected vulnerabilities privately using either channel:

1. **GitHub Security Advisories:** Submit a private report at [github.com/J-Tech-sa/J-Airlock/security/advisories/new](https://github.com/J-Tech-sa/J-Airlock/security/advisories/new).
2. **Direct Security Contact:** Email `security@j-tech.sa` with required subject prefix **`[SECURITY][J-Airlock]`**.

### What to Include (Synthetic Data Only)

- Affected package (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, or `@j-tech-sa/airlock-cli`), version (`1.1.x`), subpath export or CLI subcommand, and Node.js version (`>= 22.18.0`).
- Active profile (`saudi-sme`, `gcc-enterprise`, or `strict-airgap`), door (`Door 1`, `Door 2 Tier A`, `Door 2 Tier B`), and whether optional `@duckdb/node-api` or `@j-tech-sa/decision-llama` was installed.
- Minimal deterministic reproduction using **100% synthetic and anonymized fixtures** (`0` live customer logs, production hostnames, National IDs, Iqamas, IBANs, phone numbers, ZATCA TINs, credentials, or PII in compliance with **Saudi PDPL Article 29** cross-border residency and masking protections).
- Expected fail-closed behavior vs. observed behavior, plus impact assessment (policy bypass, SSRF/redirect/DNS rebinding, PII leakage, handle corruption, RBAC escalation, CSP/XSS bypass, loopback escape, or `.jflight` tamper/downgrade).

### Response Commitments

- **Initial acknowledgment:** within **48 hours** (`48h`).
- **Initial triage and remediation plan:** within **5 business days** (`5d`).
- **Coordinated fix and advisory:** patched and verified against full unit, wire-loopback, packaging, and audit verification checks prior to public disclosure.

---

## Threat Model & Core Security Invariants

### Trust Boundaries

1. **Boundary 1 — Door 1 Outbound Egress (`egress` + `policy`):** Agent prompts, tool schemas, external runtime targets, DNS responses, redirects, and streaming responses cross between local memory and external endpoints (default `OFF`, `0.0 B` WAN egress).
2. **Boundary 2 — Door 2 Tool Execution (`proxy` + `openapi` + `policy`):** Untrusted child-process MCP servers (`stdio`/Streamable HTTP), OpenAPI `3.0.x`/`3.1.x` specs, REST target URLs, and caller roles (`admin`/`team`/`user`/`auditor`) cross into tool dispatch, `SqliteWalUndoLedger`, and compensation hooks.
3. **Boundary 3 — Post-Quantum Custody & Proof Pack (`recorder` + `report`):** Telemetry events, Sigma evaluation results, `.jflight` envelopes, `Ed25519 + ML-DSA-65` public keys, and rendered EN/AR Proof Pack HTML/Markdown bundles cross into durable storage and auditor verification (`j-airlock audit-verify`).
4. **Boundary 4 — Loopback Console (`@j-tech-sa/airlock-ui`):** Browser requests, query parameters, `x-caller-role` headers, `/api/actions/:id/:op`, `/api/gpu-gate`, and static font/CSS/PNG routes cross into the Hono server bound strictly to `127.0.0.1` or `::1`.

### Core Security Invariants & Mitigations

| Security Control Domain | Enforced Invariants & Implementation Controls | Fail-Closed Error Code(s) |
| :--- | :--- | :--- |
| **Door 1 Precedence & Default-OFF** | `AirlockToggleStore` starts with `masterEnabled = false` (`J_AIRLOCK_AIRGAP_LOCK=1` / `strict-airgap` hard lock). Policy denials (`403`, including NDMO data classification ceilings) execute strictly before disabled readiness checks (`503`). | `ERR_PRC_EXTERNAL_DENIED`, `ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED`, `ERR_NDMO_CLASSIFICATION_DENIED`, `ERR_AIRLOCK_EGRESS_DISABLED` |
| **Pinned-DNS SSRF & Transport Safety** | `validateExternalUrl()`, `assertSafeResolvedIp()`, and `safeExternalFetch()` block userinfo URLs, `3xx` redirects, metadata/private/CGNAT/link-local/NAT64 IPs, reserved ports, and DNS-rebinding shifts. | `ERR_EXTERNAL_URL_INVALID`, `ERR_EXTERNAL_USERINFO_BLOCKED`, `ERR_EXTERNAL_REDIRECT_BLOCKED`, `ERR_EXTERNAL_SSRF_DENIED` |
| **PDPL Article 29 Masking & RAM Wipe** | `PiiSessionVault` Mode 1 verifies exact placeholder multiset and order; Arm C Crockford Base32 aliases detect `1`-character edits; `7`-surface sweep scans `db`, `db_wal`, `jsonl`, `json`, `stdout`, `stderr`, and `error`; `wipeAirlockSessionRam()` clears vault maps and zeroes owned `Uint8Array` secrets. | `ERR_PII_HANDLE_CORRUPTED`, `ERR_UNKNOWN_PII_REF`, `ERR_PDPL_UNMASKED_PII` |
| **Budget & Loop Breakers** | `SessionBudgetLedger` (`spend_cap`, `token_cap`, `turn_cap`, `egress_cap`) and `RunawayLoopCircuitBreaker` (`identical_call`, `oscillating`, `retry_storm`) halt traffic with `0.0 B` additional egress. | `ERR_AIRLOCK_BUDGET_EXCEEDED`, `ERR_AIRLOCK_LOOP_TRIPPED` |
| **Door 2 RBAC, OpenAPI & Rewind Honesty** | Strict `ROLE_RANKS` (`admin: 40 > team: 30 > user: 20 > auditor: 15`) blocks mutating `auditor` calls. Opaque `Tier A` tools default to `reversible: false`. `Tier B` OpenAPI parser blocks external `$ref`, limits size (`2 MiB`), depth (`32`), and nodes (`4,096`), enforces `needs_undo_handler`, locks preconditions (`409`), and persists `UNDO_FAILED` rather than false `UNDONE`. | `ERR_FORBIDDEN`, `ERR_RBAC_DENIED`, `ERR_NEEDS_UNDO_HANDLER`, `ERR_DRYRUN_STATE_DRIFT`, `ERR_COMPENSATION_FAILED`, `ERR_UNDO_RESUME_CONFLICT`, `ERR_PROXY_SSRF_DENIED` |
| **Post-Quantum Custody & Proof Pack** | Zero-dependency pure-TS FIPS 204 `ML-DSA-65` (`pk 1,952 B`, `sk 4,032 B`, `sig 3,309 B`) paired with `Ed25519` (`ed25519+ml-dsa-65`), rejecting private keys in `.jflight/`, algorithm downgrades, and raw backticks/PII in rendered Proof Packs. | `ERR_SIGALG_DOWNGRADE`, `ERR_PRIVATE_KEY_STORED`, `ERR_VERDICT_SHA256_MISMATCH`, `ERR_BANNED_STATUTE_REF` |
| **Loopback Console, Strict CSP & Assets** | `isLoopbackHost()` accepts `127.0.0.1` and `::1` literals only. `STRICT_CONSOLE_CSP` and `STRICT_PROOF_PACK_CSP` enforce `default-src 'self'; font-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'none'`. `readSafeStaticAsset()` verifies `realpath()` containment inside package directories. | `ERR_NON_LOOPBACK_FORBIDDEN`, `ERR_AIRLOCK_UI_PACKAGE_ROOT_NOT_FOUND`, `ERR_DECISION_WEIGHTS_UNAVAILABLE` |
| **Zero-WAN Supply-Chain Guard** | `.npmrc` enforces `ignore-scripts=true`, `save-exact=true`, `auto-install-peers=false`, and `strict-peer-dependencies=true`. Offline tests preload `scripts/wan-egress-guard.mjs` across `14` network API surfaces. | `ERR_WAN_EGRESS_NONZERO` |

### Out-of-Scope (Operator / Host Responsibility)

- Host OS kernel compromise, local root access, or container sandbox escapes.
- Reverse-proxy TLS 1.3 termination and server-side caller identity verification (strip untrusted client `x-caller-role` headers at your proxy before forwarding to `127.0.0.1`).
- V8 immutable JavaScript `string` heap memory prior to garbage collection (`wipeAirlockSessionRam()` zeroes owned `Uint8Array` buffers in place).
- Live ZATCA Fatoora portal clearance or formal legal DPIA assessments (`validateZatcaStructuralPayload()` performs local structural Tags `1..9` validation only).
- Non-idempotent remote vendor APIs during offline recovery (`j-airlock rewind --resume` expects idempotent upstream cancellation routes).
