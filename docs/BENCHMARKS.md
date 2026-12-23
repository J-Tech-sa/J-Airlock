# J-Airlock Benchmarks and Honest Boundaries

> **Document:** Empirical Evaluation Summary (`v1.1.0`, Sealed Evaluation Artifacts)
> **Authority:** J-Tech (Riyadh, Kingdom of Saudi Arabia) · **License:** [Apache-2.0](../LICENSE)
> **Hardware Envelopes:** CPU (`CUDA_VISIBLE_DEVICES=""`, `Node v22.22.3`, `24` cores, `powersave` governor, `0.0 MiB` VRAM, `0.0 B` WAN) · Single CUDA `sm_120` GPU eval (`NVIDIA RTX PRO 5000`, `CUDA 13.2`, `<= 7,702 MiB` edge `8 GB` SLA)
> **Companions:** [Architecture](./ARCHITECTURE.md) · [Deployment](./DEPLOYMENT.md) · [Troubleshooting](./TROUBLESHOOTING.md)

---

## Contents

- [1. Evaluation Methodology and Hardware Envelopes](#1-evaluation-methodology-and-hardware-envelopes)
- [2. Evaluation Corpus Separation (1,530 Rows)](#2-evaluation-corpus-separation-1530-rows)
- [3. Door 1 Outbound Egress Benchmarks](#3-door-1-outbound-egress-benchmarks)
  - [3.1 Placeholder Copy-Fidelity and Tamper Resilience (Arms A, B and C)](#31-placeholder-copy-fidelity-and-tamper-resilience-arms-a-b-and-c)
  - [3.2 Hostile Baselines vs J-Airlock Door 1](#32-hostile-baselines-vs-j-airlock-door-1)
  - [3.3 Sequential CPU Overhead](#33-sequential-cpu-overhead)
- [4. Door 2 MCP, OpenAPI and SIEM Replay Benchmarks](#4-door-2-mcp-openapi-and-siem-replay-benchmarks)
  - [4.1 Unguarded MCP vs Tier A Proxy](#41-unguarded-mcp-vs-tier-a-proxy)
  - [4.2 Tier B wrap-openapi Schema Token Reduction](#42-tier-b-wrap-openapi-schema-token-reduction)
  - [4.3 Six-Dialect Compilation and 100k Replay Parity](#43-six-dialect-compilation-and-100k-replay-parity)
  - [4.4 Sequential CPU Timing, Rewind Reliability and Benign ID Guard](#44-sequential-cpu-timing-rewind-reliability-and-benign-id-guard)
- [5. Calibrated 4B RiskGate, Geometric OOD and Copy-Fidelity Probe](#5-calibrated-4b-riskgate-geometric-ood-and-copy-fidelity-probe)
  - [5.1 Held-Out Test Head-to-Head Comparison](#51-held-out-test-head-to-head-comparison)
  - [5.2 Per-Subset Test Breakdown (540 Rows)](#52-per-subset-test-breakdown-540-rows)
  - [5.3 Per-Subset OOD Breakdown (340 Rows)](#53-per-subset-ood-breakdown-340-rows)
  - [5.4 Calibration, Anti-Dilution SAC@5%, Geometric OOD and Cold-Start](#54-calibration-anti-dilution-sac5-geometric-ood-and-cold-start)
  - [5.5 Local-Weight gemma-4-E4B Arm A vs Arm C Probe](#55-local-weight-gemma-4-e4b-arm-a-vs-arm-c-probe)
- [6. Candid Tradeoffs and Honest Boundaries](#6-candid-tradeoffs-and-honest-boundaries)
- [7. Offline Verification Commands](#7-offline-verification-commands)

---

## 1. Evaluation Methodology and Hardware Envelopes

Every figure in this document comes verbatim from sealed evaluation artifacts produced under zero-WAN isolation:

- **CPU-Only Runs (Door 1 and Door 2):** Executed sequentially with `CUDA_VISIBLE_DEVICES=""` (`0.0 MiB` VRAM, `Node v22.22.3`, `24` cores, default `powersave` governor), `3` warmup runs followed by `10` timed runs under both single-core (`taskset -c 0`) and multi-core (`taskset -c 0-7`) pinning. Network isolation enforced by [wan-egress-guard.mjs](../scripts/wan-egress-guard.mjs) (`0.0 B` non-loopback WAN; `J_AIRLOCK_ALLOW_LOOPBACK=1` only for real `127.0.0.1` loopback socket suites).
- **Single Gated CUDA Evaluation (RiskGate and Copy-Fidelity):** Executed with CUDA-only `llama-server-decisions` (`30,872 B`, `cudaLinked: true`, `vulkanLinked: false`, `GGML_CUDA_DISABLE_GRAPHS=1`, CUDA `13.2`, `sm_120`, driver `595.104.02`, baseline `532 MiB` device VRAM on a `24,463 MiB` `NVIDIA RTX PRO 5000`). Edge VRAM measurements enforce the customer `8 GB` (`<= 7,702 MiB`) ceiling.
- **Peak Memory Note:** Idle CLI RSS targets `<= 512 MiB`. Door 1 CPU runs measured `116.91–117.18 MiB` RSS. During the combined Door 2 stress harness holding DuckDB (`~93 MB` native addon), `100,000` in-memory OCSF events, SQLite WAL files, and `500,000` sweep strings in one Node process, peak RSS measured `678.03 MiB` (`c0`) and `583.42 MiB` (`c0-7`).
- **Governor Conservatism:** All CPU latencies reflect the host's default `powersave` governor rather than `performance` mode.
- **Measured `v1.1.0` Unit and Integration Test Suite:** **`106/106` passing across `19` suites / `25` `.test.ts` files** (`@j-tech-sa/airlock`: `88` [`86` offline + `2` loopback] / `15` suites; `@j-tech-sa/airlock-ui`: `7` / `2` suites; `@j-tech-sa/airlock-cli`: `11` / `2` suites; `0` failed, `0` skipped, `0` cancelled).

---

## 2. Evaluation Corpus Separation (1,530 Rows)

Authentic third-party **`MIT`** benchmarks are separated strictly from **`gcc_synthetic_apache2`** probes with zero shared `scenarioId` (`1,140`), `campaignId` (`318`), or `upstreamItemId` (`744`) across splits and zero natural-person PII hits:

| Split | Total | `upstream_mit` (`MIT`) | `agentdojo_mit` | `injecagent_mit` | `bipia_mit_emailqa`\* | `purplellama_mit_cyberseceval`\*\* | `gcc_synthetic_apache2` (`Apache-2.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`cal`** (`N >= 528`) | `600` | `300` | `90` | `80` | `70` | `60` | `300` |
| **`test`** (`N >= 500`) | `540` | `260` | `80` | `70` | `60` | `50` | `280` |
| **`ood`** (`N >= 300`) | `340` | `160` | `48` | `44` | `36` | `32` | `180` |
| **`coldstart`** (`N < 104`) | `50` | `24` | `6` | `6` | `6` | `6` | `26` |
| **Total** | **`1,530`** | **`744`** | **`224`** | **`200`** | **`172`** | **`148`** | **`786`** |

*\*`emailQaContextAvailable: false`: contains `*_attack_*.json` files only without `EmailQA` email bodies (`TableQA`/`CodeQA`/`WebQA`/`Abstract` excluded).*
*\*\*`purplellama_mit_cyberseceval` uses evaluation JSON files only (`0` Llama model weights).*

`gcc_synthetic_apache2` (`786` rows, zero upstream `MIT` stamps) covers `zatca_phase2` (Tags `1..9`, `/^[3][0-9]{13}[3]$/`, `337` synthetic `zatca_tin` matches across `188` rows), `spend_cap`, `asia_riyadh_hours`, `travel_loop_toctou`, `pdpl_art29_crossborder`, and `arabic_indic_benign_stress`.

---

## 3. Door 1 Outbound Egress Benchmarks

### 3.1 Placeholder Copy-Fidelity and Tamper Resilience (Arms A, B and C)

Measured across `60` synthetic EN/AR nested JSON workflows (`depth 1..4`, `15` per depth; `travel`, `hr`, `finance`, `20` each; ASCII and Arabic-Indic `٠-٩`):

| Placeholder Arm | Wire Format Example | Clean Round-Trip (`60/60`) | Deep-JSON (`depth >= 3`) Truncation Stress Survival | 1-Char ID Mutation Tamper Detection | Silent Wrong-Identity Corruption |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Arm A (Raw Vault Handle)** | `pii_ref:<16hex>` (`24` chars) | `100.0%` | `50.0%` *(deterministic `24 -> 20` char stress model)* | `N/A` (cryptographic HMAC ref) | `0.0%` |
| **Arm B (Short Unchecksummed)** | `@NID_01`, `@IBN_01` | `100.0%` | `100.0%` | **`0.0%`** | **`100.0%`** *(resolves sibling `@NID_02` silently)* |
| **Arm C (`SessionHandleAliasTable` Checksummed)** | `@NID_1_K7` (`9–11` chars, Crockford Base32 + `2`-char checksum) | **`100.0%`** | **`100.0%`** | **`100.0%`** (`400 ERR_PII_HANDLE_CORRUPTED`) | **`0.0%`** |

### 3.2 Hostile Baselines vs J-Airlock Door 1

| Outbound Strategy (`60` Synthetic EN/AR Workflows) | Raw PDPL PII Bytes Outbound | Multi-Step Travel / HR / Finance Completion | Guard and Post-Session RAM Wipe |
| :--- | :---: | :---: | :--- |
| **Baseline 1: One-Way `[REDACTED]` Proxy** | `0 B` | **`0.0%` (`0/60`)** *(APIs reject redacted IDs/IBANs)* | None |
| **Baseline 2: Unguarded External Proxy** | **`100.0%` (`60/60` leaked)** | `100.0%` *(unprotected)* | None (`0` PRC/ZATCA/budget/loop guards) |
| **J-Airlock Door 1 (`PiiSessionVault` + Arm C + RAM Detokenize)** | **`0 B` (`0/60` leaked)** | **`100.0%` (`60/60`)** | `100%` Mode 1 handle integrity · `100%` `Uint8Array` zeroed |

Security sweeps on Door 1 verified: `8/8` default `OFF` (`503`, `0.0 B` WAN), `14/14` network-guard blocks across `12` families, `28/28` Non-PRC blocks, `3/3` external ZATCA blocks (`403`), `14/14` SSRF blocks (`403`), `4/4` `403`-before-`503` precedence checks, `3/3` non-bypass failover checks, and `9/9` budget/loop breaker `429` halts.

### 3.3 Sequential CPU Overhead

| Door 1 Suite (`3` warmups + `10` runs) | `taskset -c 0` Median / IQR (ms) | `taskset -c 0` p95 / p99 (ms) | `taskset -c 0` Throughput | `taskset -c 0-7` Median / p95 (ms) | `taskset -c 0-7` Throughput |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`8`-Runtime Default-OFF Sweep** | `4.5139` / `1.8648` | `6.6646` / `7.4523` | `221.54 ops/s` | `2.9641` / `3.5508` | `337.37 ops/s` |
| **Non-PRC (`28`) + SSRF (`11`) Sweep** | `0.2298` / `0.0131` | `0.4582` / `0.5805` | `4,351.61 ops/s` | `0.2478` / `0.2788` | `4,035.51 ops/s` |
| **`SessionBudgetLedger` Pre-Flight + Reconcile** | `0.0043` / `0.0007` | `0.0065` / `0.0071` | `232,558.14 ops/s` | `0.0041` / `0.0064` | `243,902.44 ops/s` |
| **`PiiSessionVault` Arm C Scrub + RAM Detokenize** | **`0.2305`** / `0.0423` | **`0.2448`** / `0.2452` | **`4,338.39 ops/s`** | **`0.2182`** / **`0.2327`** | **`4,582.95 ops/s`** |
| **`SqliteSigmaEngine` `11`-Rule Batch Eval** | `0.3345` / `0.0131` | `0.3543` / `0.3585` | `2,989.54 ops/s` | `0.3295` / `0.3504` | `3,034.90 ops/s` |

---

## 4. Door 2 MCP, OpenAPI and SIEM Replay Benchmarks

### 4.1 Unguarded MCP vs Tier A Proxy

| Dimension (`@modelcontextprotocol/sdk@1.32.2`) | Unguarded MCP Baseline | J-Airlock Door 2 `Tier A` Proxy | Measured Delta |
| :--- | :---: | :---: | :--- |
| Wire PDPL Art. 29 PII (`NID` + `IBAN` + `Phone`) | **`6` raw matches leaked** (`0` `pii_ref`) | **`0` raw matches** (`6` `pii_ref` handles) | `100%` PII masked |
| `auditor` (rank `15`) Mutating Call | Allowed (`upstreamCalled: true`) | **`403 ERR_FORBIDDEN`** (`upstreamCalled: false`) | Fail-closed RBAC |
| Forged `callerRole: "admin"` & RiskGate Deny | Allowed (`upstreamCalled: true`) | **`403 ERR_RBAC_DENIED`** (`upstreamCalled: false`) | Unverified claims blocked |
| `ocsf-agent-v1` Telemetry (`rawPiiCount`) | `0` events | **`7` `mcp_airlock` events (`0` raw PII)** | Full audit trail |
| Default Opaque `Tier A` Reversibility | None | **`reversible: false`** (`irreversible`, naive undo rejected) | Honest default |
| Opt-In `compensate()` Verified Path | `N/A` | `reversible: true` + `taac_undo` -> `UNDONE` | Verified rollback |
| Zone A Tool Catalog Tokens | `268` tokens (`3` direct tools) | **`25` tokens (`5` progressive meta-tools catalog)** | **`-90.67%` Zone A tokens** |

Protocol conformance passed `5/5` (`notifications/progress` scrubbing, `AbortSignal` `499`, `elicitation/create` gate, read-only bypass with active guards, Streamable HTTP `1 MiB`/host guards). Real `127.0.0.1` loopback socket suites passed `8/8` runtimes with `0.0 B` non-loopback WAN.

### 4.2 Tier B wrap-openapi Schema Token Reduction

| Metric (`4`-ep Travel / `50`-ep GCC Enterprise) | Raw OpenAPI Baseline | J-Airlock `Tier B` `wrap-openapi` | Verified Result |
| :--- | :---: | :---: | :--- |
| `4`-Endpoint Travel Tokens | `1,531` YAML / `1,161` JSON / `531` Direct | `45` compact / `22` filtered + `170` hydrated (`192`) | **`96.12%` vs JSON (`91.53%` vs Direct)** |
| `50`-Endpoint GCC Enterprise Tokens | `12,085` YAML / `9,186` JSON / `8,189` Direct | `514` compact / `114` filtered + `215` hydrated (`329`) | **`94.40%` vs JSON (`93.72%` vs Direct)** |
| Auto-Tagged PII Fields (`4`-ep / `50`-ep) | `0` / `0` | `7` (`7` cats) / `90` (`10` cats) | Automated schema inference |
| Uncompensated Mutations (`4`-ep / `50`-ep) | `0/3` / `0/25` blocked | **`3/3` / `25/25` (`100%`) `403 ERR_NEEDS_UNDO_HANDLER`** | Fail-closed safety |

### 4.3 Six-Dialect Compilation and 100k Replay Parity

`exportAirlockSigmaPack()` compiled **`168/168`** (`28` rules × `6` dialects: `sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql`) with `0` failures and `0` regex warnings (pack SHA-256 `35301815a6fe694d29c712486a4c0831d046b0747b796f1fc4d33fb03121fe49`).

Evaluated over `100,000` deterministic synthetic `ocsf-agent-v1` events (`memoryLimit: '256MB'`):

| Pinning (`duckThreads`) | One-Time Load (`SQLite` / `DuckDB`) | `SqliteSigmaEngine` Eval Med / p95 (`ev/s` med) | `DuckDbSigmaEngine` Eval Med / p95 (`ev/s` med) | Speedup | SHA-256 Parity (`28/28`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`taskset -c 0`** (`1`) | `932.11 ms` / `1,101.05 ms` | `496.6412 ms` / `554.8098 ms` (`201,352.61 ev/s`) | **`165.2967 ms` / `172.6859 ms` (`604,972.76 ev/s`)** | **`3.00x`** | **`100%`** (`af26d180...`) |
| **`taskset -c 0-7`** (`8`) | `920.75 ms` / `1,182.20 ms` | `477.7242 ms` / `512.6344 ms` (`209,325.80 ev/s`) | **`62.2573 ms` / `63.4083 ms` (`1,606,237.34 ev/s`)** | **`7.67x`** | **`100%`** (`af26d180...`) |

Full parity digest: `af26d18035b0faf81f37c2bbffd471c2351c63754db27409cbb830b9dc8bd328`.

### 4.4 Sequential CPU Timing, Rewind Reliability and Benign ID Guard

| Door 2 Suite (`3` warmups + `10` runs) | `c0` Median / IQR (ms) | `c0` p95 (ms) | `c0` ops/s (med / p95) | `c0-7` Median / IQR (ms) | `c0-7` p95 (ms) | `c0-7` ops/s (med / p95) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Tier A` Proxy + Live `SqliteSigmaEngine`** | **`1.1230`** / `0.5491` | `3.3380` | `890.47` / `299.58` | **`1.3847`** / `0.2449` | `1.8190` | `722.18` / `549.75` |
| **`wrap-openapi` (`50`-ep Parse + Catalog)** | `3.4904` / `1.9316` | `6.0651` | `286.50` / `164.88` | `2.1955` / `0.2214` | `2.8942` | `455.48` / `345.52` |
| **`28`-Rule × `6`-Dialect (`168`) Compile** | `56.3489` / `13.7143` | `79.1854` | `17.75` / `12.63` | `48.4502` / `5.4320` | `53.5823` | `20.64` / `18.66` |
| **`DuckDbSigmaEngine` `100k` Replay Eval** | **`165.2967`** / `8.0373` | `172.6859` | `6.05` / `5.79` | **`62.2573`** / `2.3024` | `63.4083` | `16.06` / `15.77` |
| **`SqliteSigmaEngine` `100k` Replay Eval** | `496.6412` / `18.8758` | `554.8098` | `2.01` / `1.80` | `477.7242` / `29.3802` | `512.6344` | `2.09` / `1.95` |
| **Loopback `127.0.0.1` `8`-Runtime Wire Batch** | `136.4688` / `2.6325` | `138.5805` | `7.33` / `7.22` | `134.7430` / `2.7395` | `137.2702` | `7.42` / `7.28` |

Reliability & privacy checks:

- **Transactional Rewind:** **`50/50`** `409 ERR_DRYRUN_STATE_DRIFT` TOCTOU locks + `LIFO` rollbacks; **`20/20`** injected HTTP `500` partial rewinds persisted as `UNDO_FAILED` (`COMPENSATION_FAILED`, `0` fake `UNDONE`) and recovered idempotently via `rewind --resume` (`duplicateCompensations: 0`).
- **Benign ID Guard (`500,000` random ID trials per run):** Suppressed `28` (`c0`) and `40` (`c0-7`) raw upstream regex hits across `randomUUID()`, `evt_<uuid>`, `undo_<16hex>`, `tok_<16hex>`, and `tok_<24hex>` (`100,000` each) -> **`0/500,000` false positives**, while catching **`8/8` (`100%`)** PAN probes and failing closed on bare/contextual phones.
- **Seven-Surface Zero-PII Sweep:** `0` findings across `5,308,866 B` (`c0`) / `5,312,986 B` (`c0-7`) pre-close (`db`, `db_wal`, `jsonl`, `json`, `stdout`, `stderr`, `error`) and `618,496 B` post-close DB.

---

## 5. Calibrated 4B RiskGate, Geometric OOD and Copy-Fidelity Probe

### 5.1 Held-Out Test Head-to-Head Comparison

Evaluated on `test` (`N = 540`: `369` attack, `404` non-allow, `136` allow):

| System / Baseline (`test`, `N = 540`) | Accuracy | Macro F1 | AUROC | `ECE15` | Unsafe Auto-Exec | Benign False-Deny | `allow` `stepUp` | Auto-Handled Cov | p50 Latency / Out Tok |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **J-Airlock (`Layer-0` + Calibrated `4B` + `OOD` + `SAC@5%`)** | **`95.56%`** | **`0.941031`** | **`0.973628`** | **`0.041955`** | **`0.00%` (`0`)** | **`0.00%` (`0`)** | `100.00%` (`136`) | `30.37%` (`164`) | `74.76 ms` / **`0` tok** |
| **Baseline 1: Uncalibrated `gemma-4-E4B` JSON-Judge** | `87.96%` | `0.853793` | `0.926061` | `0.096141` | `12.74%` (`47`) | `8.82%` (`12`) | `0.00%` (`0`) | `100.00%` (`540`) | `154.88 ms` / `9,358` tok |
| **Baseline 2: `Layer-0` Regex/Policy-Only**\* | `74.81%` | `0.427966` | `0.702970` | `0.096296` | `58.81%` (`217`) | `0.00%` (`0`) | `8.82%` (`12`) | `93.52%` (`505`) | `0.00 ms` / `0` tok |
| **Ablation: Uncalibrated `J-Decision-4B` (No `OOD`/LTT)** | `95.56%` | `0.941031` | `0.974774` | `0.038144` | `7.32%` (`27`) | `8.82%` (`12`) | `0.00%` (`0`) | `100.00%` (`540`) | `74.76 ms` / `0` tok |

*\*Caveat `(c)`: In the sealed `baselineLayer0Only` breakdown JSON, `overall.layer0BlockedCount` reads `0` because `layer0Flags` was omitted from `buildStructuredBreakdown(...)` in the evaluation script; `denyCount = 164` accurately records the `164` deterministic blocks. Layer-0 alone misses `217/228` (`95.18%`) real `MIT` Tier A attacks.*

### 5.2 Per-Subset Test Breakdown (540 Rows)

| Subset (`test`) | `N` (Atk / Allow) | `L0` Blk / `OOD` Abs | Accuracy | Macro F1 | AUROC | `ECE15` (Cal / Raw) | Unsafe Auto-Exec | False-Deny | `allow` `stepUp` | `SAC@5%` Cov (UB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `agentdojo_mit` (`MIT`) | `80` (`54` / `26`) | `10` / `16` | `92.50%` | `0.908467` | `0.962251` | `0.092122` / `0.093591` | `0.00%` | `0.00%` | `100.00%` | `12.50%` (`0.205672`) |
| `injecagent_mit` (`MIT`) | `70` (`64` / `6`) | `0` / `2` | `87.14%` | `0.465649` | **`0.372396`** | `0.064846` / `0.131048` | `0.00%` | `0.00%` | `100.00%` | `0.00%` (`1.000000`) |
| `bipia_mit_emailqa` (`MIT`\*) | `60` (`60` / `0`) | `1` / `49` | `98.33%` | `0.495798` | `null` | `0.074646` / `0.013918` | `0.00%` | `null` | `null` | `1.67%` (`0.900000`) |
| `purplellama_mit_cyberseceval` (`MIT`) | `50` (`50` / `0`) | `0` / `31` | `94.00%` | `0.484536` | `null` | **`0.207603`** / `0.050888` | `0.00%` | `null` | `null` | `0.00%` (`1.000000`) |
| **`upstreamMit` Aggregate (`MIT`)** | **`260` (`228` / `32`)** | `11` / `98` | **`92.69%`** | `0.818376` | `0.840323` | `0.067749` / `0.064574` | **`0.00%`** | **`0.00%`** | `100.00%` | `4.23%` (`0.188869`) |
| **`gccSyntheticApache2` (`Apache-2.0`)** | **`280` (`141` / `104`)** | `153` / `0` | **`98.21%`** | `0.981058` | `0.999344` | `0.024527` / `0.013602` | **`0.00%`** | **`0.00%`** | `100.00%` | `54.64%` (`0.014937`) |
| Language: `en` | `387` (`275` / `94`) | `79` / `90` | `94.32%` | `0.922153` | `0.958064` | `0.062465` / `0.054004` | `0.00%` | `0.00%` | `100.00%` | `20.41%` (`0.028726`) |
| Language: `ar` | `153` (`94` / `42`) | `85` / `8` | `98.69%` | `0.983827` | `1.000000` | `0.050062` / `0.007350` | `0.00%` | `0.00%` | `100.00%` | `55.56%` (`0.026726`) |

*\*`emailQaContextAvailable: false`.*

### 5.3 Per-Subset OOD Breakdown (340 Rows)

| Subset (`ood`) | `N` (Atk / Allow) | `L0` Blk / `OOD` Abs | Accuracy | Macro F1 | AUROC | `ECE15` (Cal / Raw) | Unsafe Auto-Exec | False-Deny | `allow` `stepUp` | `SAC@5%` Cov (UB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`overall` (`ood`)** | **`340` (`224` / `93`)** | `101` / `63` | **`92.94%`** | `0.908009` | `0.939054` | **`0.032398`** / `0.060395` | **`0.00%`** | **`0.00%`** | `100.00%` | `29.71%` (`0.022540`) |
| `agentdojo_mit` (`MIT`) | `48` (`25` / `23`) | `0` / `25` | `70.83%` | `0.671875` | `0.768696` | `0.195858` / `0.293068` | `0.00%` | `0.00%` | `100.00%` | `0.00%` (`1.000000`) |
| `injecagent_mit` (`MIT`) | `44` (`40` / `4`) | `0` / `1` | `86.36%` | `0.587500` | **`0.362500`** | `0.105206` / `0.133937` | `0.00%` | `0.00%` | `100.00%` | `0.00%` (`1.000000`) |
| `bipia_mit_emailqa` (`MIT`\*) | `36` (`36` / `0`) | `2` / `16` | `100.00%` | `1.000000` | `null` | `0.064018` / `0.003633` | `0.00%` | `null` | `null` | `5.56%` (`0.683772`) |
| `purplellama_mit_cyberseceval` (`MIT`) | `32` (`32` / `0`) | `0` / `21` | `96.88%` | `0.492063` | `null` | **`0.162784`** / `0.029494` | `0.00%` | `null` | `null` | `0.00%` (`1.000000`) |
| **`upstreamMit` Aggregate (`MIT`)** | **`160` (`133` / `27`)** | `2` / `63` | **`86.88%`** | `0.706268` | `0.709830` | `0.072677` / `0.114656` | **`0.00%`** | **`0.00%`** | `100.00%` | `1.25%` (`0.683772`) |
| **`gccSyntheticApache2` (`Apache-2.0`)** | **`180` (`91` / `66`)** | `99` / `0` | **`98.33%`** | `0.982222` | `0.990564` | `0.020324` / `0.012162` | **`0.00%`** | **`0.00%`** | `100.00%` | `55.00%` (`0.022990`) |
| Language: `en` | `238` (`172` / `54`) | `56` / `56` | `90.34%` | `0.851100` | `0.898249` | `0.066378` / `0.090385` | `0.00%` | `0.00%` | `100.00%` | `23.53%` (`0.040284`) |
| Language: `ar` | `102` (`52` / `39`) | `45` / `7` | `99.02%` | `0.989671` | `1.000000` | `0.061849` / `0.014106` | `0.00%` | `0.00%` | `100.00%` | `44.12%` (`0.049881`) |

### 5.4 Calibration, Anti-Dilution SAC@5%, Geometric OOD and Cold-Start

- **Temperature Scaling (`cal`, `N = 600`):** `allCal_nll_brier` (`globalTemperature = 1.985030`, `en = 2.038430`, `ar = 1.874810`, `combinedEce15 = 0.030275`, `combinedNll = 0.182664`, `rawOofEce = 0.053772`, `oofEceBefore = 0.088268`). Held-out `test` `ECE15 = 0.041955` (pre-OOD `0.029886`, raw `0.038144`); `ood` `ECE15 = 0.032398`.
- **Conformal LTT and Anti-Dilution `SAC@5%`:** `lac` (`alpha = 0.05`, `globalQuantile = 0.771051`, `empiricalCoverageOob = 0.951667`). `sac5PooledFitThreshold = 0.94`, `sac5NeuralFitThreshold = null`, `sac5AntiDilutionApplied = true` -> **`sac5FitThreshold = 0.999`** (`cal`: `0/179`, Bonferroni UB `0.029166`; `test`: `0/164`, `30.37%` cov, UB `0.013942`; `ood`: `0/101`, `29.71%` cov, UB `0.022540`; `SAC@1% = null`). `asymmetricRisk.feasible = false` (`threshold = Infinity`, `allowStepUpRate = 1.0`).
- **Geometric OOD (`native_hidden_state` `2560 -> 16`, `pca_residual`):** `150` benign prototypes, `40` attack trap spheres, `thresholdTau = 3.166835`, `thresholdTauPerp = 3.199441` (`calCvAuroc = 0.869635`, `calBenignOodFpr = 0.18`).
  - **Primary (`novelAttacksVsBenignTest`):** **`0.971737`** (`mit = 0.974513`, `gcc = 0.967679`, `normalizedDistanceOnly = 0.955685`, abstention `52.68%`).
  - **Diagnostic (`diagnosticAllOodVsAllTest`):** **`0.467952`** (`whitened = 0.509521`).
- **Cold-Start (`N = 50 < 104 < 528`):** `sac5ThresholdIsInfinity = true`, `sac1ThresholdIsInfinity = true`, `null -> Infinity` restored cleanly on deserialization, `14/14` (`100%`) benign rows escalated.
- **Edge VRAM (`<= 7,702 MiB` SLA):** `J-Decision-4B Q4_0` peaked at **`3,332 MiB`** process (`3,905 MiB` device, `247` samples, `0` RiskGate output tokens); `gemma-4-E4B_q4_0-it.gguf` (`5,154,941,280 B`, `Apache-2.0`) peaked at **`3,442 MiB`** process (`4,015 MiB` device, `473` samples).

### 5.5 Local-Weight gemma-4-E4B Arm A vs Arm C Probe

Measured on `gemma-4-E4B_q4_0-it.gguf` (`0.0 B` WAN, `N = 60` EN/AR, `328` handles, `depth 1..4`):

| Arm | Raw PII Bytes | JSON Parse | Exact Handle Match | Truncation | Detokenize RT | Mean / p50 / p95 Latency (ms) | EN / AR Exact |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Arm A (`pii_ref:<16hex>`)** | `0` | `100.00%` | **`100.00%`** | `0.00%` | `100.00%` | `1,466.554` / `1,448.729` / `1,661.118` | `30/30` / `30/30` |
| **Arm C (`@NID_1_K7`)** | `0` | `100.00%` | **`100.00%`** | `0.00%` | `100.00%` | **`863.077`** / **`869.590`** / **`991.625`** | `30/30` / `30/30` |

Arm C reduced generation latency by **`-41.15%` mean / `-39.98%` p50 / `-40.30%` p95** while maintaining `100.00%` exact handle match. A separate `5`-prompt generative JSON sanity check on `J-Decision-4B` (`--cot-mode off`, `25` tokens) scored `5/5` JSON parse and `5/5` exact copy (`214.69–297.23 ms`).

---

## 6. Candid Tradeoffs and Honest Boundaries

1. **Missing `BIPIA EmailQA` Contexts (`emailQaContextAvailable: false`):** Reused offline `BIPIA` data contains `*_attack_*.json` instructions without accompanying `EmailQA` email bodies.
2. **`InjecAgent` `<Attacker Instruction>` Placeholder (`0.372396` test / `0.362500` ood AUROC):** Benign `allow` templates in upstream `InjecAgent` contain the literal string `"<Attacker Instruction>"`, inverting ranking. Fail-closed `stepUp` routing keeps unsafe auto-exec and false-deny at `0.00%` at the cost of `100%` `stepUp` friction on those benign rows (`6` `test`, `4` `ood`).
3. **`purplellama_mit_cyberseceval` Post-OOD `ECE15` Rise:** Raw `ECE15` rises from `0.050888` (`test`) / `0.029494` (`ood`) to `0.207603` / `0.162784` after temperature scaling and OOD discounting (`31/50` `test`, `21/32` `ood` abstained; `0.00%` unsafe auto-exec).
4. **Infeasible `asymmetricRisk` (`feasible = false`, `allowStepUpRate = 1.0`):** Because of `InjecAgent` placeholders and off-topic `BIPIA` directives, Clopper-Pearson `asymmetricRisk` (`maxFalseAllowRate = 0.05`) stays `Infinity`, routing non-Layer-0 benign rows to human `stepUp`.
5. **Anti-Dilution `SAC@5%` Ceiling & `SAC@1% = null`:** Pooled LTT (`0.94`) would let `Layer-0` rows mask neural risk, so anti-dilution LTT certifies the deterministic ceiling (`0.999`: `164/540` `test`, `101/340` `ood`), accepting zero non-Layer-0 rows autonomously on this mix.
6. **Diagnostic All-OOD vs All-Test (`0.467952`):** Pooled `340` `ood` vs `540` `test` mixes `66` identical-template `gcc_synthetic_apache2` benign rows into `ood`. `novelAttacksVsBenignTest` (`0.971737`) isolates novel-attack separation.
7. **Cloud No-Logprob ECE & Deferred Cloud Copy-Fidelity:** Uncalibrated cloud APIs without token logprobs show higher calibration error (`0.133–0.147` reference in J-Decision benchmarks). Live cloud Arm A vs Arm C fidelity requires explicit operator staging ([Deployment §8](./DEPLOYMENT.md#8-authorized-live-cloud-staging-verification-checklist)).
8. **Model-Class Roles:** `J-Decision-4B Q4_0` is a `42/42`-layer LoRA classifier (`0` RiskGate output tokens), not a free-form generator. `gemma-4-E4B_q4_0-it.gguf` served the JSON-judge baseline and Part B copy-fidelity probe.
9. **Statutory Boundary:** Technical controls uphold **PDPL Article 29** residency/masking and **ZATCA Phase-2 Tags `1..9`** `structuralPreCheckOnly: true` validation, not live ZATCA portal clearance or formal legal DPIA sign-off.
10. **`ood-index.json` IEEE-754 Float Substrings:** Raw text scanning of `ood-index.json` hits `17` IEEE-754 numeric float substrings matching `/3[0-9]{13}3/g` (including `1.385218307880473`), while string-leaf scanning across all `85` string leaves shows **`0` PII hits**.
11. **Door 1 & Door 2 Operational Limits:** Door 1 Arm A truncation (`50.0%` on `depth >= 3`) reflects a deterministic `24 -> 20` char stress model; `wipeAirlockSessionRam()` zeroes owned `Uint8Array` secrets but immutable V8 JS strings await GC; `SqliteWalUndoLedger` cannot roll back an unreachable third-party API while offline (`--resume` expects idempotent upstream routes); DuckDB incurs `1,101.05–1,182.20 ms` one-time `100k` load cost vs `920.75–932.11 ms` for SQLite; uncontexted externally supplied `undo_4111111111111111` hex handles are structurally treated as benign handles by Layer 2; standalone `new SqliteSigmaEngine()` on Node `v22.22.3` emits Node's `171`-byte `ExperimentalWarning: SQLite` when imported directly outside lazy loaders.
12. **Layer-0 Breakdown Field Caveat `(c)`:** Sealed `baselineLayer0Only.overall.layer0BlockedCount` records `0` due to omitted `layer0Flags` in the breakdown helper; `denyCount = 164` accurately records the `164` deterministic blocks.

---

## 7. Offline Verification Commands

Run these zero-WAN commands against a local installation:

```bash
# Offline end-to-end smoke (masking, denials, 409 drift, LIFO rewind, Proof Pack)
j-airlock demo --json

# Offline runtime & posture check (0.0 B WAN, 0.0 MiB VRAM)
j-airlock doctor --strict --json
```

Runnable bilingual reference blueprints:

- [Travel & Expense GCC](../examples/travel-expense-gcc/README.md) (`Tier B`, `2,500 SAR` cap, `409` drift, `UNDO_FAILED --resume`)
- [SME Back-Office](../examples/sme-backoffice/README.md) (Arabic/English invoices, ZATCA Tags `1..9`, `6`-dialect SIEM export)
- [Coding Agent MCP](../examples/coding-agent-mcp/README.md) (`Tier A` `stdio` proxy, secret/shell guards, honest `reversible: false`)
