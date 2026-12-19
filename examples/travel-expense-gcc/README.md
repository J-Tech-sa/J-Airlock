# Travel and Expense Governance Blueprint (GCC)

[العربية](./README.ar.md)

An offline, CPU-only reference blueprint showing how `J-Airlock` wraps an OpenAPI `3.1.0` airline, hotel, and expense API with Saudi PDPL Article 29 masking, SAR spend approvals, ZATCA Phase-2 Tags `1..9` structural validation, concurrent fare-drift blocking, recoverable partial rollbacks, the local bilingual console, and signed Proof Packs.

> **License:** `Apache-2.0` · **Product:** `J-Airlock` (`J-Tech`) · **Runtime:** CPU-only offline (`0.0 B` WAN · `0.0 MiB` VRAM) · **Compliance:** PDPL Article 29 · NCA ECC-2:2024 · ZATCA Phase-2 Tags `1..9`

---

## Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Files in This Blueprint](#files-in-this-blueprint)
- [What the Seven Stages Verify](#what-the-seven-stages-verify)
- [Honest Runtime Notes](#honest-runtime-notes)
- [Related Documentation](#related-documentation)

## Overview

This blueprint uses 100% synthetic Saudi identities (`1099000001`, `2099000002`, `١٠٩٩٠٠٠٠٠١`, `SA0000000000000000000001`, `+966550000001`, `300000000000003`, Luhn and Mod-97 variants, and `*.invalid` emails). All execution happens locally with `0.0 B` external network egress and `0.0 MiB` GPU memory under [wan-egress-guard.mjs](../../scripts/wan-egress-guard.mjs).

## Prerequisites

- Node.js `22.18.0` or newer
- Built workspace packages in this repository (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, `@j-tech-sa/airlock-cli`)

## Quick Start

Run all seven verification stages offline and print compact JSON receipts:

```bash
CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 \
  node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --json
```

Keep the generated evidence folder for inspection instead of removing it automatically:

```bash
CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 \
  node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --out ./tmp-travel-out
```

Launch the local bilingual operations console on `127.0.0.1` after stage 6 completes (`Ctrl+C` to stop):

```bash
CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 \
  node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --serve-ui
```

## Files in This Blueprint

- [travel-openapi.yaml](./travel-openapi.yaml): OpenAPI `3.1.0` spec with four routes and `x-taac-pii` annotations on seven personal data fields.
- [travel-fixtures.json](./travel-fixtures.json): Synthetic identities, saga inputs, and the `#TRV-204`, `#HTL-882`, and `#TRV-198` console scenarios.
- [travel-mock-backend.mjs](./travel-mock-backend.mjs): Offline mock backend on `http://127.0.0.1:4020` with fault injection and refund counters.
- [zatca-tlv-helper.mjs](./zatca-tlv-helper.mjs): Shared Base64 TLV encoder for valid and invalid synthetic ZATCA Phase-2 Tags `1..9` payloads.
- [travel-console-seed.mjs](./travel-console-seed.mjs): Console seeder registering `#TRV-204`, `#HTL-882`, and `#TRV-198` with masked `pii_ref:*` handles.
- [run.mjs](./run.mjs): Seven-stage offline runner with automatic temporary directory cleanup unless `--out <dir>` is passed.

## What the Seven Stages Verify

1. OpenAPI wrapping via `wrapOpenApiToAirlockTools()`: produces `4` tools, annotates `7` personal data fields, cuts compact catalog tokens by `96.18%`, and proves an unwrapped bare spec fails closed with `needsUndoCount: 3`.
2. `saudi-sme` SAR spend policy: `1,900 SAR` allows (`200`), `3,200 SAR` requests team step-up (`202`), confirmed `user` fails (`403 ERR_RBAC_DENIED`), confirmed `team` succeeds (`200`), and mutating `auditor` is denied (`403 ERR_FORBIDDEN`).
3. ZATCA Phase-2 Tags `1..9` structural pre-check: accepts valid `simplified_b2c` TIN `300000000000003` (`structuralPreCheckOnly: true`) and rejects invalid TIN `400000000000001`.
4. Concurrent fare-drift lock: preview at `850 SAR`, drift flight `SV101` to `1,125 SAR`, and verify execution aborts with `409 ERR_DRYRUN_STATE_DRIFT`.
5. Partial rollback and resume: commits a 3-step trip saga, injects an `HTTP 500` hotel cancellation error echoing synthetic personal data, asserts `ERR_COMPENSATION_FAILED` leaks `0` raw identifiers, clears the fault, and runs `runAirlockRewindCommand(['--resume', txId])` to reach `UNDONE` with `duplicateCompensations: 0` and refund counts `1/1/1`.
6. Localhost console (`@j-tech-sa/airlock-ui`): serves `/api/state`, `/?lang=en`, and `/?lang=ar` on `127.0.0.1`, verifies `#TRV-204`, `#HTL-882`, and `#TRV-198`, denies `auditor` approval (`403`), and accepts confirmed `team` approval (`200`).
7. Signed Proof Pack and 7-surface scan: generates and offline-verifies the `Ed25519 + ML-DSA-65` bundle (`exitCode: 0`) and confirms `0` leaked identifiers across ledger files, logs, JSON summaries, stdout, stderr, and error objects.

## Honest Runtime Notes

- In stage 6, `/api/state` returns `4` records because the console projects both the `3` seeded demo items (`#TRV-204`, `#HTL-882`, `#TRV-198`) and the rewound `TRIP-REWIND-001` record from stage 5.
- `validateZatcaStructuralPayload` performs structural Tags `1..9` validation only (`structuralPreCheckOnly: true`), not live tax-authority clearance or certificate revocation checks.
- All mock requests stay inside memory and loopback sockets; no real airline, hotel, or banking endpoints are contacted.

## Related Documentation

- [Architecture](../../docs/ARCHITECTURE.md)
- [Deployment](../../docs/DEPLOYMENT.md)
- [Benchmarks](../../docs/BENCHMARKS.md)
- [Troubleshooting](../../docs/TROUBLESHOOTING.md)
- [License (Apache-2.0)](../../LICENSE)
