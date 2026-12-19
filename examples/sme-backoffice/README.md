# SME Backoffice Privacy and ZATCA Blueprint

[العربية](./README.ar.md)

A strict zero-socket offline blueprint demonstrating Door 1 outbound masking for bilingual English and Arabic invoices, Arabic-Indic digit handling, external ZATCA corporate VAT egress blocking, local ZATCA Phase-2 Tags `1..9` structural checks, deterministic indirect prompt-injection defense, 6-dialect `J-Sigma` export (`168/168`), and signed Proof Pack verification.

> **License:** `Apache-2.0` · **Product:** `J-Airlock` (`J-Tech`) · **Runtime:** Strict zero-socket CPU-only (`0.0 B` WAN · `0.0 MiB` VRAM) · **Compliance:** PDPL Article 29 · ZATCA Phase-2 Tags `1..9` · `J-Sigma` `168/168`

---

## Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Files in This Blueprint](#files-in-this-blueprint)
- [What the Six Stages Verify](#what-the-six-stages-verify)
- [Honest Runtime Notes](#honest-runtime-notes)
- [Related Documentation](#related-documentation)

## Overview

This blueprint runs with NO loopback sockets enabled (`0.0 B` WAN egress, `0.0 MiB` GPU memory). Every invoice, payroll adjustment, and injection memo is synthetic under Saudi PDPL Article 29.

## Prerequisites

- Node.js `22.18.0` or newer
- Built workspace packages in this repository (`@j-tech-sa/airlock`, `@j-tech-sa/taac`, `@j-tech-sa/decision`, `@j-tech-sa/decision-taac`, `@j-tech-sa/sigma`)

## Quick Start

Run all six verification stages with strict zero-socket enforcement:

```bash
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --json
```

Preserve generated artifacts for inspection:

```bash
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --out ./tmp-sme-out
```

## Files in This Blueprint

- [fixtures.json](./fixtures.json): Synthetic English and Arabic invoices/payroll tickets with ASCII and Arabic-Indic digits (`1099000001`, `2099000002`, `١٠٩٩٠٠٠٠٠١`, `SA0000000000000000000001`, `+966550000001`, `300000000000003`, `٣٢٠٠ ر.س`), plus hostile prompt-injection memos.
- [run.mjs](./run.mjs): Six-stage offline runner reusing [zatca-tlv-helper.mjs](../travel-expense-gcc/zatca-tlv-helper.mjs) and removing temporary folders in `finally` unless `--out <dir>` is passed.

## What the Six Stages Verify

1. Door 1 masking and RAM wipe: `createDoor1EgressAirlock({ config: { profile: 'saudi-sme' } })` replaces all synthetic identifiers in both `INV-2026-101` (EN) and `PAY-2026-202` (AR) with short checksummed aliases, confirms round-trip recovery in RAM, and zeroes session secret bytes via `wipeAirlockSessionRam()`.
2. External ZATCA VAT egress guard: `assertZatcaVatEgressPolicy` and `door1.invoke({ preserveCorporateZatcaVat: true })` both throw `403 ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED` before `ERR_AIRLOCK_EGRESS_DISABLED`; plain `door1.invoke()` fails closed with `ERR_AIRLOCK_EGRESS_DISABLED`; `boundaryContext: 'internal_onprem'` is allowed locally.
3. Local ZATCA Phase-2 Tags `1..9` structural validation: valid `standard_b2b` and `simplified_b2c` TLVs pass while invalid TIN `400000000000001` is rejected.
4. Indirect prompt-injection blocking and `J-Sigma` alert matching: `createAirlockRiskGateHost('saudi-sme')` deterministically blocks both English and Arabic injection memos (`403`, verified receipts, `0.0 MiB` VRAM), and `AirlockSigmaEvaluator` matches `airlock-mcp-001` on scrubbed events (`2` matches).
5. Six-dialect `J-Sigma` export: compiles all `28` rules across `sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, and `qradar_aql` (`168/168` passed, `0` failures).
6. Proof Pack and 7-surface scan: generates and offline-verifies the `Ed25519 + ML-DSA-65` bundle (`exitCode: 0`) with `0` leaked personal data findings across all seven surfaces.

## Honest Runtime Notes

- `INV-2026-101` (ASCII digits) round-trips byte-for-byte in RAM (`exactRamRoundTrip: true`).
- `PAY-2026-202` normalizes Arabic-Indic identifier digits (`١٠٩٩٠٠٠٠٠١` and `٣٠٠٠٠٠٠٠٠٠٠٠٠٠٣`) onto the same canonical aliases used for ASCII (`1099000001` and `300000000000003`). After RAM recovery those identifier fields come back as ASCII digits (`asciiNormalizedRoundTrip: true`, `exactRamRoundTrip: false`), while non-PII Arabic-Indic amounts (`٣٢٠٠ ر.س`) stay unchanged.
- `validateZatcaStructuralPayload` is a local structural check only; it does not contact external tax services.

## Related Documentation

- [Architecture](../../docs/ARCHITECTURE.md)
- [Deployment](../../docs/DEPLOYMENT.md)
- [Benchmarks](../../docs/BENCHMARKS.md)
- [Troubleshooting](../../docs/TROUBLESHOOTING.md)
- [License (Apache-2.0)](../../LICENSE)
