# `src/report/` Flow Map (Layer 2)

- **Role:** Bilingual Sovereign Proof Pack generator (`en`/`ar` HTML + `summary.{md,json}` + `.jflight/` hybrid PQ custody bundle), offline cryptographic & zero-PII verifier, and 6-vector 1-bit tamper self-test.
- **Entrypoints:**
  - `proof-pack-segments.ts`: Structured `{ text | code }` segments, strip-before-empty Markdown inline code, odd-backtick-safe `formatInlineCodeBdi()`, HTML/Markdown escaping (`0` raw backticks).
  - `proof-pack-css.ts`: Upward `@j-tech-sa/airlock` package-root resolution staging 4-layer `<= 400`-LOC CSS, `proof-pack-controls.js`, `assets/brand/*`, and `assets/fonts/*` from `src/`, `dist/`, or `.test-dist/`.
  - `ndmo-proof-pack.ts`: Optional `NDMO` classification & `retentionDays` metadata resolution, OCSF attribute merging, EN/AR manifest rows, Markdown lines, and `summary.json` validator (`ERR_INVALID_NDMO_METADATA`).
  - `proof-pack-html.ts`: Renders Strict-CSP natural-scroll EN/AR HTML (`jt-tokens.css`, bottom-start `logo-cyan{-rev}.png`, `<bdi dir="ltr">`, `0` internal jargon terms) and `summary.md`.
  - `proof-pack-generator.ts`: `generateSovereignProofPack()` + `J-TaaC` `defineTool` contracts (`j-airlock.report`, `j-airlock.audit-verify`) with `z.config({ jitless: true })`.
  - `audit-verify.ts`: `verifySovereignProofPack()` (`exitCode` `0`/`1`/`2`) verifying `verifyAuditLogLines`, `verifyMlDsa65`, `verifyGateReceiptSha256`, `verifyVerdictReceiptSha256`, optional `ndmoGovernance`, downgrade ban, and `includeCorporateTin: true` PII sweep.
  - `tamper-selftest.ts`: `runOneBitTamperSelfTest()` proving `6/6` rejection across bit flips, truncation, envelope deletion, and `ed25519` downgrade.
- **Invariants:**
  - DAG Rank `2`: imports from `../recorder/` (Rank `1`) only; strictly headless (zero UI toolkit or downstream imports).
  - Zero private keys written; `0.0 B` raw PII; zero `url("data:...")`, `<style>`, inline `style=`, or Part `06`/`07`.
- **Verify:** `pnpm run typecheck && pnpm run build && pnpm run lint:sizes && pnpm run lint:arch && pnpm run audit:spdx && pnpm test`
