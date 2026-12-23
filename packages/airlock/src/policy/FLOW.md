# policy/ — Non-PRC, SSRF, ZATCA, Caps, Loop Breaker & GCC RiskGate

DAG rank 1 (imports only `../schema/index.js` and upstream SDKs).

- `prc-tables.ts` / `non-prc-guard.ts`: Non-PRC host/CIDR/IPv6/model deny lists and configurable `reservedControlPorts`.
- `ssrf-guard.ts` / `ssrf-transport.ts`: URL/IP validation, DNS pinning, redirect blocking, pre-aborted `AbortSignal` handling.
- `zatca-env-guard.ts`: Saudi PDPL Article 29 ZATCA VAT egress guard, `J_AIRLOCK_AIRGAP_LOCK`, `AKIA{16,}` env scrubber.
- `budget-ledger.ts` / `loop-breaker.ts`: Pre-flight token/spend/byte caps and 3-pattern runaway circuit breaker.
- `gcc-profiles.ts` / `riyadh-hours-rule.ts` / `sar-spend-cap-rule.ts` / `ndmo-classification.ts` / `risk-gate-host.ts`: GCC policy packs (`saudi-sme`, `gcc-enterprise`, `strict-airgap`), `Asia/Riyadh` hours, SAR spend caps, optional `NDMO` classification & `retentionDays` hook, conformal cold-start floor, and fail-closed `AirlockRiskGateHost`.
