# Seam Conformance Tests (`tests/seam/`)

- `jagent-v2-seam.test.ts`: Verifies `@j-tech-sa/airlock/egress` structural compatibility for downstream host integration behind `ExternalAddonPortLike` and `OutboundPrivacyPort` without importing any downstream or commercial packages.
- Covers default-OFF `ERR_AIRLOCK_EGRESS_DISABLED` (HTTP 503), `extraAirgapEnvKeys`, `reservedControlPorts`, Mode 1 `PiiSessionVault`-first -> `secondaryRedactor`/catch-all ordering, Mode 2 `detectSpans()` secret redaction, streamed RAM detokenization + `finally` RAM wipe, 403 Non-PRC & ZATCA precedence before 503, and 4-role RBAC (`auditor` 403).
