> **Security Notice:** Do **NOT** open a public pull request or issue for an unpatched security vulnerability. Report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/J-Tech-sa/J-Airlock/security/advisories/new) as documented in [`SECURITY.md`](../SECURITY.md).

## Summary

<!-- Describe what this pull request changes and why, per ../AGENTS.md. -->

## Type of Change

- [ ] Bug fix (non-breaking fix for policy, masking, proxy, rewind, console, or custody behavior)
- [ ] Enhancement across `@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, or `@j-tech-sa/airlock-cli`
- [ ] Documentation or blueprint update ([`README.md`](../README.md), [`README.ar.md`](../README.ar.md), [`docs/`](../docs/), [`examples/`](../examples/))
- [ ] Build, CI, or dependency maintenance

## Pre-Merge Verification Checklist

Run all standing checks from [`AGENTS.md`](../AGENTS.md) sequentially before requesting review:

- [ ] `pnpm install --frozen-lockfile --ignore-scripts`
- [ ] `pnpm run build`
- [ ] `pnpm run typecheck`
- [ ] `pnpm run test` (`0.0 B` non-loopback WAN egress)
- [ ] `pnpm run lint:sizes` (file, function, and CSS line limits)
- [ ] `pnpm run lint:arch` (acyclic DAG, pure barrels, `FLOW.md` caps, lazy `node:sqlite`)
- [ ] `pnpm run audit:spdx` (SPDX headers, permissive licenses, single-instance SDKs)
- [ ] `pnpm run verify:dts -- --check` (frozen `api-snapshot.json`, dual `NodeNext`/`Bundler` tsc)
- [ ] `pnpm run verify:gates` (`LICENSE`, brand assets, SVG badges, `AGENTS.md`, links/TOCs, workflows)
- [ ] `pnpm run pack:release -- --skip-build` (clean `.tgz` audits; `.tarballs/` removed before commit)

## Security, Privacy & Brand Compliance

- [ ] **Saudi PDPL Article 29 Synthetic Data:** All fixtures, blueprints, examples, and logs are 100% synthetic and anonymized (`0` real customer PII, National IDs, Iqamas, IBANs, phone numbers, ZATCA TINs, or secrets).
- [ ] **Safety Invariants Preserved:** Door 1 default-`OFF`, `403`-before-`503` precedence, pinned-DNS SSRF blocking, honest `reversible: false` defaults, Strict CSP (`style-src-attr 'none'`), loopback-only bind, and `ed25519+ml-dsa-65` custody remain intact ([`SECURITY.md`](../SECURITY.md)).
- [ ] **Brand Naming Compliance:** All `8` canonical marks (`J-Tech`, `J-Airlock`, `J-TaaC`, `J-Decision`, `J-Sigma`, `J-Agent`, `J-Star`, and `J-Cyber`) are written in English Latin letters per [`TRADEMARKS.md`](../TRADEMARKS.md).
- [ ] **Documentation Hygiene:** [`README.md`](../README.md), [`README.ar.md`](../README.ar.md), package `README.md` files, and [`docs/`](../docs/) (including clickable TOCs) are updated if public APIs or CLI flags changed.
