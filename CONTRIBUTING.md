# Contributing to `J-Airlock`

Thank you for helping improve **`J-Airlock`** (`@j-tech-sa/airlock`, `@j-tech-sa/airlock-ui`, and `@j-tech-sa/airlock-cli`)! Every contribution must follow [`AGENTS.md`](AGENTS.md), uphold [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and respect [`SECURITY.md`](SECURITY.md), [`TRADEMARKS.md`](TRADEMARKS.md), [`LICENSE`](LICENSE), and [`NOTICE`](NOTICE).

---

## Scope & Licensing Boundaries

`J-Airlock` is a **100% Apache-2.0** standalone bidirectional AI operations airlock:

1. **Permissive Non-PRC Dependencies Only:** All runtime, optional, peer, and dev dependencies must use approved permissive OSI licenses compatible with `Apache-2.0` (`Apache-2.0`, `MIT`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`, `0BSD`, `Unlicense`, `CC0-1.0`; plus `OFL-1.1` solely for bundled font assets under `assets/fonts/`). Do **not** introduce copyleft dependencies (`GPL`, `LGPL`, `AGPL`, `SSPL`, `BSL`, `ELv2`, `RPL-1.5`, or `MPL-2.0`).
2. **Domain-Neutral Core & Headless `@j-tech-sa/airlock`:** Keep `@j-tech-sa/airlock` free of `@j-tech-sa/taac-ui`, `openapi-types`, hardcoded demo records, or dependencies on external commercial products. UI styling and console routes live strictly in `@j-tech-sa/airlock-ui`.
3. **Zero Telemetry & `0.0 B` Default WAN Egress:** Door 1 must stay `OFF` by default (`masterEnabled = false`). Never add telemetry, analytics SDKs, CDN font/badge URLs, or unexpected outbound network calls.
4. **Saudi PDPL Article 29 Synthetic Fixtures:** All test fixtures, blueprint inputs, examples, screenshots, and bug reproductions must use `100%` synthetic and anonymized data (`0` real customer names, hostnames, National IDs, Iqamas, IBANs, phone numbers, ZATCA TINs, credentials, or secrets).
5. **SPDX Headers & Brand Naming:** Every source file (`.ts`, `.tsx`, `.mjs`, `.js`) must carry `// SPDX-License-Identifier: Apache-2.0` within its first `3` lines. Always write all **`8` canonical marks** (`J-Tech`, `J-Airlock`, `J-TaaC`, `J-Decision`, `J-Sigma`, `J-Agent`, `J-Star`, and `J-Cyber`) in **English Latin letters** across code, package metadata, documentation, UIs, receipts, and logs.
6. **Behavioral Testing & Acyclic Modularity:** Write behavioral tests using `node:test` and `node:assert/strict` (do not write source-grepping tests using `readFileSync`). Keep logic files `<= 400` LOC target (`600` hard ceiling), CSS files `<= 400` LOC, functions `<= 150` LOC target (`250` hard ceiling), subpath `index.ts` barrels `<= 60` LOC, `FLOW.md` guides `<= 70` lines, and package graphs strictly acyclic (`0` cycles).
7. **Strict UI Accessibility & CSP Hygiene:** Never emit inline `style=` attributes, `<style>` tags, `url("data:...")`, external asset URLs, or keyboard-shortcut markup/traps inside `@j-tech-sa/airlock-ui` or generated Proof Packs. Keep plain human-readable English and Arabic messages across UI surfaces.

---

## Sequential Verification Commands

Prerequisites: **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`**. Install without lifecycle scripts and run all checks sequentially from the repository root:

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build
pnpm run typecheck
pnpm run test
pnpm run lint:sizes
pnpm run lint:arch
pnpm run audit:spdx
pnpm run verify:dts -- --check
pnpm run verify:gates
pnpm run pack:release -- --skip-build
```

| Command | Scope | Pass Requirement |
| :--- | :--- | :--- |
| `pnpm install --frozen-lockfile --ignore-scripts` | Deterministic locked install with lifecycle scripts disabled | `exit 0` |
| `pnpm run build` | Compile all `3` packages and copy static UI/report assets + `chmod 0755` CLI bin | `exit 0` |
| `pnpm run typecheck` | Strict `tsc --noEmit` across build and test configs | `exit 0` |
| `pnpm run test` | Run offline and `127.0.0.1` loopback test suites under `scripts/wan-egress-guard.mjs` | `exit 0` (`0.0 B` WAN) |
| `pnpm run lint:sizes` | Verify file, function, and CSS LOC ceilings | `exit 0` (`0` errors) |
| `pnpm run lint:arch` | Verify acyclic DAG, pure barrels, `FLOW.md` caps, lazy `node:sqlite`, and isolation | `exit 0` (`0` violations) |
| `pnpm run audit:spdx` | Verify SPDX headers, permissive licenses, and single-instance SDK versions | `exit 0` (`PASS`) |
| `pnpm run verify:dts -- --check` | Verify frozen `api-snapshot.json` and dual `NodeNext`/`Bundler` typechecks | `exit 0` (`PASS`) |
| `pnpm run verify:gates` | Verify `LICENSE`, brand PNGs, SVG badges, `AGENTS.md`, links/TOCs, workflows, and zero leaks | `exit 0` (`PASS`) |
| `pnpm run pack:release -- --skip-build` | Pack and audit all `3` deterministic `.tgz` archives (remove `.tarballs/` when done locally) | `exit 0` (`0` leaks) |

Also run the `3` offline reference blueprints when modifying egress, MCP, OpenAPI, policy, UI, or Proof Pack flows:

```bash
CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --json
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --json
CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/coding-agent-mcp/run.mjs --json
```

---

## Documentation & Packaging Hygiene

- Update `README.md`, `README.ar.md`, package `README.md` files, `AGENTS.md`, and relevant `docs/*.md` guides (preserving clickable `## Contents` / `## المحتويات` anchors) when changing public APIs, CLI flags, or configuration options.
- Keep `brand/assets/` local and offline; never reference external badge, font, or image CDNs.
- Keep every package `"files"` allowlist strictly minimal (`dist`, `README.md`, `LICENSE`, `NOTICE`, plus `assets` for `airlock` and `airlock-ui`) with zero `.map`, `src/`, `tests/`, `AGENTS.md`, or `README.*.md` files inside packed `.tgz` archives.
- Never commit `.tarballs/` or `*.tgz` files.

---

## Pull Request Process & DCO

1. Complete every item in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
2. Keep pull requests focused, minimal, and strictly typed (`strict: true`, `noUncheckedIndexedAccess: true`).
3. Confirm you have the legal right to contribute your work under the [Apache License 2.0](LICENSE) (Developer Certificate of Origin — DCO).
4. Report suspected security vulnerabilities privately via [`SECURITY.md`](SECURITY.md) rather than through public issues or pull requests.
