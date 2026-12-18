# `packages/airlock-cli/src/FLOW.md`

Thin CLI entrypoint package (`@j-tech-sa/airlock-cli`) binding frozen `@j-tech-sa/airlock` subpaths and lazily loaded `@j-tech-sa/airlock-ui`.

## Files

- `index.ts`: Pure barrel re-exports only (zero argv side effects).
- `cli-bin.ts`: Executable bin (`#!/usr/bin/env node`) calling `runAirlockCli`.
- `cli-types.ts`: Shared CLI types, `CLI_VERSION`, and `formatCliHelp`.
- `args.ts`: Zero-dep argv parser re-exporting `cli-types.ts`.
- `cli.ts`: Subcommand dispatcher returning `{ exitCode, stdout, stderr }`.
- `commands/`: Subcommand implementations (`demo`, `doctor`, `wrap-openapi`, `report`, `audit-verify`, `export-siem`, `replay`, `rewind`, `ui`, `proxy`).

## Startup Discipline

- Core commands (`--help`, `--version`, `doctor`, `demo --json`, `wrap-openapi`, `report`, `audit-verify`, `export-siem`) emit `0` bytes on `stderr`.
- `@j-tech-sa/taac/node` and `@j-tech-sa/airlock-ui` load lazily via dynamic `import()` only inside `rewind`, `ui`, `demo --ui`, and `proxy --db`.
- Non-loopback console hosts fail closed with `ERR_NON_LOOPBACK_FORBIDDEN` before importing UI or SQLite modules.
