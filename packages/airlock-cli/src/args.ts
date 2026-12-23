// SPDX-License-Identifier: Apache-2.0
import {
  NDMO_DATA_CLASSIFICATIONS,
  type AirlockProfileId,
  type NdmoDataClassification,
  type Role,
} from '@j-tech-sa/airlock/schema';
import {
  CLI_VERSION,
  formatCliHelp,
  type CliDeps,
  type CliRunResult,
  type CliServerHandle,
  type ParsedCliCommand,
  type ParsedErrorCommand,
} from './cli-types.js';

export {
  CLI_VERSION,
  formatCliHelp,
  type CliDeps,
  type CliRunResult,
  type CliServerHandle,
  type ParsedCliCommand,
  type ParsedErrorCommand,
};

const VALID_PROFILES = new Set<AirlockProfileId>(['saudi-sme', 'gcc-enterprise', 'strict-airgap']);
const VALID_ROLES = new Set<Role>(['admin', 'team', 'user', 'auditor']);
const VALID_NDMO_TIERS = new Set<NdmoDataClassification>(NDMO_DATA_CLASSIFICATIONS);

function makeErr(code: string, message: string, json: boolean, exitCode: 1 | 2 = 2): ParsedErrorCommand {
  return { kind: 'error', exitCode, code, message, json };
}

function readFlagValue(argv: readonly string[], index: number, flag: string): { value?: string; nextIndex: number } {
  const token = argv[index] ?? '';
  const prefix = `${flag}=`;
  if (token.startsWith(prefix)) {
    return { value: token.slice(prefix.length), nextIndex: index };
  }
  const next = argv[index + 1];
  if (next !== undefined) {
    return { value: next, nextIndex: index + 1 };
  }
  return { nextIndex: index };
}

function parseProfile(raw: string | undefined, fallback: AirlockProfileId): AirlockProfileId | null {
  if (raw === undefined) return fallback;
  return VALID_PROFILES.has(raw as AirlockProfileId) ? (raw as AirlockProfileId) : null;
}

function parsePort(raw: string | undefined, fallback: number): number | null {
  if (raw === undefined) return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 0 || num > 65535) return null;
  return num;
}

function parseNdmoTier(raw: string | undefined): NdmoDataClassification | null {
  if (raw === undefined) return null;
  const normalized = raw.trim().toLowerCase();
  return VALID_NDMO_TIERS.has(normalized as NdmoDataClassification) ? (normalized as NdmoDataClassification) : null;
}

function parseRetentionDays(raw: string | undefined): number | null {
  if (raw === undefined || !/^\d+$/.test(raw.trim())) return null;
  const num = Number(raw.trim());
  if (!Number.isInteger(num) || num < 0 || num > 36500) return null;
  return num;
}

function parseProxyArgs(argv: readonly string[]): ParsedCliCommand {
  const sep = argv.indexOf('--');
  const flagSlice = sep === -1 ? argv : argv.slice(0, sep);
  const cmdSlice = sep === -1 ? [] : argv.slice(sep + 1);
  let profileId: AirlockProfileId = 'saudi-sme';
  let dbPath: string | undefined;
  let flightDir: string | undefined;
  const envPassthrough: string[] = [];

  for (let i = 0; i < flagSlice.length; i += 1) {
    const arg = flagSlice[i] ?? '';
    if (arg === '-h' || arg === '--help') return { kind: 'help' };
    if (arg === '--profile' || arg.startsWith('--profile=')) {
      const r = readFlagValue(flagSlice, i, '--profile');
      i = r.nextIndex;
      const p = parseProfile(r.value, 'saudi-sme');
      if (!p) return makeErr('ERR_INVALID_PROFILE', `Invalid profile "${r.value ?? ''}"`, false);
      profileId = p;
    } else if (arg === '--db' || arg.startsWith('--db=')) {
      const r = readFlagValue(flagSlice, i, '--db');
      i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --db', false);
      dbPath = r.value;
    } else if (arg === '--flight' || arg.startsWith('--flight=')) {
      const r = readFlagValue(flagSlice, i, '--flight');
      i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --flight', false);
      flightDir = r.value;
    } else if (arg === '--env-passthrough' || arg.startsWith('--env-passthrough=')) {
      const r = readFlagValue(flagSlice, i, '--env-passthrough');
      i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --env-passthrough', false);
      for (const key of r.value.split(',')) {
        const trimmed = key.trim();
        if (trimmed) envPassthrough.push(trimmed);
      }
    } else {
      return makeErr('ERR_UNKNOWN_FLAG', `Unknown proxy option "${arg}"`, false);
    }
  }
  const mcpCommand = cmdSlice[0];
  if (!mcpCommand) {
    return makeErr('ERR_MISSING_MCP_COMMAND', 'Usage: j-airlock [proxy] [options] -- <mcp-cmd> [args...]', false);
  }
  return {
    kind: 'proxy',
    profileId,
    ...(dbPath !== undefined ? { dbPath } : {}),
    ...(flightDir !== undefined ? { flightDir } : {}),
    envPassthrough,
    mcpCommand,
    mcpArgs: cmdSlice.slice(1),
  };
}

function parseRewindArgs(argv: readonly string[]): ParsedCliCommand {
  const json = argv.includes('--json');
  let dbPath: string | undefined;
  let role: Role = 'team';
  let tenantId = 'default-tenant';
  const rawArgs: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--json') continue;
    if (arg === '-h' || arg === '--help') return { kind: 'help' };
    if (arg === '--db' || arg.startsWith('--db=')) {
      const r = readFlagValue(argv, i, '--db');
      i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --db', json);
      dbPath = r.value;
    } else if (arg === '--role' || arg.startsWith('--role=')) {
      const r = readFlagValue(argv, i, '--role');
      i = r.nextIndex;
      if (!r.value || !VALID_ROLES.has(r.value as Role)) {
        return makeErr('ERR_INVALID_ROLE', `Invalid role "${r.value ?? ''}"`, json);
      }
      role = r.value as Role;
    } else if (arg === '--tenant' || arg.startsWith('--tenant=')) {
      const r = readFlagValue(argv, i, '--tenant');
      i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --tenant', json);
      tenantId = r.value;
    } else {
      rawArgs.push(arg);
    }
  }
  return {
    kind: 'rewind',
    rawArgs,
    ...(dbPath !== undefined ? { dbPath } : {}),
    role,
    tenantId,
    json,
  };
}

function parseDemoOrUiArgs(kind: 'demo' | 'ui', argv: readonly string[]): ParsedCliCommand {
  const json = argv.includes('--json');
  let ui = false;
  let profileId: AirlockProfileId = 'saudi-sme';
  let outputDir: string | undefined;
  let host = '127.0.0.1';
  let port = kind === 'ui' ? 4480 : 0;
  let dbPath: string | undefined;
  let flightDir: string | undefined;
  let lang: 'en' | 'ar' = 'en';
  let theme: 'dark' | 'light' = 'dark';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--json') continue;
    if (arg === '-h' || arg === '--help') return { kind: 'help' };
    if (kind === 'demo' && arg === '--ui') { ui = true; continue; }
    if (arg === '--profile' || arg.startsWith('--profile=')) {
      const r = readFlagValue(argv, i, '--profile'); i = r.nextIndex;
      const p = parseProfile(r.value, 'saudi-sme');
      if (!p) return makeErr('ERR_INVALID_PROFILE', `Invalid profile "${r.value ?? ''}"`, json);
      profileId = p;
    } else if (kind === 'demo' && (arg === '--out' || arg.startsWith('--out='))) {
      const r = readFlagValue(argv, i, '--out'); i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --out', json);
      outputDir = r.value;
    } else if (arg === '--host' || arg.startsWith('--host=')) {
      const r = readFlagValue(argv, i, '--host'); i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --host', json);
      host = r.value;
    } else if (arg === '--port' || arg.startsWith('--port=')) {
      const r = readFlagValue(argv, i, '--port'); i = r.nextIndex;
      const p = parsePort(r.value, port);
      if (p === null) return makeErr('ERR_INVALID_PORT', `Invalid port "${r.value ?? ''}"`, json);
      port = p;
    } else if (kind === 'ui' && (arg === '--db' || arg.startsWith('--db='))) {
      const r = readFlagValue(argv, i, '--db'); i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --db', json);
      dbPath = r.value;
    } else if (kind === 'ui' && (arg === '--flight' || arg.startsWith('--flight='))) {
      const r = readFlagValue(argv, i, '--flight'); i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --flight', json);
      flightDir = r.value;
    } else if (kind === 'ui' && (arg === '--lang' || arg.startsWith('--lang='))) {
      const r = readFlagValue(argv, i, '--lang'); i = r.nextIndex;
      if (r.value !== 'en' && r.value !== 'ar') return makeErr('ERR_INVALID_LANG', `Invalid lang "${r.value ?? ''}"`, json);
      lang = r.value;
    } else if (kind === 'ui' && (arg === '--theme' || arg.startsWith('--theme='))) {
      const r = readFlagValue(argv, i, '--theme'); i = r.nextIndex;
      if (r.value !== 'dark' && r.value !== 'light') return makeErr('ERR_INVALID_THEME', `Invalid theme "${r.value ?? ''}"`, json);
      theme = r.value;
    } else {
      return makeErr('ERR_UNKNOWN_FLAG', `Unknown option "${arg}" for ${kind}`, json);
    }
  }
  if (kind === 'demo') {
    return { kind: 'demo', json, ui, profileId, ...(outputDir !== undefined ? { outputDir } : {}), host, port };
  }
  return {
    kind: 'ui', host, port, profileId, lang, theme, json,
    ...(dbPath !== undefined ? { dbPath } : {}),
    ...(flightDir !== undefined ? { flightDir } : {}),
  };
}

function parseSimpleSubcommand(cmd: string, argv: readonly string[]): ParsedCliCommand {
  const json = argv.includes('--json');
  let strict = false;
  let host = '127.0.0.1';
  let outputDir: string | undefined;
  let profileId: AirlockProfileId = 'saudi-sme';
  let reportId: string | undefined;
  let windowUtc: string | undefined;
  let ndmoClassification: NdmoDataClassification | undefined;
  let retentionDays: number | undefined;
  let dialect = 'all';
  let inputPath: string | undefined;
  let memoryLimit: string | undefined;
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--json') continue;
    if (arg === '-h' || arg === '--help') return { kind: 'help' };
    if (cmd === 'doctor' && arg === '--strict') { strict = true; continue; }
    if (cmd === 'doctor' && (arg === '--host' || arg.startsWith('--host='))) {
      const r = readFlagValue(argv, i, '--host'); i = r.nextIndex; host = r.value ?? host;
    } else if ((cmd === 'wrap-openapi' || cmd === 'report' || cmd === 'export-siem') && (arg === '--out' || arg.startsWith('--out='))) {
      const r = readFlagValue(argv, i, '--out'); i = r.nextIndex;
      if (!r.value) return makeErr('ERR_INVALID_ARGUMENT', 'Missing value for --out', json);
      outputDir = r.value;
    } else if ((cmd === 'wrap-openapi' || cmd === 'report') && (arg === '--profile' || arg.startsWith('--profile='))) {
      const r = readFlagValue(argv, i, '--profile'); i = r.nextIndex;
      const p = parseProfile(r.value, 'saudi-sme');
      if (!p) return makeErr('ERR_INVALID_PROFILE', `Invalid profile "${r.value ?? ''}"`, json);
      profileId = p;
    } else if (cmd === 'report' && (arg === '--report-id' || arg.startsWith('--report-id='))) {
      const r = readFlagValue(argv, i, '--report-id'); i = r.nextIndex; reportId = r.value;
    } else if (cmd === 'report' && (arg === '--window' || arg.startsWith('--window='))) {
      const r = readFlagValue(argv, i, '--window'); i = r.nextIndex; windowUtc = r.value;
    } else if (cmd === 'report' && (arg === '--ndmo-classification' || arg.startsWith('--ndmo-classification='))) {
      const r = readFlagValue(argv, i, '--ndmo-classification'); i = r.nextIndex;
      const tier = parseNdmoTier(r.value);
      if (!tier) return makeErr('ERR_INVALID_NDMO_CLASSIFICATION', `Invalid --ndmo-classification "${r.value ?? ''}". Expected: ${NDMO_DATA_CLASSIFICATIONS.join(', ')}`, json);
      ndmoClassification = tier;
    } else if (cmd === 'report' && (arg === '--retention-days' || arg.startsWith('--retention-days='))) {
      const r = readFlagValue(argv, i, '--retention-days'); i = r.nextIndex;
      const days = parseRetentionDays(r.value);
      if (days === null) return makeErr('ERR_INVALID_NDMO_RETENTION_DAYS', `Invalid --retention-days "${r.value ?? ''}". Expected integer 0..36500`, json);
      retentionDays = days;
    } else if (cmd === 'export-siem' && (arg === '--dialect' || arg.startsWith('--dialect='))) {
      const r = readFlagValue(argv, i, '--dialect'); i = r.nextIndex; dialect = r.value ?? 'all';
    } else if (cmd === 'replay' && (arg === '--input' || arg.startsWith('--input='))) {
      const r = readFlagValue(argv, i, '--input'); i = r.nextIndex; inputPath = r.value;
    } else if (cmd === 'replay' && (arg === '--memory-limit' || arg.startsWith('--memory-limit='))) {
      const r = readFlagValue(argv, i, '--memory-limit'); i = r.nextIndex; memoryLimit = r.value;
    } else if (!arg.startsWith('-')) {
      positionals.push(arg);
    } else {
      return makeErr('ERR_UNKNOWN_FLAG', `Unknown option "${arg}" for ${cmd}`, json);
    }
  }

  if (cmd === 'doctor') return { kind: 'doctor', json, strict, host };
  if (cmd === 'wrap-openapi') {
    const specPath = positionals[0];
    if (!specPath) return makeErr('ERR_MISSING_SPEC', 'Usage: j-airlock wrap-openapi <spec> [--out <dir>] [--profile <id>] [--json]', json);
    return { kind: 'wrap-openapi', specPath, profileId, json, ...(outputDir !== undefined ? { outputDir } : {}) };
  }
  if (cmd === 'report') {
    return {
      kind: 'report', profileId, json,
      ...(outputDir !== undefined ? { outputDir } : {}),
      ...(reportId !== undefined ? { reportId } : {}),
      ...(windowUtc !== undefined ? { windowUtc } : {}),
      ...(ndmoClassification !== undefined ? { ndmoClassification } : {}),
      ...(retentionDays !== undefined ? { retentionDays } : {}),
    };
  }
  if (cmd === 'audit-verify') {
    const packDir = positionals[0];
    if (!packDir) return makeErr('ERR_MISSING_DIR', 'Usage: j-airlock audit-verify <dir> [--json]', json);
    return { kind: 'audit-verify', packDir, json };
  }
  if (cmd === 'export-siem') {
    return { kind: 'export-siem', dialect, json, ...(outputDir !== undefined ? { outputDir } : {}) };
  }
  return {
    kind: 'replay', json,
    ...(inputPath !== undefined ? { inputPath } : {}),
    ...(memoryLimit !== undefined ? { memoryLimit } : {}),
  };
}

export function parseCliArgv(argv: readonly string[]): ParsedCliCommand {
  if (argv.length === 0) return { kind: 'help' };
  const first = argv[0] ?? '';
  if (first === '-h' || first === '--help' || first === 'help') return { kind: 'help' };
  if (first === '-v' || first === '--version' || first === 'version') return { kind: 'version' };
  if (first === '--' || argv.includes('--')) {
    if (first === 'proxy') return parseProxyArgs(argv.slice(1));
    if (first === '--' || first.startsWith('-')) return parseProxyArgs(argv);
  }
  const rest = argv.slice(1);
  if (first === 'proxy') return parseProxyArgs(rest);
  if (first === 'demo' || first === 'ui') return parseDemoOrUiArgs(first, rest);
  if (first === 'rewind') return parseRewindArgs(rest);
  if (first === 'doctor' || first === 'wrap-openapi' || first === 'report' || first === 'audit-verify' || first === 'export-siem' || first === 'replay') {
    return parseSimpleSubcommand(first, rest);
  }
  return makeErr('ERR_UNKNOWN_COMMAND', `Unknown command "${first}". Run "j-airlock --help" for usage.`, argv.includes('--json'));
}
