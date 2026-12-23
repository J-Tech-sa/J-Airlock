// SPDX-License-Identifier: Apache-2.0
import type { DuckDbNodeApiModuleLike } from '@j-tech-sa/sigma/duckdb';
import type { AirlockProfileId, NdmoDataClassification, Role } from '@j-tech-sa/airlock/schema';

export const CLI_VERSION = '1.1.0';

export interface CliRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface CliServerHandle {
  readonly url: string;
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

export interface CliDeps {
  readonly duckdbModuleLoader?: (() => Promise<DuckDbNodeApiModuleLike>) | undefined;
  readonly abortSignal?: AbortSignal | undefined;
  readonly onServerReady?: ((handle: CliServerHandle) => Promise<void> | void) | undefined;
  readonly env?: Record<string, string | undefined> | undefined;
}

export interface ParsedErrorCommand {
  readonly kind: 'error';
  readonly exitCode: 1 | 2;
  readonly code: string;
  readonly message: string;
  readonly json: boolean;
}

export type ParsedCliCommand =
  | { readonly kind: 'help' }
  | { readonly kind: 'version' }
  | ParsedErrorCommand
  | {
      readonly kind: 'demo';
      readonly json: boolean;
      readonly ui: boolean;
      readonly profileId: AirlockProfileId;
      readonly outputDir?: string | undefined;
      readonly host: string;
      readonly port: number;
    }
  | {
      readonly kind: 'doctor';
      readonly json: boolean;
      readonly strict: boolean;
      readonly host: string;
    }
  | {
      readonly kind: 'wrap-openapi';
      readonly specPath: string;
      readonly outputDir?: string | undefined;
      readonly profileId: AirlockProfileId;
      readonly json: boolean;
    }
  | {
      readonly kind: 'report';
      readonly outputDir?: string | undefined;
      readonly profileId: AirlockProfileId;
      readonly reportId?: string | undefined;
      readonly windowUtc?: string | undefined;
      readonly ndmoClassification?: NdmoDataClassification | undefined;
      readonly retentionDays?: number | undefined;
      readonly json: boolean;
    }
  | {
      readonly kind: 'audit-verify';
      readonly packDir: string;
      readonly json: boolean;
    }
  | {
      readonly kind: 'export-siem';
      readonly dialect: string;
      readonly outputDir?: string | undefined;
      readonly json: boolean;
    }
  | {
      readonly kind: 'replay';
      readonly inputPath?: string | undefined;
      readonly memoryLimit?: string | undefined;
      readonly json: boolean;
    }
  | {
      readonly kind: 'rewind';
      readonly rawArgs: readonly string[];
      readonly dbPath?: string | undefined;
      readonly role: Role;
      readonly tenantId: string;
      readonly json: boolean;
    }
  | {
      readonly kind: 'ui';
      readonly host: string;
      readonly port: number;
      readonly dbPath?: string | undefined;
      readonly flightDir?: string | undefined;
      readonly profileId: AirlockProfileId;
      readonly lang: 'en' | 'ar';
      readonly theme: 'dark' | 'light';
      readonly json: boolean;
    }
  | {
      readonly kind: 'proxy';
      readonly profileId: AirlockProfileId;
      readonly dbPath?: string | undefined;
      readonly flightDir?: string | undefined;
      readonly envPassthrough: readonly string[];
      readonly mcpCommand: string;
      readonly mcpArgs: readonly string[];
    };

export function formatCliHelp(): string {
  return [
    `J-Airlock CLI v${CLI_VERSION} (Apache-2.0, 0.0 B WAN default, PDPL Art. 29 / NCA ECC-2:2024 / ZATCA Tags 1..9)`,
    '',
    'Usage:',
    '  j-airlock <command> [options]',
    '  j-airlock [--profile <id>] [--db <path>] [--flight <dir>] -- <mcp-cmd> [args...]',
    '',
    'Commands:',
    '  demo         [--json] [--ui] [--profile <id>] [--out <dir>] [--host <h>] [--port <n>]',
    '  doctor       [--json] [--strict] [--host <h>]',
    '  wrap-openapi <spec> [--out <dir>] [--profile <id>] [--json]',
    '  report       [--out <dir>] [--profile <id>] [--report-id <id>] [--window <utc>] [--ndmo-classification <tier>] [--retention-days <days>] [--json]',
    '  audit-verify <dir> [--json]',
    '  export-siem  [--dialect <id|all>] [--out <dir>] [--json]',
    '  replay       [--input <jsonl>] [--memory-limit <lim>] [--json]',
    '  rewind       [--resume [<txId>]] [<txId>] [--db <path>] [--role <role>] [--tenant <id>] [--summary-json <p>] [--jflight-jsonl <p>] [--json]',
    '  ui           [--host 127.0.0.1] [--port <n>] [--db <path>] [--flight <dir>] [--profile <id>] [--lang en|ar] [--theme dark|light]',
    '  proxy        [--profile <id>] [--db <path>] [--flight <dir>] [--env-passthrough <list>] -- <mcp-cmd> [args...]',
    '',
    'Global options:',
    '  -h, --help      Show this help message',
    '  -v, --version   Show CLI version',
  ].join('\n');
}
