// SPDX-License-Identifier: Apache-2.0
import { CLI_VERSION, formatCliHelp, parseCliArgv, type CliDeps, type CliRunResult } from './args.js';
import { runDemoCommand, runDoctorCommand } from './commands/demo-doctor.js';
import { runAuditVerifyCommand, runReportCommand, runWrapOpenApiCommand } from './commands/openapi-report.js';
import { runProxyCommand } from './commands/proxy-stdio.js';
import { runRewindCliCommand, runUiCommand } from './commands/rewind-ui.js';
import { runExportSiemCommand, runReplayCommand } from './commands/siem-replay.js';

export async function runAirlockCli(argv: readonly string[], deps: CliDeps = {}): Promise<CliRunResult> {
  const parsed = parseCliArgv(argv);
  switch (parsed.kind) {
    case 'help':
      return { exitCode: 0, stdout: formatCliHelp(), stderr: '' };
    case 'version':
      return { exitCode: 0, stdout: CLI_VERSION, stderr: '' };
    case 'error': {
      const stderr = parsed.json
        ? JSON.stringify({ ok: false, error: { code: parsed.code, message: parsed.message } })
        : `${parsed.code}: ${parsed.message}`;
      return { exitCode: parsed.exitCode, stdout: '', stderr };
    }
    case 'demo':
      return await runDemoCommand(parsed, deps);
    case 'doctor':
      return await runDoctorCommand(parsed);
    case 'wrap-openapi':
      return await runWrapOpenApiCommand(parsed);
    case 'report':
      return await runReportCommand(parsed);
    case 'audit-verify':
      return await runAuditVerifyCommand(parsed);
    case 'export-siem':
      return await runExportSiemCommand(parsed);
    case 'replay':
      return await runReplayCommand(parsed, deps);
    case 'rewind':
      return await runRewindCliCommand(parsed);
    case 'ui':
      return await runUiCommand(parsed, deps);
    case 'proxy':
      return await runProxyCommand(parsed, deps);
  }
}
