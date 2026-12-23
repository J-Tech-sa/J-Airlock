// SPDX-License-Identifier: Apache-2.0
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { wrapOpenApiToAirlockTools } from '@j-tech-sa/airlock/openapi';
import { generateSovereignProofPack, verifySovereignProofPack } from '@j-tech-sa/airlock/report';
import type { CliRunResult, ParsedCliCommand } from '../args.js';

type WrapOpenApiCmd = Extract<ParsedCliCommand, { readonly kind: 'wrap-openapi' }>;
type ReportCmd = Extract<ParsedCliCommand, { readonly kind: 'report' }>;
type AuditVerifyCmd = Extract<ParsedCliCommand, { readonly kind: 'audit-verify' }>;

function formatErr(code: string, message: string, json: boolean, exitCode: 1 | 2): CliRunResult {
  return {
    exitCode,
    stdout: '',
    stderr: json ? JSON.stringify({ ok: false, error: { code, message } }) : `${code}: ${message}`,
  };
}

export async function runWrapOpenApiCommand(cmd: WrapOpenApiCmd): Promise<CliRunResult> {
  const specAbs = path.resolve(cmd.specPath);
  let rawSpec: string;
  try {
    rawSpec = await readFile(specAbs, 'utf8');
  } catch (err) {
    return formatErr('ERR_SPEC_READ_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 2);
  }
  try {
    const wrapped = await wrapOpenApiToAirlockTools(rawSpec, { airlockProfile: cmd.profileId });
    const toolIds = wrapped.tools.map((tool) => tool.id);
    const payload = {
      ok: true,
      profileId: cmd.profileId,
      specPath: specAbs,
      wanEgressBytes: 0,
      toolCount: toolIds.length,
      toolIds,
      piiFieldCount: wrapped.piiFields.length,
      metrics: wrapped.metrics,
      compactCatalog: wrapped.compactCatalog,
    };
    if (cmd.outputDir !== undefined) {
      const outAbs = path.resolve(cmd.outputDir);
      await mkdir(outAbs, { recursive: true });
      await writeFile(path.join(outAbs, 'compact-catalog.txt'), wrapped.compactCatalog, 'utf8');
      await writeFile(path.join(outAbs, 'wrap-report.json'), `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    }
    const stdout = cmd.json
      ? JSON.stringify(payload)
      : [
          `[j-airlock wrap-openapi] tools=${toolIds.length} piiFields=${wrapped.piiFields.length} reduction=${wrapped.metrics.tokenReductionPct}%`,
          wrapped.compactCatalog,
        ].join('\n');
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_OPENAPI_WRAP_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}

export async function runReportCommand(cmd: ReportCmd): Promise<CliRunResult> {
  const outputDir = path.resolve(cmd.outputDir ?? 'j-airlock-proof-pack');
  try {
    const pack = await generateSovereignProofPack({
      outputDir,
      profileId: cmd.profileId,
      ...(cmd.reportId !== undefined ? { reportId: cmd.reportId } : {}),
      ...(cmd.windowUtc !== undefined ? { windowUtc: cmd.windowUtc } : {}),
      ...(cmd.ndmoClassification !== undefined ? { ndmoClassification: cmd.ndmoClassification } : {}),
      ...(cmd.retentionDays !== undefined ? { retentionDays: cmd.retentionDays } : {}),
    });
    const ndmoGovernance =
      cmd.ndmoClassification !== undefined || cmd.retentionDays !== undefined
        ? {
            ...(cmd.ndmoClassification !== undefined ? { classification: cmd.ndmoClassification } : {}),
            ...(cmd.retentionDays !== undefined ? { retentionDays: cmd.retentionDays } : {}),
          }
        : undefined;
    const payload = {
      ok: true,
      outputDir: pack.outputDir,
      reportId: pack.reportId,
      profileId: pack.profileId,
      keyId: pack.keyId,
      publicKeyBytes: pack.publicKeyBytes,
      signatureBytes: pack.signatureBytes,
      files: pack.files,
      wanEgressBytes: 0,
      pdplCitation: 'PDPL Art. 29',
      ...(ndmoGovernance !== undefined ? { ndmoGovernance } : {}),
    };
    const stdout = cmd.json
      ? JSON.stringify(payload)
      : `[j-airlock report] reportId=${pack.reportId} profile=${pack.profileId} files=${pack.files.length} out=${pack.outputDir}`;
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return formatErr('ERR_REPORT_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}

export async function runAuditVerifyCommand(cmd: AuditVerifyCmd): Promise<CliRunResult> {
  const packDir = path.resolve(cmd.packDir);
  try {
    const result = await verifySovereignProofPack(packDir);
    const payload = {
      ok: result.ok,
      exitCode: result.exitCode,
      packDir: result.packDir,
      entriesVerified: result.entriesVerified,
      gateReceiptsVerified: result.gateReceiptsVerified,
      piiFindings: result.piiFindings,
      issues: result.issues,
      pdplCitation: 'PDPL Art. 29',
    };
    const stdout = cmd.json
      ? JSON.stringify(payload)
      : `[j-airlock audit-verify] ok=${String(result.ok)} exitCode=${result.exitCode} entries=${result.entriesVerified} piiFindings=${result.piiFindings}`;
    const stderr = result.ok
      ? ''
      : cmd.json
        ? ''
        : result.issues.map((issue) => `${issue.code}: ${issue.message}`).join('\n');
    return { exitCode: result.exitCode, stdout, stderr };
  } catch (err) {
    return formatErr('ERR_AUDIT_VERIFY_FAILED', err instanceof Error ? err.message : String(err), cmd.json, 1);
  }
}
