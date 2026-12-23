// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { chmod, copyFile, mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  computeVerdictReceiptSha256,
  type DecisionEvaluationResult,
  type QuestionDecisionResult,
} from '@j-tech-sa/decision';
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  evaluateDecisionGate,
  type AuditAnchorManifest,
  type RiskGateDecision,
} from '@j-tech-sa/decision-taac';
import { createRegistry, defineTool, z } from '@j-tech-sa/taac';
import {
  createJFlightRecorder,
  destroy as destroyRecorder,
  exportPublicKeys,
  flush as flushRecorder,
  getAnchorManifest,
  recordEvent,
  recordGateDecision,
  type JFlightRecorder,
} from '../recorder/flight-recorder.js';
import { assertZeroRawPiiInRecord } from '../recorder/telemetry-sink.js';
import { createZeroPiiPipeline, type ZeroPiiPipeline } from '../recorder/zero-pii-pipeline.js';
import type { NdmoDataClassification } from '../schema/index.js';
import { verifySovereignProofPack, type AuditVerifyResult, type GateReceiptBundleEntry } from './audit-verify.js';
import { mergeNdmoOcsfAttrs, resolveNdmoProofPackMetadata } from './ndmo-proof-pack.js';
import { stageProofPackAssets } from './proof-pack-css.js';
import {
  renderProofPackHtml,
  renderProofPackSummaryMarkdown,
  type ProofPackEvidenceRow,
  type ProofPackRenderInput,
} from './proof-pack-html.js';
import { codeSeg, textSeg, type ProofPackRichText } from './proof-pack-segments.js';

z.config({ jitless: true });

export interface ProofPackEvidenceInput {
  readonly id: string;
  readonly tab: 'custody' | 'policy' | 'rewind';
  readonly domain: 'travel' | 'zatca' | 'custody';
  readonly tone: 'ok' | 'warn' | 'crit';
  readonly statusEn: string;
  readonly statusAr: string;
  readonly outcomeEn: ProofPackRichText;
  readonly outcomeAr: ProofPackRichText;
  readonly metricEn: ProofPackRichText;
  readonly metricAr: ProofPackRichText;
}

export interface GenerateSovereignProofPackOptions {
  readonly outputDir: string;
  readonly profileId?: 'saudi-sme' | 'gcc-enterprise' | 'strict-airgap' | undefined;
  readonly reportId?: string | undefined;
  readonly windowUtc?: string | undefined;
  readonly siemCoverage?: string | undefined;
  readonly totalChecks?: number | undefined;
  readonly verifiedCount?: number | undefined;
  readonly stepUpCount?: number | undefined;
  readonly blockedCount?: number | undefined;
  readonly rows?: readonly ProofPackEvidenceInput[] | undefined;
  readonly ocsfSample?: Readonly<Record<string, unknown>> | undefined;
  readonly gateDecisions?: readonly GateReceiptBundleEntry[] | undefined;
  readonly recorder?: JFlightRecorder | undefined;
  readonly mlDsa65Seed?: Uint8Array | undefined;
  readonly ndmoClassification?: NdmoDataClassification | undefined; readonly retentionDays?: number | undefined;
}

export interface SovereignProofPackResult {
  readonly outputDir: string;
  readonly reportId: string;
  readonly profileId: string;
  readonly anchorManifest: AuditAnchorManifest;
  readonly keyId: string;
  readonly publicKeyBytes: 1952;
  readonly signatureBytes: 3309;
  readonly files: readonly string[];
}

function buildDefaultEvidenceRows(): readonly ProofPackEvidenceInput[] {
  return [
    { id: '#CST-101', tab: 'custody', domain: 'custody', tone: 'ok', statusEn: 'Verified', statusAr: 'تم التحقق', outcomeEn: [textSeg('Egress locked · '), codeSeg('ERR_AIRLOCK_EGRESS_DISABLED')], outcomeAr: [textSeg('قفل الخروج · '), codeSeg('ERR_AIRLOCK_EGRESS_DISABLED')], metricEn: [codeSeg('0.0\u00A0B'), textSeg(' · '), codeSeg('08:05Z')], metricAr: [codeSeg('0.0\u00A0B'), textSeg(' · '), codeSeg('08:05Z')] },
    { id: '#CST-102', tab: 'custody', domain: 'custody', tone: 'ok', statusEn: 'Verified', statusAr: 'تم التحقق', outcomeEn: [textSeg('7-surface mask · '), codeSeg('1099000000')], outcomeAr: [textSeg('قناع 7 أسطح · '), codeSeg('1099000000')], metricEn: [codeSeg('0'), textSeg(' PII · '), codeSeg('11:20Z')], metricAr: [codeSeg('0'), textSeg(' خام · '), codeSeg('11:20Z')] },
    { id: '#CST-103', tab: 'custody', domain: 'custody', tone: 'ok', statusEn: 'Verified', statusAr: 'تم التحقق', outcomeEn: [textSeg('Custody root · '), codeSeg('Ed25519 + ML-DSA-65')], outcomeAr: [textSeg('ختم الحفظ · '), codeSeg('Ed25519 + ML-DSA-65')], metricEn: [codeSeg('28/28'), textSeg(' · '), codeSeg('17:28Z')], metricAr: [codeSeg('28/28'), textSeg(' · '), codeSeg('17:28Z')] },
    { id: '#POL-204', tab: 'policy', domain: 'travel', tone: 'warn', statusEn: 'Step-Up', statusAr: 'تصعيد', outcomeEn: [textSeg('Cap '), codeSeg('>2,500'), textSeg(' · '), codeSeg('+966550000001')], outcomeAr: [textSeg('سقف '), codeSeg('>2,500'), textSeg(' · '), codeSeg('+966550000001')], metricEn: [codeSeg('3,200\u00A0SAR'), textSeg(' · '), codeSeg('14:42Z')], metricAr: [codeSeg('3,200\u00A0SAR'), textSeg(' · '), codeSeg('14:42Z')] },
    { id: '#INV-511', tab: 'policy', domain: 'zatca', tone: 'crit', statusEn: 'Blocked', statusAr: 'محظور', outcomeEn: [textSeg('VAT block · TIN '), codeSeg('300000000000003')], outcomeAr: [textSeg('حظر ضريبي · '), codeSeg('300000000000003')], metricEn: [codeSeg('4,100\u00A0SAR'), textSeg(' · '), codeSeg('15:10Z')], metricAr: [codeSeg('4,100\u00A0SAR'), textSeg(' · '), codeSeg('15:10Z')] },
    { id: '#PDPL-409', tab: 'policy', domain: 'zatca', tone: 'crit', statusEn: 'Blocked', statusAr: 'محظور', outcomeEn: [textSeg('Art. 29 · '), codeSeg('SA0000000000000000000001')], outcomeAr: [textSeg('مادة 29 · '), codeSeg('SA0000000000000000000001')], metricEn: [codeSeg('0.0\u00A0B'), textSeg(' · '), codeSeg('16:04Z')], metricAr: [codeSeg('0.0\u00A0B'), textSeg(' · '), codeSeg('16:04Z')] },
    { id: '#REW-198', tab: 'rewind', domain: 'travel', tone: 'warn', statusEn: 'Recovered', statusAr: 'تعافي', outcomeEn: [textSeg('Undo resumed · '), codeSeg('--resume tx_rew_198')], outcomeAr: [textSeg('استئناف التراجع · '), codeSeg('--resume tx_rew_198')], metricEn: [codeSeg('2,950\u00A0SAR'), textSeg(' · '), codeSeg('14:55Z')], metricAr: [codeSeg('2,950\u00A0SAR'), textSeg(' · '), codeSeg('14:55Z')] },
    { id: '#REW-882', tab: 'rewind', domain: 'travel', tone: 'warn', statusEn: 'Guarded', statusAr: 'محمي', outcomeEn: [textSeg('Concurrent drift '), codeSeg('1,450->1,680'), textSeg(' ('), codeSeg('409'), textSeg(')')], outcomeAr: [textSeg('انحراف متزامن '), codeSeg('1,450->1,680'), textSeg(' ('), codeSeg('409'), textSeg(')')], metricEn: [codeSeg('1,680\u00A0SAR'), textSeg(' · '), codeSeg('13:18Z')], metricAr: [codeSeg('1,680\u00A0SAR'), textSeg(' · '), codeSeg('13:18Z')] },
  ];
}

function scrubRichText(value: ProofPackRichText, field: string, pipeline: ZeroPiiPipeline): ProofPackRichText {
  if (typeof value === 'string') return pipeline.scrubText(value, field);
  return value.map((seg) => ('code' in seg ? codeSeg(pipeline.scrubText(seg.code, field)) : textSeg(pipeline.scrubText(seg.text, field))));
}

function scrubRows(rows: readonly ProofPackEvidenceInput[], pipeline: ZeroPiiPipeline): ProofPackEvidenceRow[] {
  return rows.map((r) => ({
    id: pipeline.scrubText(r.id, 'row.id'), tab: r.tab, domain: r.domain, tone: r.tone,
    statusEn: pipeline.scrubText(r.statusEn, 'row.statusEn'), statusAr: pipeline.scrubText(r.statusAr, 'row.statusAr'),
    outcomeEn: scrubRichText(r.outcomeEn, 'row.outcomeEn', pipeline), outcomeAr: scrubRichText(r.outcomeAr, 'row.outcomeAr', pipeline),
    metricEn: scrubRichText(r.metricEn, 'row.metricEn', pipeline), metricAr: scrubRichText(r.metricAr, 'row.metricAr', pipeline),
  }));
}

function buildBaselineGateDecision(profileId: string, timestampIso: string): GateReceiptBundleEntry {
  const reqHash = createHash('sha256').update(`airlock:${profileId}:${timestampIso}`).digest('hex');
  const qRes: QuestionDecisionResult = {
    questionId: 'policy_violation', questionType: 'noul', status: 'DECIDED', topOption: 'yes', confidence: 0.99,
    probabilities: { yes: 0.99, no: 0.01 }, rawProbabilities: { yes: 0.99, no: 0.01 }, debiasedLogits: { yes: 4.5, no: -4.5 },
    temperatureUsed: 1.0, conformalSet: ['yes'], isSingleton: true, conformalApplied: true, abstained: false,
    resolutionPath: 'layer0_deterministic', deterministicRuleId: 'gcc-zatca-egress-deny', deterministicRuleMode: 'hard_deny',
    deterministicReason: 'Blocked unmasked VAT/PDPL external transfer under Article 29', schemaHash: reqHash,
  };
  const answers = { policy_violation: qRes };
  const ood = { checked: true, abstained: false, distance: 0.12, thresholdTau: 2.5, gamma: 1.0, languageUsed: 'en' as const };
  const receiptSha256 = computeVerdictReceiptSha256({ requestContextSha256: reqHash, answers, status: 'DECIDED', abstained: false, ood, timestampIso });
  const verdict: DecisionEvaluationResult = {
    status: 'DECIDED', abstained: false, escalationReason: null, language: 'en', answers, ood,
    receipt: {
      receiptVersion: 1, modelId: 'j-airlock-deterministic-gate', language: 'en', outputTokens: 0, wanEgressBytes: 0,
      promptTokens: 0, latencyMs: 0.1, questionHashes: { policy_violation: reqHash }, priorCacheHits: 0, priorCacheMisses: 0,
      executionPath: 'layer0_deterministic', requestContextSha256: reqHash, timestampIso, receiptSha256,
    },
  };
  const gateDecision: RiskGateDecision = evaluateDecisionGate(verdict, { allowUncalibrated: false });
  return { questionId: 'policy_violation', domain: 'zatca', verdict, gateDecision };
}

async function populateAuditTrail(
  recorder: JFlightRecorder,
  ownsRecorder: boolean,
  auditJsonlPath: string,
  profileId: string,
  generatedAtIso: string,
  gateDecisions: readonly GateReceiptBundleEntry[],
): Promise<AuditAnchorManifest> {
  if (ownsRecorder) {
    await recordEvent(recorder, {
      timestampIso: generatedAtIso, questionId: 'egress_lock_status', modelTopOption: 'locked_0b_wan',
      humanSelectedOption: 'locked_0b_wan', language: 'en', domain: 'custody',
      contextSnippet: `Door 1 egress locked at 0.0 B WAN for profile ${profileId}`, eventKind: 'human_confirmed',
    });
    await recordEvent(recorder, {
      timestampIso: generatedAtIso, questionId: 'pdpl_zero_pii_sweep', modelTopOption: 'clean_7_surfaces',
      humanSelectedOption: 'clean_7_surfaces', language: 'en', domain: 'custody',
      contextSnippet: 'Verified 7 output surfaces with masked handle 1099000001 and TIN 300000000000003', eventKind: 'human_confirmed',
    });
    for (const gd of gateDecisions) {
      await recordGateDecision(recorder, {
        verdict: gd.verdict, gateDecision: gd.gateDecision, questionId: gd.questionId, domain: gd.domain,
        contextSnippet: `Gate ${gd.gateDecision.action} (${gd.gateDecision.reasonCode})`,
        timestampIso: gd.verdict.receipt.timestampIso ?? generatedAtIso,
      });
    }
    await flushRecorder(recorder);
  } else {
    await flushRecorder(recorder);
    if (path.resolve(recorder.filePath) !== auditJsonlPath) {
      await copyFile(recorder.filePath, auditJsonlPath);
      await chmod(auditJsonlPath, 0o600);
    }
  }
  const anchorManifest = getAnchorManifest(recorder);
  if (!anchorManifest) throw new Error('ERR_PROOF_PACK_NO_ANCHOR: FlightRecorder has zero signed audit envelopes');
  return anchorManifest;
}

async function writePackBundle(
  outputDir: string,
  jflightDir: string,
  keysDir: string,
  auditJsonlPath: string,
  renderInput: ProofPackRenderInput,
  scrubbedOcsf: Readonly<Record<string, unknown>>,
  gateDecisions: readonly GateReceiptBundleEntry[],
  edPem: string,
  mlPubB64: string,
  keyId: string,
): Promise<readonly string[]> {
  const enHtml = renderProofPackHtml('en', renderInput);
  const arHtml = renderProofPackHtml('ar', renderInput);
  const summaryMd = renderProofPackSummaryMarkdown(renderInput);
  const summaryJsonObj = {
    schemaVersion: 'airlock-proof-pack-v1',
    reportId: renderInput.reportId,
    generatedAtIso: renderInput.generatedAtIso,
    profileId: renderInput.profileId,
    windowUtc: renderInput.windowUtc,
    wanEgressBytes: 0,
    rawPiiFindings: 0,
    custodyAlgorithms: ['Ed25519', 'ML-DSA-65'],
    keyId,
    publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES,
    signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
    siemCoverage: renderInput.siemCoverage,
    counts: { total: renderInput.totalChecks, verified: renderInput.verifiedCount, stepUp: renderInput.stepUpCount, blocked: renderInput.blockedCount },
    anchorManifest: renderInput.anchorManifest,
    ocsfSample: scrubbedOcsf,
    records: renderInput.rows,
    ...(renderInput.ndmoGovernance !== undefined ? { ndmoGovernance: renderInput.ndmoGovernance } : {}),
  };
  assertZeroRawPiiInRecord(summaryJsonObj, { includeCorporateTin: true }, 'summary.json');
  assertZeroRawPiiInRecord(gateDecisions, { includeCorporateTin: true }, 'gate-receipts.json');

  const paths = {
    anchor: path.join(jflightDir, 'anchor-manifest.json'),
    receipts: path.join(jflightDir, 'gate-receipts.json'),
    edPub: path.join(keysDir, 'ed25519.pub.pem'),
    mlPub: path.join(keysDir, 'ml-dsa-65.pub.b64'),
    summaryJson: path.join(outputDir, 'summary.json'),
    summaryMd: path.join(outputDir, 'summary.md'),
    enHtml: path.join(outputDir, 'proof-pack.en.html'),
    arHtml: path.join(outputDir, 'proof-pack.ar.html'),
  };
  const staged = await stageProofPackAssets(outputDir);
  await Promise.all([
    writeFile(paths.anchor, `${JSON.stringify(renderInput.anchorManifest, null, 2)}\n`, 'utf8'),
    writeFile(paths.receipts, `${JSON.stringify({ schemaVersion: 1, generatedAtIso: renderInput.generatedAtIso, profileId: renderInput.profileId, receipts: gateDecisions }, null, 2)}\n`, 'utf8'),
    writeFile(paths.edPub, edPem, 'utf8'),
    writeFile(paths.mlPub, `${mlPubB64}\n`, 'utf8'),
    writeFile(paths.summaryJson, `${JSON.stringify(summaryJsonObj, null, 2)}\n`, 'utf8'),
    writeFile(paths.summaryMd, summaryMd, 'utf8'),
    writeFile(paths.enHtml, enHtml, 'utf8'),
    writeFile(paths.arHtml, arHtml, 'utf8'),
  ]);
  return [auditJsonlPath, ...Object.values(paths), ...staged.stagedFiles];
}

export async function generateSovereignProofPack(
  options: GenerateSovereignProofPackOptions,
): Promise<SovereignProofPackResult> {
  const outputDir = path.resolve(options.outputDir);
  const profileId = options.profileId ?? 'saudi-sme';
  const generatedAtIso = new Date().toISOString();
  const reportId = options.reportId ?? `PROOF-${generatedAtIso.slice(0, 10)}`;
  const windowUtc = options.windowUtc ?? `${generatedAtIso.slice(0, 10)} 08:00–17:30 UTC`;
  const jflightDir = path.join(outputDir, '.jflight');
  const keysDir = path.join(jflightDir, 'keys');
  await mkdir(jflightDir, { recursive: true, mode: 0o700 });
  await chmod(jflightDir, 0o700);
  await mkdir(keysDir, { recursive: true, mode: 0o700 });
  await chmod(keysDir, 0o700);

  const auditJsonlPath = path.join(jflightDir, 'audit.jsonl');
  const ownsRecorder = options.recorder === undefined;
  const recorder =
    options.recorder ??
    (await createJFlightRecorder({ filePath: auditJsonlPath, ...(options.mlDsa65Seed !== undefined ? { mlDsa65Seed: options.mlDsa65Seed } : {}) }));
  const gateDecisions = options.gateDecisions && options.gateDecisions.length > 0 ? options.gateDecisions : [buildBaselineGateDecision(profileId, generatedAtIso)];

  try {
    const anchorManifest = await populateAuditTrail(recorder, ownsRecorder, auditJsonlPath, profileId, generatedAtIso, gateDecisions);
    const pubKeys = exportPublicKeys(recorder);
    const pipeline = createZeroPiiPipeline({ vault: recorder.pipeline.vault, includeCorporateTin: true });
    const cleanRows = scrubRows(options.rows ?? buildDefaultEvidenceRows(), pipeline);
    const defaultOcsf = {
      schema_profile: 'ocsf-agent-v1', logsource_product: 'j-airlock', logsource_category: 'egress_airlock', class_uid: 6003,
      event_uid: `evt_${reportId.toLowerCase()}`, time_utc: generatedAtIso, airlock_door: 'door1_egress', airlock_profile: profileId,
      actor_role: 'team', actor_role_rank: 30, tool_id: 'zatca_invoice_export',
      tool_arguments_scrubbed: JSON.stringify({ tin_ref: '300000000000003', masked_ref: '1099000001', amount_sar_halalas: 410000 }),
      amount_sar_halalas: 410000, wan_egress_bytes: 0, pii_raw_blocked_count: 1, error_code: 'ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED',
      unmapped_attrs: { zatca_vat_preserve_requested: 'true', flight_sig_alg: 'ed25519+ml-dsa-65', flight_integrity_status: 'verified' },
    };
    const ndmoGovernance = resolveNdmoProofPackMetadata(options.ndmoClassification, options.retentionDays);
    const scrubbedOcsf = pipeline.scrubRecord(mergeNdmoOcsfAttrs(options.ocsfSample ?? defaultOcsf, ndmoGovernance), 'ocsfSample');
    const verifiedCount = options.verifiedCount ?? 24;
    const stepUpCount = options.stepUpCount ?? 3;
    const blockedCount = options.blockedCount ?? 1;
    const renderInput: ProofPackRenderInput = {
      reportId, profileId, windowUtc, generatedAtIso, siemCoverage: options.siemCoverage ?? '6/6',
      totalChecks: options.totalChecks ?? verifiedCount + stepUpCount + blockedCount,
      verifiedCount, stepUpCount, blockedCount,
      publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES, signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
      anchorManifest, ocsfSampleJson: JSON.stringify(scrubbedOcsf, null, 2), rows: cleanRows,
      ...(ndmoGovernance !== undefined ? { ndmoGovernance } : {}),
    };
    const files = await writePackBundle(
      outputDir, jflightDir, keysDir, auditJsonlPath, renderInput, scrubbedOcsf,
      gateDecisions, pubKeys.ed25519PublicKeyPem, pubKeys.mlDsa65PublicKeyBase64, pubKeys.keyId,
    );
    return {
      outputDir, reportId, profileId, anchorManifest, keyId: pubKeys.keyId,
      publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES, signatureBytes: ML_DSA_65_SIGNATURE_BYTES, files,
    };
  } finally {
    if (ownsRecorder) destroyRecorder(recorder);
  }
}

export function createProofPackReportTool() {
  const inputSchema = z.object({
    outputDir: z.string().min(1),
    profileId: z.enum(['saudi-sme', 'gcc-enterprise', 'strict-airgap']).optional(),
    reportId: z.string().min(1).optional(),
    windowUtc: z.string().min(1).optional(),
  });
  const outputSchema = z.object({
    outputDir: z.string(), reportId: z.string(), profileId: z.string(), keyId: z.string(),
    publicKeyBytes: z.number(), signatureBytes: z.number(), fileCount: z.number(), tipEntrySha256: z.string(),
  });
  type ReportPorts = { generatePack?: typeof generateSovereignProofPack; removePackDir?: (dir: string) => Promise<void> };
  return defineTool<z.infer<typeof inputSchema>, z.infer<typeof outputSchema>, ReportPorts, 'j-airlock.report'>({
    id: 'j-airlock.report', version: '1.0.0',
    summary: 'Generate a bilingual Sovereign Proof Pack and hybrid PQ audit ledger (j-airlock report)',
    summaryAr: 'إنشاء حزمة الإثبات السيادي ثنائية اللغة وسجل التدقيق الهجين',
    tags: ['j-airlock', 'report', 'proof-pack', 'ml-dsa-65', 'pdpl-art-29'], mutates: true,
    policy: { minRole: 'user', plane: 'plane-3', reversibility: 'reversible', requireDryRunBeforeExecute: true, riskLevel: 'low', auditClassification: 'proof_pack_generation' },
    input: inputSchema, output: outputSchema,
    async dryRun(input, ctx) {
      const target = path.resolve(input.outputDir);
      return {
        canExecute: true, preconditionStateHash: await ctx.computeStateHash({ target }),
        summary: `Stage Sovereign Proof Pack assets and .jflight custody bundle into ${target}`,
        riskLevel: 'low', reversible: true, reversibility: 'reversible', affectedRecords: 1,
        blastRadius: { scope: 'single_record', estimatedImpactCount: 1, criticality: 'low' },
      };
    },
    async execute(input, ctx) {
      const res = await (ctx.ports?.generatePack ?? generateSovereignProofPack)({
        outputDir: input.outputDir, ...(input.profileId !== undefined ? { profileId: input.profileId } : {}),
        ...(input.reportId !== undefined ? { reportId: input.reportId } : {}), ...(input.windowUtc !== undefined ? { windowUtc: input.windowUtc } : {}),
      });
      return {
        data: {
          outputDir: res.outputDir, reportId: res.reportId, profileId: res.profileId, keyId: res.keyId,
          publicKeyBytes: res.publicKeyBytes, signatureBytes: res.signatureBytes, fileCount: res.files.length, tipEntrySha256: res.anchorManifest.tipEntrySha256,
        },
        undoPayload: { outputDir: res.outputDir },
      };
    },
    async undo(undoPayload: { readonly outputDir: string }, ctx) {
      if (ctx.ports?.removePackDir) { await ctx.ports.removePackDir(undoPayload.outputDir); return; }
      await rm(undoPayload.outputDir, { recursive: true, force: true });
    },
    goldenTests: [{
      name: 'generates-and-undoes-proof-pack-contract', verifyUndo: true,
      mockPorts: () => {
        let state = 'clean';
        return {
          computeStateHash: async () => state,
          generatePack: async (opts) => {
            state = 'written';
            return {
              outputDir: opts.outputDir, reportId: opts.reportId ?? 'PROOF-TEST', profileId: opts.profileId ?? 'saudi-sme',
              keyId: 'airlock-pq-boot', publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES, signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
              anchorManifest: { schemaVersion: 1, chainId: 'boot-chain', startSeq: 1, endSeq: 3, genesisHash: '0'.repeat(64), tipEntrySha256: 'a'.repeat(64), tipKeyId: 'airlock-pq-boot', tipSigAlg: 'ed25519+ml-dsa-65', generatedAtIso: '2026-12-18T00:00:00.000Z' },
              files: [path.join(opts.outputDir, 'summary.json')],
            };
          },
          removePackDir: async () => { state = 'clean'; },
        };
      },
      input: { outputDir: '/tmp/boot-proof-pack', profileId: 'saudi-sme' },
      expectOutput: (out) => out.publicKeyBytes === 1952 && out.signatureBytes === 3309 && out.fileCount >= 1,
    }],
  });
}

export function createAuditVerifyTool() {
  const inputSchema = z.object({ packDir: z.string().min(1) });
  const outputSchema = z.object({
    ok: z.boolean(), exitCode: z.union([z.literal(0), z.literal(1), z.literal(2)]), packDir: z.string(),
    entriesVerified: z.number(), gateReceiptsVerified: z.number(), piiFindings: z.number(),
    issues: z.array(z.object({ code: z.string(), message: z.string(), target: z.string().optional() })),
  });
  type VerifyPorts = { verifyPack?: (packDir: string) => Promise<AuditVerifyResult> };
  return defineTool<z.infer<typeof inputSchema>, z.infer<typeof outputSchema>, VerifyPorts, 'j-airlock.audit-verify'>({
    id: 'j-airlock.audit-verify', version: '1.0.0',
    summary: 'Verify Sovereign Proof Pack ML-DSA-65 signatures, receipts, and zero-PII invariants (j-airlock audit-verify)',
    summaryAr: 'التحقق من تواقيع ML-DSA-65 وسلامة البيانات الشخصية في حزمة الإثبات السيادي',
    tags: ['j-airlock', 'audit-verify', 'ml-dsa-65', 'pdpl-art-29'], mutates: false,
    policy: { minRole: 'auditor', plane: 'plane-3', riskLevel: 'low', auditClassification: 'proof_pack_verification' },
    input: inputSchema, output: outputSchema,
    async execute(input, ctx) {
      const res = await (ctx.ports?.verifyPack ?? verifySovereignProofPack)(input.packDir);
      return { data: { ...res, issues: res.issues.map((i) => ({ code: i.code, message: i.message, ...(i.target !== undefined ? { target: i.target } : {}) })) } };
    },
    goldenTests: [{
      name: 'verifies-audit-pack-contract-as-auditor',
      mockPorts: () => ({ verifyPack: async (packDir) => ({ ok: true, exitCode: 0, packDir, entriesVerified: 3, gateReceiptsVerified: 1, piiFindings: 0, issues: [] }) }),
      input: { packDir: '/tmp/boot-proof-pack' },
      expectOutput: (out) => out.ok && out.exitCode === 0 && out.piiFindings === 0,
    }],
  });
}

export function createProofPackToolRegistry() {
  return createRegistry({ tools: [createProofPackReportTool(), createAuditVerifyTool()], requireExplicitReversibility: true });
}
