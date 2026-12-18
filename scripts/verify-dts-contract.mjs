#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import ts from 'typescript';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'airlock');
const DIST_DIR = path.join(PKG_DIR, 'dist');
const SNAPSHOT_PATH = path.join(PKG_DIR, 'api-snapshot.json');
const CHECK_MODE = process.argv.includes('--check');

const FROZEN_SUBPATH_EXPORTS = {
  schema: [
    'CANONICAL_EXTERNAL_RUNTIME_IDS', 'CanonicalExternalRuntimeId', 'normalizeExternalRuntimeId',
    'AirlockProfileId', 'AirlockDoorKind', 'BoundaryContext', 'PrivacyScrubMode', 'WireAliasFormat',
    'PrivacyScrubOptions', 'PrivacyScrubResult', 'PiiSpanDetection', 'OutboundPrivacyPort',
    'ExternalToggleSnapshot', 'ExternalToggleStateUpdate', 'BudgetCaps', 'BreakerState',
    'ExternalStreamChunk', 'AirlockReversibilityReceiptInput', 'AirlockTelemetryEventInput',
    'EgressOcsfEventInput', 'AirlockProfileIdSchema', 'AirlockDoorKindSchema', 'BudgetCapsSchema',
    'AirlockConfigSchema', 'AirlockConfig', 'ROLE_RANKS', 'Role',
    'AIRLOCK_ERROR_CODES', 'AirlockErrorCode', 'AirlockErrorOptions', 'AirlockError',
    'AirlockEgressDisabledError', 'PrcBlockReason', 'PRCExternalDeniedError',
    'ZatcaExternalDeniedError', 'SsrfBlockReason', 'ExternalSsrfDeniedError', 'BudgetLimitKind',
    'AirlockBudgetExceededError', 'LoopTripKind', 'AirlockLoopTrippedError',
    'PiiHandleCorruptedError', 'PdplUnmaskedPiiError', 'AirlockForbiddenError',
    'DryRunStateDriftError', 'NeedsUndoHandlerError', 'CompensationFailedError',
    'ProxySsrfDeniedError', 'RbacDeniedError', 'AirlockAbortedError', 'UndoResumeConflictError',
    'OCSF_AGENT_SCHEMA_PROFILE_ID', 'OCSF_AGENT_LOGSOURCE_CATEGORIES',
    'OcsfAgentLogsourceCategory', 'AirlockSigmaRulePackId', 'AirlockSigmaRuleLevel',
    'AirlockSigmaRuleEntry', 'AIRLOCK_DOOR_TO_LOGSOURCE_CATEGORY', 'OCSF_AGENT_EXTRA_COLUMNS',
    'OCSF_AGENT_UNMAPPED_FIELDS', 'OCSF_AGENT_FIELD_MAPPINGS',
    'OCSF_AGENT_KEYWORD_SEARCH_COLUMNS', 'createOcsfAgentSchemaRegistry',
    'OCSF_AGENT_SCHEMA_PROFILE', 'TierAReversibilityReceiptSchema',
    'TierBReversibilityReceiptSchema', 'NonTransactionalReceiptSchema', 'JFlightOcsfRecordSchema',
    'TierAReversibilityReceipt', 'TierBReversibilityReceipt', 'NonTransactionalReceipt',
    'JFlightOcsfRecord', 'OcsfAgentEvent',
  ],
  policy: [
    'PRC_HOST_SUFFIXES', 'METADATA_HOST_SUFFIXES', 'PrcModelPattern', 'PRC_MODEL_PATTERNS',
    'parseIpv4Uint32', 'parseIpv6Hextets', 'extractEmbeddedIpv4FromHextets', 'ipv4InCidr',
    'ipv6InPrefix', 'PrcIpv4Cidr', 'PrcIpv6Prefix', 'PRC_IPV4_CIDRS', 'PRC_IPV6_PREFIXES',
    'UNSPECIFIED_IPV4_BASE', 'LINK_LOCAL_IPV4_BASE', 'CGNAT_IPV4_BASE', 'ALIBABA_METADATA_IPV4',
    'AWS_METADATA_IPV6', 'LINK_LOCAL_IPV6', 'isPrivateOrReservedIpv4', 'isPrivateOrReservedIpv6',
    'isReservedControlPort', 'NonPrcAirlockTarget', 'assertNonPrcAirlockTarget',
    'DnsResolvedAddress', 'DnsLookupFn', 'ExternalFetchTransport', 'SafeResolvedIpOptions',
    'SafeResolvedIpResult', 'SafeExternalFetchInit', 'validateExternalUrl', 'assertSafeResolvedIp',
    'safeExternalFetch', 'PinnedAddressTarget', 'dispatchSocketPinnedHttp',
    'EXTERNAL_PROVIDER_ENV_KEYS', 'assertZatcaVatEgressPolicy', 'containsZatcaTin',
    'ScrubAirlockEnvironmentOptions', 'ScrubbedAirlockEnvironmentResult', 'scrubAirlockEnvironment',
    'DEFAULT_SAR_PER_USD', 'BudgetReserveRequest', 'BudgetReconcileActual',
    'BudgetReservationReceipt', 'BudgetLedgerSnapshot', 'SessionBudgetLedger', 'LoopToolCallInput',
    'LoopTurnInput', 'LoopOutcomeInput', 'LoopErrorInput', 'LoopBreakerOptions',
    'LoopBreakerSnapshot', 'RunawayLoopCircuitBreaker', 'AIRLOCK_PROFILE_IDS',
    'GccAirlockProfileOptions', 'GccAirlockPolicyProfile', 'parseAirlockProfileFlag',
    'validateZatcaStructuralPayload', 'createGccAirlockPolicyProfile', 'RiyadhWeekday',
    'RiyadhClockParts', 'RiyadhBusinessHoursOptions', 'getRiyadhClockParts',
    'createRiyadhBusinessHoursRule', 'AirlockSpendProfileId', 'SarSpendCapThresholds',
    'PROFILE_SAR_THRESHOLDS', 'SarSpendCapOptions', 'SarSpendPolicyInput', 'SarSpendEvaluation',
    'parseSarAmountFromInput', 'evaluateSarSpendPolicy', 'createSarSpendCapRule',
    'configureJitlessZod', 'ColdStartConformalCheckOptions', 'ColdStartConformalCheckResult',
    'AirlockRiskGateHostOptions', 'AirlockPolicyEvaluationInput', 'AirlockPolicyEvaluationResult',
    'AirlockRbacCheckResult', 'enforceAirlockRbac', 'evaluateColdStartConformalFloor',
    'AirlockRiskGateHost', 'createAirlockRiskGateHost',
  ],
  recorder: [
    'PACK_A_EGRESS_RULES', 'PACK_A_EGRESS_RULE_YAMLS', 'PACK_B_MCP_RULES',
    'PACK_B_MCP_RULE_YAMLS', 'PACK_C_OPENAPI_BIZ_RULES', 'PACK_C_OPENAPI_BIZ_RULE_YAMLS',
    'PACK_D_POLICY_GATE_RULES', 'PACK_D_POLICY_GATE_RULE_YAMLS', 'ALL_AIRLOCK_SIGMA_RULES',
    'ALL_AIRLOCK_SIGMA_RULE_YAMLS', 'getAirlockSigmaRuleByName',
    'assertNoLogsourceCategoryCollisions', 'JFlightHashablePayload', 'computeJFlightRecordSha256',
    'BuildJFlightOcsfRecordInput', 'buildJFlightOcsfRecord', 'VerifyJFlightRecordBindingResult',
    'verifyJFlightRecordBinding', 'AIRLOCK_SIEM_DIALECTS', 'AirlockSiemDialect',
    'CompiledAirlockSiemRule', 'AirlockSiemDialectSummary', 'ExportAirlockSigmaPackOptions',
    'AirlockSiemExportPack', 'exportAirlockSigmaPack', 'ExportSiemPackToolInput',
    'ExportSiemPackToolOutput', 'createExportSiemPackTool', 'computeCanonicalMatchesSha256',
    'AirlockSigmaEvaluatorOptions', 'LoadRawOcsfEventsOptions', 'AirlockBatchEvalResult',
    'AirlockSigmaEvaluator', 'createSqliteAirlockTelemetrySink', 'AssertZeroRawPiiOptions',
    'assertZeroRawPiiInRecord', 'EmittedAirlockTelemetryEvent', 'AirlockTelemetryListFilter',
    'AirlockTelemetrySink', 'InMemoryAirlockTelemetrySinkOptions', 'InMemoryAirlockTelemetrySink',
    'GenerateReplayEventsOptions', 'generateSyntheticOcsfReplayEvents', 'DuckDbReplayOptions',
    'DuckDbReplayResult', 'SqliteDuckDbParityOptions', 'SqliteDuckDbParityResult',
    'runDuckDbReplay', 'verifySqliteDuckDbParity', 'BenignPiiMatchLike',
    'isBenignIdentifierLuhnMatch', 'filterBenignIdentifierPiiMatches', 'scrubPreservingBenignIds',
    'mintCleanUuid', 'mintCleanHexToken', 'SEVEN_PII_SURFACES', 'SevenPiiSurfaceKind',
    'PiiSurfaceFinding', 'PiiSurfaceSweepResult', 'SevenSurfacePiiSweepReport', 'SweepTextOptions',
    'SweepSevenSurfacesInput', 'sweepTextForPii', 'sweepFileForPii', 'sweepErrorObjectForPii',
    'sweepSevenSurfaces', 'assertZeroPiiSevenSurfaces', 'ZeroPiiAssertOptions',
    'ZeroPiiPipelineOptions', 'ZeroPiiPipeline', 'assertZeroRawPiiInText', 'createZeroPiiPipeline',
    'scrubTextWithZeroPiiPipeline', 'scrubRecordWithZeroPiiPipeline', 'JFlightRecorderOptions',
    'JFlightPublicKeys', 'JFlightEventInput', 'JFlightGateDecisionInput', 'JFlightRecorder',
    'createJFlightRecorder', 'MlDsa65SignerAdapterOptions', 'MlDsa65SignerAdapter',
    'createMlDsa65SignerAdapter', 'MlDsa65KeyPair', 'MlDsa65KeyGenOptions',
    'generateMlDsa65KeyPairFromSeed', 'generateMlDsa65KeyPair', 'deriveMlDsa65PublicKey',
    'MlDsa65SignOptions', 'mlDsa65SignFromMu', 'mlDsa65SignInternal', 'mlDsa65Sign',
    'ML_DSA_65_PUBLIC_KEY_BYTES', 'ML_DSA_65_SECRET_KEY_BYTES', 'ML_DSA_65_SIGNATURE_BYTES',
    'ML_DSA_65_SEED_BYTES', 'ML_DSA_65_MAX_CONTEXT_BYTES', 'buildPureDomainMessage',
    'zeroizeBytes', 'ZeroizableBuffer',
  ],
  egress: [
    'WireProtocolKind', 'OutboundToolCall', 'OutboundChatMessage', 'OutboundToolDefinition',
    'OutboundModelInvocationRequest', 'ParsedExternalToolCall', 'InvokeExternalModelResult',
    'McpRelayInvocationRequest', 'McpRelayInvocationResult', 'BuiltAdapterHttpRequest',
    'ExternalRuntimeAdapter', 'SessionRamWipeReceipt', 'StackedScrubTelemetry',
    'StackedPrivacyHandle', 'ExternalAddonStatusLike', 'ExternalAddonPortLike',
    'StreamExternalModelInput', 'AirlockToggleStoreOptions', 'AirlockToggleStore',
    'CANONICAL_PII_REF_EXACT_RE', 'CANONICAL_PII_REF_GLOBAL_RE', 'resolveCategoryPrefix3',
    'encodeCrockfordBase32', 'computeCrockfordCheck2', 'verifyShortChecksummedSyntax',
    'SessionHandleAliasTableOptions', 'SessionHandleAliasTable', 'stripSchemaMetadataDeep',
    'sanitizeOutboundToolDefinitions', 'parseOpenAiPayloadToChunks', 'parseOllamaPayloadToChunks',
    'parseGeminiPayloadToChunks', 'parseAnthropicPayloadToChunks', 'parseMcpJsonRpcPayload',
    'RuntimeAdapterSpec', 'joinApiPath', 'buildEffectiveMessages', 'buildOpenAiMessages',
    'buildAnthropicPayload', 'buildGeminiPayload', 'ADAPTER_SPECS', 'EXTERNAL_RUNTIME_ADAPTERS',
    'invokeMcpHttpSseRpc', 'normalizeArabicIndicPdplRuns', 'extractCanonicalHandlesInOrder',
    'assertExactPlaceholderMultisetAndOrder', 'scrubStringPass1', 'applyMode2SpansToSegment',
    'applyPass2ToString', 'StackedOutboundPrivacyOptions', 'wipeAirlockSessionRam',
    'createStackedOutboundPrivacyPort', 'CandidateSlot', 'isNonBypassFailoverError',
    'isPreEgressHealthFailure', 'chunksToInvokeResult', 'collectOrderedExternalCandidates',
    'emitEgressTelemetry', 'scrubRequestBeforeRouting', 'StreamActiveExternalModelOptions',
    'RouteLocalFirstOptions', 'routeLocalFirstWithFailover', 'AdminBudgetLedgerPort',
    'AdminLoopBreakerPort', 'AirlockAdminPorts', 'computeToggleSnapshotHash',
    'createSetToggleTool', 'createResetBreakerTool', 'createUpdateBudgetCapsTool',
    'CreateAirlockAdminToolsetOptions', 'AirlockAdminToolset', 'createAirlockAdminToolset',
    'Door1EgressAirlockOptions', 'Door1EgressAirlock', 'createDoor1EgressAirlock',
    'createAirlockOutboundPrivacyAdapter', 'createAirlockExternalAddonAdapter',
  ],
  proxy: [
    'TierACompensateHandler', 'TierACompensateRegistration', 'TierACompensatePublicDescriptor',
    'RegisterTierACompensationInput', 'TierAReversibilityResolution', 'TierACompensateRegistry',
    'TierACompensatePorts', 'TIER_A_COMPENSATE_PORT', 'createTierAListCompensationsTool',
    'createTierARegisterCompensationTool', 'AirlockTierAElicitationGuardOptions',
    'TierAElicitationConfirmParams', 'AirlockTierAElicitationGuard', 'TierAUpstreamTool',
    'TierAUpstreamClient', 'TierARiskGateDecision', 'TierARiskGateHook', 'TierABridgePorts',
    'scrubTierAText', 'scrubTierAValue', 'formatTierAElicitationMessage', 'buildBridgedTierATool',
    'emitTierATelemetry', 'TierAStreamableHttpProxyOptions', 'TierAStreamableHttpProxy',
    'createTierAStreamableHttpGateway', 'createTierAStreamableHttpHandler',
    'createTierAStreamableHttpProxy', 'DEFAULT_MAX_MCP_HTTP_BODY_BYTES',
    'DEFAULT_MCP_ALLOWED_HOSTS', 'GovernedRuntimeFacadeParams', 'createGovernedRuntimeFacade',
    'TierAStdioMcpProxyOptions', 'TierAStdioMcpProxy', 'createTierAStdioMcpProxy',
    'TierBOpenApiHostOptions', 'TierBOpenApiHost', 'createTierBOpenApiHost',
  ],
  openapi: [
    'DEFAULT_MAX_OPENAPI_SPEC_BYTES', 'OpenApiProtoKeyPolicy', 'OpenApiDocument',
    'LoadOpenApiOptions', 'loadOpenApiDocument', 'DEFAULT_AIRLOCK_REST_PROXY_MAX_BYTES',
    'DEFAULT_AIRLOCK_REST_PROXY_TIMEOUT_MS', 'AirlockRestProxyPortOptions',
    'createAirlockRestProxyPort', 'DEFAULT_PROXY_ALLOWED_HOSTS', 'REST_PROXY_PORT',
    'validateProxyTargetUrl', 'WrappedPiiFieldRef', 'buildZodFromSchemaNode',
    'buildDraftFieldShape', 'createDraftBootGoldenTests', 'DEFAULT_OPENAPI_MAX_DEPTH',
    'DEFAULT_OPENAPI_MAX_EXPANDED_NODES', 'OpenApiToolHandlerOverride', 'WrapOpenApiMetrics',
    'WrapOpenApiOptions', 'WrapOpenApiResult', 'wrapOpenApiToAirlockTools',
    'createWrapOpenApiTool', 'wrapOpenApiTool', 'RuleWBannedTermRule', 'RULE_W_BANNED_TERMS',
    'findRuleWViolations', 'AirlockTransactionRecoveryStatus', 'PartialUndoRecoveryRecord',
    'BilingualRuleWRecoveryCard', 'buildPartialUndoRecoveryCard', 'scrubStringsDeep',
    'scrubErrorObject', 'extractErrorDetailsRecord', 'extractErrorCode', 'AirlockRecoveryStore',
    'writeSummaryJson', 'JFlightChainCursor', 'appendJFlightOcsfLine', 'WalPragmaStatus',
    'verifyWalLedgerPragmas', 'persistMidChainFailedGroupRecord', 'makeRewindGroupTokenPrefix',
    'parseAirlockRewindArgv', 'buildDoor2TelemetryInput', 'AirlockTransactionHostOptions',
    'ExecuteSagaOptions', 'RewindTransactionOptions', 'RewindTransactionResult',
    'AirlockTransactionHost', 'AirlockRewindToolPorts', 'createAirlockRewindTool',
    'AirlockRewindCommandDeps', 'AirlockRewindCommandOutcome', 'runAirlockRewindCommand',
  ],
  report: [
    'ProofPackTextSegment', 'ProofPackRichText', 'textSeg', 'codeSeg', 'stripBackticks',
    'escapeHtml', 'escapeHtmlNoBackticks', 'formatInlineCodeBdi', 'renderTextSegmentsHtml',
    'escapeMarkdownHeading', 'escapeMarkdownInlineCode', 'escapeMarkdownTableCell',
    'renderTextSegmentsMarkdown', 'PROOF_PACK_CSS_FILES', 'PROOF_PACK_CLIENT_FILES',
    'PROOF_PACK_BRAND_FILES', 'PROOF_PACK_FONT_FILES', 'MAX_PROOF_PACK_CSS_LOC',
    'ProofPackAssetSources', 'StagedProofPackAssets', 'resolveProofPackAssetSources',
    'validateProofPackStyleMap', 'stageProofPackAssets', 'ProofPackLocale', 'ProofPackTabId',
    'ProofPackDomainId', 'ProofPackTone', 'ProofPackEvidenceRow', 'ProofPackRenderInput',
    'STRICT_PROOF_PACK_CSP', 'renderProofPackHtml', 'renderProofPackSummaryMarkdown',
    'ProofPackEvidenceInput', 'GenerateSovereignProofPackOptions', 'SovereignProofPackResult',
    'generateSovereignProofPack', 'createProofPackReportTool', 'createAuditVerifyTool',
    'createProofPackToolRegistry', 'AuditVerifyExitCode', 'AuditVerifyCheckIssue',
    'AuditVerifyResult', 'GateReceiptBundleEntry', 'GateReceiptBundleFile',
    'verifySovereignProofPack', 'TamperVectorId', 'TamperVectorOutcome', 'TamperSelfTestReport',
    'runOneBitTamperSelfTest',
  ],
  cli: [
    'AirlockDemoOptions', 'AirlockDemoResult', 'runAirlockDemo', 'AirlockDoctorCheck',
    'AirlockDoctorReport', 'runAirlockDoctor', 'createMcpClientSnippetBundle',
    'parseAirlockRewindArgv', 'runAirlockRewindCommand', 'generateSovereignProofPack',
    'verifySovereignProofPack', 'createProofPackToolRegistry', 'createExportSiemPackTool',
  ],
};

const CLI_ONLY_EXPORTS = [
  'AirlockDemoOptions', 'AirlockDemoResult', 'runAirlockDemo', 'AirlockDoctorCheck',
  'AirlockDoctorReport', 'runAirlockDoctor', 'createMcpClientSnippetBundle',
];
const LEAF_SUBPATHS = Object.keys(FROZEN_SUBPATH_EXPORTS);

function walkDtsFiles(dirAbs, out) {
  if (!fs.existsSync(dirAbs)) return;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) walkDtsFiles(full, out);
    else if (entry.isFile() && entry.name.endsWith('.d.ts')) out.push(full);
  }
}

function getModuleExportNames(checker, program, dtsPath) {
  const sf = program.getSourceFile(dtsPath);
  if (!sf) throw new Error(`ERR_DTS_MISSING: ${dtsPath}`);
  const sym = checker.getSymbolAtLocation(sf);
  if (!sym) throw new Error(`ERR_DTS_NO_MODULE_SYMBOL: ${dtsPath}`);
  return checker.getExportsOfModule(sym).map((s) => s.getName()).sort();
}

function verifyExportsAndSnapshot() {
  const entryPaths = [
    path.join(DIST_DIR, 'index.d.ts'),
    ...LEAF_SUBPATHS.map((sp) => path.join(DIST_DIR, sp, 'index.d.ts')),
  ];
  for (const p of entryPaths) {
    if (!fs.existsSync(p)) throw new Error(`ERR_DTS_NOT_BUILT: Missing ${p} (run pnpm run build first)`);
  }

  const allDts = [];
  walkDtsFiles(DIST_DIR, allDts);
  for (const dtsPath of allDts) {
    const text = fs.readFileSync(dtsPath, 'utf8');
    if (text.includes('@j-tech-sa/taac-ui') || text.includes('openapi-types')) {
      throw new Error(`ERR_DTS_FORBIDDEN_REF: ${path.relative(PKG_DIR, dtsPath)} references banned package`);
    }
  }

  const program = ts.createProgram(entryPaths, {
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
    skipLibCheck: false,
    types: ['node'],
    typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
  });
  const checker = program.getTypeChecker();

  const snapshotSubpaths = {};
  const expectedCounts = {};
  const uniqueFrozen = new Set();
  let totalFrozen = 0;

  for (const sp of LEAF_SUBPATHS) {
    const expected = FROZEN_SUBPATH_EXPORTS[sp];
    const actual = getModuleExportNames(checker, program, path.join(DIST_DIR, sp, 'index.d.ts'));
    const actualSet = new Set(actual);
    const missing = expected.filter((name) => !actualSet.has(name));
    if (missing.length > 0) {
      throw new Error(`ERR_DTS_MISSING_EXPORTS (${sp}): ${missing.join(', ')}`);
    }
    expectedCounts[`./${sp}`] = expected.length;
    totalFrozen += expected.length;
    for (const name of expected) uniqueFrozen.add(name);
    snapshotSubpaths[`./${sp}`] = actual;
  }

  const rootExports = getModuleExportNames(checker, program, path.join(DIST_DIR, 'index.d.ts'));
  const rootSet = new Set(rootExports);
  for (const sp of LEAF_SUBPATHS.filter((name) => name !== 'cli')) {
    const missingFromRoot = FROZEN_SUBPATH_EXPORTS[sp].filter((name) => !rootSet.has(name));
    if (missingFromRoot.length > 0) {
      throw new Error(`ERR_DTS_ROOT_MISSING (${sp}): ${missingFromRoot.join(', ')}`);
    }
  }
  const leakedCli = CLI_ONLY_EXPORTS.filter((name) => rootSet.has(name));
  if (leakedCli.length > 0) {
    throw new Error(`ERR_DTS_ROOT_LEAKS_CLI: ${leakedCli.join(', ')}`);
  }

  if (totalFrozen !== 491 || uniqueFrozen.size !== 485) {
    throw new Error(`ERR_FROZEN_COUNT_DRIFT: total=${totalFrozen} unique=${uniqueFrozen.size} (expected 491/485)`);
  }

  const snapshot = {
    schemaVersion: 1,
    package: '@j-tech-sa/airlock',
    frozenTotalEntries: totalFrozen,
    frozenUniqueEntries: uniqueFrozen.size,
    frozenCountsBySubpath: expectedCounts,
    rootExportCount: rootExports.length,
    subpaths: { '.': rootExports, ...snapshotSubpaths },
  };
  const serialized = `${JSON.stringify(snapshot, null, 2)}\n`;
  if (CHECK_MODE) {
    if (!fs.existsSync(SNAPSHOT_PATH) || fs.readFileSync(SNAPSHOT_PATH, 'utf8') !== serialized) {
      throw new Error('ERR_API_SNAPSHOT_DRIFT: Run pnpm run verify:dts to regenerate packages/airlock/api-snapshot.json');
    }
  } else {
    fs.writeFileSync(SNAPSHOT_PATH, serialized, 'utf8');
  }
  return { totalFrozen, uniqueFrozen: uniqueFrozen.size, rootExportCount: rootExports.length, expectedCounts };
}

function runDualConsumerTsc() {
  const tscBin = path.join(REPO_ROOT, 'node_modules', 'typescript', 'bin', 'tsc');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-airlock-dts-check-'));
  try {
    const nmDir = path.join(tmpDir, 'node_modules');
    const jtechDir = path.join(nmDir, '@j-tech-sa');
    fs.mkdirSync(jtechDir, { recursive: true });
    fs.symlinkSync(PKG_DIR, path.join(jtechDir, 'airlock'), 'dir');

    const pkgNm = path.join(PKG_DIR, 'node_modules');
    for (const entry of fs.readdirSync(pkgNm, { withFileTypes: true })) {
      if (entry.name === '.pnpm' || entry.name === '.bin') continue;
      if (entry.name === '@j-tech-sa') {
        for (const sub of fs.readdirSync(path.join(pkgNm, '@j-tech-sa'), { withFileTypes: true })) {
          const dest = path.join(jtechDir, sub.name);
          if (!fs.existsSync(dest)) fs.symlinkSync(path.join(pkgNm, '@j-tech-sa', sub.name), dest, 'dir');
        }
      } else {
        fs.symlinkSync(path.join(pkgNm, entry.name), path.join(nmDir, entry.name), 'dir');
      }
    }

    const consumerTs = [
      "import * as rootApi from '@j-tech-sa/airlock';",
      "import * as schemaApi from '@j-tech-sa/airlock/schema';",
      "import * as policyApi from '@j-tech-sa/airlock/policy';",
      "import * as recorderApi from '@j-tech-sa/airlock/recorder';",
      "import * as egressApi from '@j-tech-sa/airlock/egress';",
      "import * as proxyApi from '@j-tech-sa/airlock/proxy';",
      "import * as openapiApi from '@j-tech-sa/airlock/openapi';",
      "import * as reportApi from '@j-tech-sa/airlock/report';",
      "import * as cliApi from '@j-tech-sa/airlock/cli';",
      'export const _probe = {',
      '  root: rootApi.AIRLOCK_ERROR_CODES.EGRESS_DISABLED,',
      '  schema: new schemaApi.PdplUnmaskedPiiError("f", ["national_id"]),',
      '  policy: policyApi.AIRLOCK_PROFILE_IDS,',
      '  recorder: recorderApi.ALL_AIRLOCK_SIGMA_RULES.length,',
      '  egress: egressApi.ADAPTER_SPECS,',
      '  proxy: proxyApi.DEFAULT_MAX_MCP_HTTP_BODY_BYTES,',
      '  openapi: openapiApi.DEFAULT_MAX_OPENAPI_SPEC_BYTES,',
      '  report: reportApi.STRICT_PROOF_PACK_CSP,',
      '  cli: [cliApi.runAirlockDemo, cliApi.runAirlockDoctor, cliApi.createMcpClientSnippetBundle],',
      '};',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'dts-consumer', type: 'module' }), 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'consumer.ts'), consumerTs, 'utf8');

    const modes = [
      { label: 'NodeNext', module: 'NodeNext', moduleResolution: 'NodeNext' },
      { label: 'Bundler', module: 'ESNext', moduleResolution: 'Bundler' },
    ];
    for (const mode of modes) {
      const cfgPath = path.join(tmpDir, `tsconfig.${mode.label}.json`);
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          compilerOptions: {
            target: 'ES2023',
            module: mode.module,
            moduleResolution: mode.moduleResolution,
            strict: true,
            exactOptionalPropertyTypes: true,
            noUncheckedIndexedAccess: true,
            skipLibCheck: false,
            noEmit: true,
            types: ['node'],
          },
          include: ['consumer.ts'],
        }),
        'utf8',
      );
      try {
        execFileSync(process.execPath, [tscBin, '-p', cfgPath], { stdio: 'pipe', cwd: tmpDir, encoding: 'utf8' });
      } catch (err) {
        const out = [err?.stdout, err?.stderr].filter(Boolean).join('\n');
        throw new Error(`ERR_DUAL_TSC_${mode.label.toUpperCase()}:\n${out}`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function main() {
  const summary = verifyExportsAndSnapshot();
  runDualConsumerTsc();
  console.log(
    JSON.stringify(
      {
        gate: 'verify-dts-contract',
        status: 'PASS',
        dualTscModes: ['NodeNext', 'Bundler'],
        ...summary,
        snapshotPath: path.relative(REPO_ROOT, SNAPSHOT_PATH),
      },
      null,
      2,
    ),
  );
}

main();
