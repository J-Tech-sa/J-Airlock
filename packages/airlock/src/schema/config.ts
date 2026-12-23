// SPDX-License-Identifier: Apache-2.0
import { z } from 'zod';
import { ROLE_RANKS, type Role } from '@j-tech-sa/taac';

z.config({ jitless: true });

export { ROLE_RANKS, type Role };

export const CANONICAL_EXTERNAL_RUNTIME_IDS = [
  'ollama',
  'lmstudio',
  'openai',
  'gemini',
  'anthropic',
  'grok',
  'openai_compatible',
  'mcp_http_sse',
] as const;

export type CanonicalExternalRuntimeId = (typeof CANONICAL_EXTERNAL_RUNTIME_IDS)[number];

const RUNTIME_ALIASES: Readonly<Record<string, CanonicalExternalRuntimeId>> = Object.freeze({
  ollama: 'ollama',
  lmstudio: 'lmstudio',
  'lm-studio': 'lmstudio',
  openai: 'openai',
  gemini: 'gemini',
  google: 'gemini',
  anthropic: 'anthropic',
  grok: 'grok',
  xai: 'grok',
  openai_compatible: 'openai_compatible',
  'openai-compatible': 'openai_compatible',
  mcp_http_sse: 'mcp_http_sse',
  'mcp-http-sse': 'mcp_http_sse',
});

export function normalizeExternalRuntimeId(raw: string): CanonicalExternalRuntimeId | null {
  const key = raw.trim().toLowerCase();
  return RUNTIME_ALIASES[key] ?? null;
}

export type AirlockProfileId = 'saudi-sme' | 'gcc-enterprise' | 'strict-airgap';
export type AirlockDoorKind = 'door1_egress' | 'door2_mcp' | 'door2_openapi' | 'policy_gate';
export type BoundaryContext = 'external_egress' | 'internal_onprem';
export type PrivacyScrubMode = 'IDE_WORKSPACE_MODE' | 'STRICT_PDPL_EXPORT_MODE';
export type WireAliasFormat = 'canonical' | 'short_unchecksummed' | 'short_checksummed';

export const NDMO_DATA_CLASSIFICATIONS = ['public', 'restricted', 'confidential', 'top_secret'] as const;
export type NdmoDataClassification = (typeof NDMO_DATA_CLASSIFICATIONS)[number];

export const NDMO_CLASSIFICATION_RANKS: Readonly<Record<NdmoDataClassification, number>> = Object.freeze(
  Object.assign(Object.create(null) as Record<NdmoDataClassification, number>, {
    public: 0,
    restricted: 1,
    confidential: 2,
    top_secret: 3,
  }),
);

export interface NdmoGovernanceHook {
  readonly classification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
}

export interface NdmoClassificationPolicy {
  readonly maxExternalClassification: NdmoDataClassification;
  readonly allowExternalForUnlabeled: boolean;
  readonly defaultRetentionDays?: number | undefined;
}

export interface PrivacyScrubOptions {
  readonly mode?: PrivacyScrubMode | undefined;
  readonly preserveCorporateZatcaVat?: boolean | undefined;
  readonly boundaryContext?: BoundaryContext | undefined;
  readonly tenantId?: string | undefined;
  readonly includeCyberIndicators?: boolean | undefined;
}

export interface PrivacyScrubResult {
  readonly scrubbedText: string;
  readonly totalRedactions: number;
  readonly mode: PrivacyScrubMode;
  readonly latencyMs: number;
  readonly boundaryContext: BoundaryContext;
}

export interface PiiSpanDetection {
  readonly start: number;
  readonly end: number;
  readonly category: string;
  readonly originalText: string;
  readonly reversible?: boolean | undefined;
}

export interface OutboundPrivacyPort {
  scrubForOutbound(
    text: string,
    options?: PrivacyScrubOptions,
  ): Promise<PrivacyScrubResult> | PrivacyScrubResult;
  assertNonPrcTarget(endpointOrModel: string, kind?: 'endpoint' | 'model' | 'mcp'): void;
  assertZatcaVatEgressPolicy(input: {
    readonly preserveCorporateZatcaVat?: boolean | undefined;
    readonly boundaryContext: BoundaryContext;
  }): void;
  detectSpans?(text: string, options?: PrivacyScrubOptions): readonly PiiSpanDetection[];
}

export interface ExternalToggleSnapshot {
  readonly masterEnabled: boolean;
  readonly runtimes: Readonly<Record<CanonicalExternalRuntimeId, boolean>>;
  readonly baseUrls?: Readonly<Partial<Record<CanonicalExternalRuntimeId, string>>> | undefined;
  readonly updatedAt?: string | undefined;
}

export interface ExternalToggleStateUpdate {
  readonly masterEnabled?: boolean | undefined;
  readonly enableAll?: boolean | undefined;
  readonly includeRemoteMcp?: boolean | undefined;
  readonly runtimes?: Readonly<Partial<Record<string, boolean>>> | undefined;
  readonly baseUrls?: Readonly<Partial<Record<string, string>>> | undefined;
}

export interface BudgetCaps {
  readonly maxSessionTokens?: number | undefined;
  readonly maxSessionSpendUsd?: number | undefined;
  readonly maxSessionSpendSar?: number | undefined;
  readonly maxTurnsPerSession?: number | undefined;
  readonly maxEgressBytesPerSession?: number | undefined;
  readonly sarPerUsd?: number | undefined;
}

export type BreakerState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface ExternalStreamChunk {
  readonly type: 'start' | 'thinking_delta' | 'text_delta' | 'toolcall_delta' | 'finish';
  readonly runtime?: CanonicalExternalRuntimeId | undefined;
  readonly model?: string | undefined;
  readonly text?: string | undefined;
  readonly toolCallId?: string | undefined;
  readonly toolName?: string | undefined;
  readonly argsDelta?: string | undefined;
  readonly usage?: {
    readonly promptTokens?: number | undefined;
    readonly completionTokens?: number | undefined;
    readonly totalTokens?: number | undefined;
  } | undefined;
  readonly telemetry?: {
    readonly wanEgressBytes?: number | undefined;
    readonly latencyMs?: number | undefined;
    readonly localEscalated?: boolean | undefined;
  } | undefined;
}

export type AirlockReversibilityReceiptInput =
  | {
      readonly tier: 'tier_a_mcp';
      readonly reversibility: 'irreversible' | 'reversible';
      readonly reversible: boolean;
      readonly compensateRegistered: boolean;
      readonly compensateHookId: string | null;
      readonly undoToken: string | null;
      readonly undoLedgerStatus: 'NONE' | 'ACTIVE' | 'UNDO_PENDING' | 'UNDONE' | 'EXPIRED' | 'COMPENSATION_FAILED';
    }
  | {
      readonly tier: 'tier_b_openapi';
      readonly reversibility: 'reversible' | 'irreversible' | 'needs_undo_handler';
      readonly reversible: boolean;
      readonly dryRunTokenJti: string | null;
      readonly preconditionStateHash: string | null;
      readonly toctouDriftDetected: boolean;
      readonly undoToken: string | null;
      readonly undoLedgerStatus: 'ACTIVE' | 'UNDO_PENDING' | 'UNDONE' | 'EXPIRED' | 'COMPENSATION_FAILED';
      readonly lifoGroupId: string | null;
      readonly lifoStepIndex: number | null;
    }
  | {
      readonly tier: 'egress' | 'system';
      readonly reversibility: 'not_applicable';
      readonly reversible: false;
      readonly wanEgressBytes: number;
    };

export interface AirlockTelemetryEventInput {
  readonly eventUid?: string | undefined;
  readonly time?: string | undefined;
  readonly sessionId: string;
  readonly tenantId?: string | undefined;
  readonly actorRole?: Role | 'anonymous' | undefined;
  readonly airlockDoor?: AirlockDoorKind | undefined;
  readonly airlockProfile?: AirlockProfileId | undefined;
  readonly toolId?: string | undefined;
  readonly toolArgumentsScrubbed?: string | undefined;
  readonly externalRuntime?: CanonicalExternalRuntimeId | 'local' | undefined;
  readonly modelId?: string | undefined;
  readonly errorCode?: string | undefined;
  readonly httpMethod?: string | undefined;
  readonly httpUri?: string | undefined;
  readonly httpStatus?: number | undefined;
  readonly httpHost?: string | undefined;
  readonly dstIp?: string | undefined;
  readonly processName?: string | undefined;
  readonly processCmdLine?: string | undefined;
  readonly filePath?: string | undefined;
  readonly action?: string | undefined;
  readonly status?: string | undefined;
  readonly severityId?: number | undefined;
  readonly amountSarHalalas?: number | undefined;
  readonly sessionSpendSarHalalas?: number | undefined;
  readonly sessionTokensTotal?: number | undefined;
  readonly piiTokensMinted?: number | undefined;
  readonly piiRawBlockedCount?: number | undefined;
  readonly loopRepeatCount?: number | undefined;
  readonly riyadhHourLocal?: number | undefined;
  readonly sessionMutationCount?: number | undefined;
  readonly wanEgressBytes?: number | undefined;
  readonly rawMessage?: string | undefined;
  readonly eventData?: string | undefined;
  readonly unmapped?: Readonly<Record<string, string>> | undefined;
  readonly reversibilityReceipt?: AirlockReversibilityReceiptInput | undefined;
  readonly ndmoClassification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
}

export type EgressOcsfEventInput = AirlockTelemetryEventInput;

export const AirlockProfileIdSchema = z.enum(['saudi-sme', 'gcc-enterprise', 'strict-airgap']);
export const AirlockDoorKindSchema = z.enum(['door1_egress', 'door2_mcp', 'door2_openapi', 'policy_gate']);
export const NdmoDataClassificationSchema = z.enum(NDMO_DATA_CLASSIFICATIONS);
export const NdmoRetentionDaysSchema = z.number().int().min(0).max(36500);

export const NdmoGovernanceHookSchema = z.object({
  classification: NdmoDataClassificationSchema.optional(),
  retentionDays: NdmoRetentionDaysSchema.optional(),
});

export const NdmoClassificationPolicySchema = z.object({
  maxExternalClassification: NdmoDataClassificationSchema,
  allowExternalForUnlabeled: z.boolean(),
  defaultRetentionDays: NdmoRetentionDaysSchema.optional(),
});

export const BudgetCapsSchema = z.object({
  maxSessionTokens: z.number().int().positive().optional(),
  maxSessionSpendUsd: z.number().nonnegative().optional(),
  maxSessionSpendSar: z.number().nonnegative().optional(),
  maxTurnsPerSession: z.number().int().positive().optional(),
  maxEgressBytesPerSession: z.number().int().nonnegative().optional(),
  sarPerUsd: z.number().positive().optional(),
});

export const AirlockConfigSchema = z.object({
  profile: AirlockProfileIdSchema.default('saudi-sme'),
  allowCloudEscalation: z.boolean().default(false),
  allowPublicWanForLocal: z.boolean().default(false),
  allowPrivateNetworkGateway: z.boolean().default(false),
  wireAliasFormat: z.enum(['canonical', 'short_unchecksummed', 'short_checksummed']).default('short_checksummed'),
  stateDir: z.string().min(1).optional(),
  budgetCaps: BudgetCapsSchema.optional(),
  ndmoClassification: NdmoDataClassificationSchema.optional(),
  retentionDays: NdmoRetentionDaysSchema.optional(),
  ndmoPolicy: NdmoClassificationPolicySchema.optional(),
});

export type AirlockConfig = z.infer<typeof AirlockConfigSchema>;
