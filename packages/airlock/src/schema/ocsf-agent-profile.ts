// SPDX-License-Identifier: Apache-2.0
import { z } from 'zod';
import {
  createDefaultSchemaRegistry,
  type OcsfEventRecord,
  type SigmaCustomColumnDef,
  type SigmaSchemaProfile,
  type SigmaSchemaRegistry,
} from '@j-tech-sa/sigma';
import {
  NdmoDataClassificationSchema,
  NdmoRetentionDaysSchema,
  type AirlockDoorKind,
} from './config.js';

z.config({ jitless: true });

export const OCSF_AGENT_SCHEMA_PROFILE_ID = 'ocsf-agent-v1' as const;

export const OCSF_AGENT_LOGSOURCE_CATEGORIES = [
  'egress_airlock',
  'mcp_airlock',
  'openapi_airlock',
  'policy_gate',
] as const;

export type OcsfAgentLogsourceCategory = (typeof OCSF_AGENT_LOGSOURCE_CATEGORIES)[number];

export type AirlockSigmaRulePackId = 'pack_a_egress' | 'pack_b_mcp' | 'pack_c_openapi_biz' | 'pack_d_policy_gate';
export type AirlockSigmaRuleLevel = 'low' | 'medium' | 'high' | 'critical';

export interface AirlockSigmaRuleEntry {
  readonly id: string;
  readonly name: string;
  readonly pack: AirlockSigmaRulePackId;
  readonly category: OcsfAgentLogsourceCategory;
  readonly level: AirlockSigmaRuleLevel;
  readonly license: 'Apache-2.0';
  readonly yaml: string;
}

export const AIRLOCK_DOOR_TO_LOGSOURCE_CATEGORY: Readonly<Record<AirlockDoorKind, OcsfAgentLogsourceCategory>> =
  Object.freeze({
    door1_egress: 'egress_airlock',
    door2_mcp: 'mcp_airlock',
    door2_openapi: 'openapi_airlock',
    policy_gate: 'policy_gate',
  });

export const OCSF_AGENT_EXTRA_COLUMNS: readonly SigmaCustomColumnDef[] = Object.freeze([
  { name: 'session_id', type: 'string' },
  { name: 'tenant_id', type: 'string' },
  { name: 'actor_role', type: 'string' },
  { name: 'airlock_door', type: 'string' },
  { name: 'airlock_profile', type: 'string' },
  { name: 'tool_id', type: 'string' },
  { name: 'tool_arguments_scrubbed', type: 'string' },
  { name: 'external_runtime', type: 'string' },
  { name: 'model_id', type: 'string' },
  { name: 'error_code', type: 'string' },
  { name: 'actor_role_rank', type: 'integer' },
  { name: 'amount_sar_halalas', type: 'integer' },
  { name: 'session_spend_sar_halalas', type: 'integer' },
  { name: 'session_tokens_total', type: 'integer' },
  { name: 'pii_tokens_minted', type: 'integer' },
  { name: 'pii_raw_blocked_count', type: 'integer' },
  { name: 'loop_repeat_count', type: 'integer' },
  { name: 'riyadh_hour_local', type: 'integer' },
  { name: 'session_mutation_count', type: 'integer' },
  { name: 'wan_egress_bytes', type: 'integer' },
] as const);

export const OCSF_AGENT_UNMAPPED_FIELDS: readonly string[] = Object.freeze([
  'egress_master_enabled',
  'egress_escalation_kind',
  'prc_block_reason',
  'ssrf_block_reason',
  'pii_vault_mode',
  'pii_categories_detected',
  'pii_placeholder_integrity',
  'pii_session_wiped',
  'zatca_vat_preserve_requested',
  'airlock_tier',
  'mcp_transport',
  'mcp_session_id',
  'tool_mutates',
  'tool_reversibility',
  'tool_compensate_registered',
  'dryrun_token_jti',
  'precondition_state_hash',
  'undo_ledger_status',
  'breaker_state',
  'breaker_trip_kind',
  'riyadh_day_of_week',
  'is_riyadh_business_hours',
  'business_domain',
  'zatca_validation_status',
  'gate_action',
  'gate_reason_code',
  'gate_recommended_escalation',
  'gate_receipt_sha256',
  'verdict_receipt_sha256',
  'decision_backend',
  'flight_chain_id',
  'flight_entry_sha256',
  'flight_sig_alg',
  'flight_integrity_status',
  'ndmo_classification',
  'ndmo_retention_days',
] as const);

export const OCSF_AGENT_FIELD_MAPPINGS: Readonly<Record<string, string>> = Object.freeze({
  'agent.session_id': 'session_id',
  'agent.tenant_id': 'tenant_id',
  'agent.actor_role': 'actor_role',
  'agent.actor_role_rank': 'actor_role_rank',
  'agent.tool_id': 'tool_id',
  'agent.tool_args': 'tool_arguments_scrubbed',
  'agent.runtime': 'external_runtime',
  'agent.model': 'model_id',
  'airlock.door': 'airlock_door',
  'airlock.profile': 'airlock_profile',
  'airlock.error_code': 'error_code',
  'airlock.amount_sar_halalas': 'amount_sar_halalas',
  'airlock.session_spend_sar_halalas': 'session_spend_sar_halalas',
  'airlock.wan_egress_bytes': 'wan_egress_bytes',
  'airlock.tier': 'unmapped.airlock_tier',
  'risk.gate_action': 'unmapped.gate_action',
  'risk.gate_reason_code': 'unmapped.gate_reason_code',
  'pii.vault_mode': 'unmapped.pii_vault_mode',
  'flight.sig_alg': 'unmapped.flight_sig_alg',
  'flight.integrity_status': 'unmapped.flight_integrity_status',
  'ndmo.classification': 'unmapped.ndmo_classification',
  'ndmo.retention_days': 'unmapped.ndmo_retention_days',
});

export const OCSF_AGENT_KEYWORD_SEARCH_COLUMNS: readonly string[] = Object.freeze([
  'raw_message',
  'event_data',
  'tool_arguments_scrubbed',
]);

export function createOcsfAgentSchemaRegistry(): SigmaSchemaRegistry {
  return createDefaultSchemaRegistry().extend({
    id: OCSF_AGENT_SCHEMA_PROFILE_ID,
    description:
      'J-Airlock ocsf-agent-v1 telemetry profile extending ocsf-extended-v1 (99 columns, 36 new allowlisted unmapped keys, 298 total unmapped aliases)',
    extraColumns: OCSF_AGENT_EXTRA_COLUMNS,
    fieldMappings: OCSF_AGENT_FIELD_MAPPINGS,
    unmappedFields: OCSF_AGENT_UNMAPPED_FIELDS,
    keywordSearchColumns: OCSF_AGENT_KEYWORD_SEARCH_COLUMNS,
    allowArbitraryUnmappedKeys: false,
  });
}

export const OCSF_AGENT_SCHEMA_PROFILE: SigmaSchemaProfile = createOcsfAgentSchemaRegistry().getProfile();

const Sha256HexSchema = z.string().regex(/^[0-9a-f]{64}$/);
const UndoStatusSchema = z.enum(['ACTIVE', 'UNDO_PENDING', 'UNDONE', 'EXPIRED', 'COMPENSATION_FAILED']);

export const TierAReversibilityReceiptSchema = z
  .object({
    tier: z.literal('tier_a_mcp'),
    reversibility: z.enum(['irreversible', 'reversible']),
    reversible: z.boolean(),
    compensateRegistered: z.boolean(),
    compensateHookId: z.string().min(1).nullable(),
    undoToken: z.string().min(1).nullable(),
    undoLedgerStatus: z.union([z.literal('NONE'), UndoStatusSchema]),
  })
  .refine((v) => v.compensateRegistered || !v.reversible, {
    message: 'Tier A opaque MCP tools without a registered compensate() hook must keep reversible: false',
  });

export const TierBReversibilityReceiptSchema = z.object({
  tier: z.literal('tier_b_openapi'),
  reversibility: z.enum(['reversible', 'irreversible', 'needs_undo_handler']),
  reversible: z.boolean(),
  dryRunTokenJti: z.string().min(1).nullable(),
  preconditionStateHash: z.string().min(1).nullable(),
  toctouDriftDetected: z.boolean(),
  undoToken: z.string().min(1).nullable(),
  undoLedgerStatus: UndoStatusSchema,
  lifoGroupId: z.string().min(1).nullable(),
  lifoStepIndex: z.number().int().nonnegative().nullable(),
});

export const NonTransactionalReceiptSchema = z.object({
  tier: z.enum(['egress', 'system']),
  reversibility: z.literal('not_applicable'),
  reversible: z.literal(false),
  wanEgressBytes: z.number().int().nonnegative(),
});

export const NdmoGovernanceReceiptSchema = z
  .object({
    classification: NdmoDataClassificationSchema.optional(),
    retentionDays: NdmoRetentionDaysSchema.optional(),
  })
  .refine((v) => v.classification !== undefined || v.retentionDays !== undefined, {
    message: 'ndmoGovernance must specify classification or retentionDays',
  });

export const JFlightOcsfRecordSchema = z.object({
  flightRecordVersion: z.literal('jflight-v1'),
  eventUid: z.string().min(1).max(128),
  timestampIso: z.string().min(1),
  envelopeChainId: z.string().min(1).max(64),
  envelopeSeq: z.number().int().positive(),
  envelopeEntrySha256: Sha256HexSchema,
  recordSha256: Sha256HexSchema,
  ocsfEvent: z.record(z.string(), z.unknown()),
  reversibilityReceipt: z.discriminatedUnion('tier', [
    TierAReversibilityReceiptSchema,
    TierBReversibilityReceiptSchema,
    NonTransactionalReceiptSchema,
  ]),
  privacyReceipt: z.object({
    vaultMode: z.enum(['mode1', 'mode2', 'off']),
    tokensMinted: z.number().int().nonnegative(),
    rawBlockedCount: z.number().int().nonnegative(),
    categoriesDetected: z.array(z.string()),
    placeholderIntegrity: z.enum(['verified', 'corrupted', 'bypassed', 'not_applicable']),
    sessionWiped: z.boolean(),
    zeroRawPiiVerified: z.literal(true),
  }),
  riskGateReceipt: z
    .object({
      action: z.enum(['allow', 'stepUp', 'deny']),
      reasonCode: z.string().min(1),
      recommendedEscalation: z.enum(['none', 'system2_cot', 'human_in_the_loop', 'deterministic_block']),
      gateReceiptSha256: Sha256HexSchema,
      verdictReceiptSha256: Sha256HexSchema,
      decisionBackend: z.enum(['layer0_only', 'local_4b_q4_0', 'cloud_no_logits']),
    })
    .optional(),
  ndmoGovernance: NdmoGovernanceReceiptSchema.optional(),
});

export type NdmoGovernanceReceipt = z.infer<typeof NdmoGovernanceReceiptSchema>;

export type TierAReversibilityReceipt = z.infer<typeof TierAReversibilityReceiptSchema>;
export type TierBReversibilityReceipt = z.infer<typeof TierBReversibilityReceiptSchema>;
export type NonTransactionalReceipt = z.infer<typeof NonTransactionalReceiptSchema>;
export type JFlightOcsfRecord = z.infer<typeof JFlightOcsfRecordSchema>;

export type OcsfAgentEvent = OcsfEventRecord & {
  readonly event_uid: string;
  readonly time: string;
  readonly logsource_product: 'j-airlock';
  readonly logsource_category: OcsfAgentLogsourceCategory;
  readonly class_uid: number;
  readonly category_uid: number;
  readonly severity_id: number;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly airlock_door: string;
  readonly airlock_profile: string;
  readonly unmapped?: Readonly<Record<string, string>> | undefined;
};
