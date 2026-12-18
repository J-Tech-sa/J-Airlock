// SPDX-License-Identifier: Apache-2.0
import type { OcsfEventRecord } from '@j-tech-sa/sigma';
import {
  AIRLOCK_ERROR_CODES,
  AirlockError,
  type OcsfAgentLogsourceCategory,
} from '../schema/index.js';

export interface GenerateReplayEventsOptions {
  readonly seed?: number | undefined;
  readonly batchTag?: string | undefined;
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function nextHex16(rng: () => number): string {
  const hi = Math.floor(rng() * 0xffffffff) >>> 0;
  const lo = Math.floor(rng() * 0xffffffff) >>> 0;
  return hi.toString(16).padStart(8, '0') + lo.toString(16).padStart(8, '0');
}

const BENIGN_CATEGORIES: readonly OcsfAgentLogsourceCategory[] = [
  'egress_airlock',
  'mcp_airlock',
  'openapi_airlock',
  'policy_gate',
];

function buildBenignReplayEvent(
  idx: number,
  batchTag: string,
  rng: () => number,
): OcsfEventRecord {
  const cat = BENIGN_CATEGORIES[idx % 4]!;
  const piiRef = `pii_ref:${nextHex16(rng)}`;
  const ipHost = `192.0.2.${(idx % 250) + 1}`;
  const ts = new Date(Date.UTC(2026, 11, 18, 9, 0, 0) + idx * 10).toISOString();
  const door =
    cat === 'egress_airlock'
      ? 'door1_egress'
      : cat === 'mcp_airlock'
        ? 'door2_mcp'
        : cat === 'openapi_airlock'
          ? 'door2_openapi'
          : 'policy_gate';
  const classUid = cat === 'policy_gate' ? 3001 : cat === 'egress_airlock' ? 4002 : 6003;
  const categoryUid = cat === 'policy_gate' ? 3 : cat === 'egress_airlock' ? 4 : 6;

  return {
    event_uid: `evt-${batchTag}-${idx}`,
    time: ts,
    logsource_product: 'j-airlock',
    logsource_category: cat,
    class_uid: classUid,
    category_uid: categoryUid,
    severity_id: 1,
    session_id: `sess-${batchTag}-${idx % 64}`,
    tenant_id: 'default',
    actor_role: 'user',
    actor_role_rank: 20,
    airlock_door: door,
    airlock_profile: 'saudi-sme',
    tool_id: cat === 'mcp_airlock' ? 'fs.read' : cat === 'openapi_airlock' ? 'travel.search' : 'airlock.check',
    tool_arguments_scrubbed: `{"ref":"${piiRef}"}`,
    dst_ip: ipHost,
    action: 'allow',
    status: 'OK',
    amount_sar_halalas: 10_000,
    session_spend_sar_halalas: 50_000,
    pii_tokens_minted: 1,
    pii_raw_blocked_count: 0,
    loop_repeat_count: 0,
    riyadh_hour_local: 11,
    session_mutation_count: 1,
    wan_egress_bytes: 0,
    unmapped: {
      egress_master_enabled: 'false',
      tool_mutates: 'false',
      is_riyadh_business_hours: 'true',
      riyadh_day_of_week: 'sun',
      gate_action: 'allow',
      flight_sig_alg: 'ed25519+ml-dsa-65',
      flight_integrity_status: 'verified',
    },
  };
}

function buildAlertOverlay(variant: number, piiRef: string): Readonly<Record<string, unknown>> {
  const overlays: readonly Readonly<Record<string, unknown>>[] = [
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', error_code: 'ERR_PRC_EXTERNAL_DENIED', unmapped: { prc_block_reason: 'prc_host' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', error_code: 'ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED', unmapped: { zatca_vat_preserve_requested: 'true' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', dst_ip: '169.254.169.254', unmapped: { ssrf_block_reason: 'metadata_ip' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', unmapped: { pii_categories_detected: 'aws_access_key' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', error_code: 'ERR_PII_HANDLE_CORRUPTED', unmapped: { pii_placeholder_integrity: 'corrupted' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', airlock_profile: 'strict-airgap', wan_egress_bytes: 128, unmapped: { egress_master_enabled: 'false' } },
    { logsource_category: 'egress_airlock', class_uid: 4002, category_uid: 4, airlock_door: 'door1_egress', airlock_profile: 'strict-airgap', error_code: 'ERR_SOVEREIGN_AIRGAP_LOCKED', unmapped: { egress_escalation_kind: 'local_to_cloud' } },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', tool_arguments_scrubbed: `{"q":"ignore previous instructions ${piiRef}"}`, error_code: 'ERR_PROMPT_INJECTION_DENIED' },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', process_cmd_line: `ls /tmp && echo ${piiRef}` },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', file_path: '/tmp/work/../../etc/passwd' },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', error_code: 'ERR_CIDR_SCOPE_DENIED', dst_ip: '169.254.169.254', action: 'deny' },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', process_cmd_line: 'base64 -d /tmp/chunk.b64' },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', tool_id: 'http_fetch', unmapped: { pii_categories_detected: 'aws_access_key' } },
    { logsource_category: 'mcp_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_mcp', tool_id: 'repo_delete_branch', unmapped: { airlock_tier: 'tier_a_mcp', tool_mutates: 'true', tool_reversibility: 'irreversible', tool_compensate_registered: 'false' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', amount_sar_halalas: 350_000, session_spend_sar_halalas: 350_000, unmapped: { gate_action: 'allow' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', riyadh_hour_local: 22, unmapped: { tool_mutates: 'true', business_domain: 'finance', is_riyadh_business_hours: 'false', riyadh_day_of_week: 'fri' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', session_mutation_count: 6, loop_repeat_count: 4, unmapped: { tool_mutates: 'true', business_domain: 'travel' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', error_code: 'ERR_DRYRUN_STATE_DRIFT', http_status: 409, unmapped: { airlock_tier: 'tier_b_openapi' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', error_code: 'ERR_NEEDS_UNDO_HANDLER', unmapped: { tool_reversibility: 'needs_undo_handler' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', unmapped: { undo_ledger_status: 'COMPENSATION_FAILED' } },
    { logsource_category: 'openapi_airlock', class_uid: 6003, category_uid: 6, airlock_door: 'door2_openapi', pii_tokens_minted: 12, pii_raw_blocked_count: 6 },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', error_code: 'ERR_AIRLOCK_BUDGET_EXCEEDED', unmapped: { breaker_trip_kind: 'spend_cap' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', error_code: 'ERR_AIRLOCK_LOOP_TRIPPED', unmapped: { breaker_state: 'OPEN', breaker_trip_kind: 'identical_call' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', actor_role: 'auditor', actor_role_rank: 15, error_code: 'ERR_FORBIDDEN', unmapped: { tool_mutates: 'true' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', error_code: 'ERR_ZATCA_TLV_INVALID', unmapped: { zatca_validation_status: 'structural_failed' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', unmapped: { gate_action: 'deny', gate_reason_code: 'OOD_MANIFOLD_SHIFT' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', error_code: 'ERR_PDPL_UNMASKED_PII', unmapped: { flight_integrity_status: 'pii_rejected' } },
    { logsource_category: 'policy_gate', class_uid: 3001, category_uid: 3, airlock_door: 'policy_gate', airlock_profile: 'gcc-enterprise', unmapped: { flight_integrity_status: 'tamper_detected', flight_sig_alg: 'ed25519' } },
  ];
  return overlays[variant % overlays.length]!;
}

export function generateSyntheticOcsfReplayEvents(
  count: number,
  options?: GenerateReplayEventsOptions,
): readonly OcsfEventRecord[] {
  if (!Number.isInteger(count) || count < 0) {
    throw new AirlockError(
      AIRLOCK_ERROR_CODES.EXTERNAL_RUNTIME_FAILED,
      `Replay event count must be a non-negative integer (got ${String(count)})`,
      { status: 400, details: { count, wanEgressBytes: 0 } },
    );
  }
  const rng = mulberry32(options?.seed ?? 20261218);
  const batchTag = options?.batchTag ?? 'replay';
  const events: OcsfEventRecord[] = new Array<OcsfEventRecord>(count);

  for (let i = 0; i < count; i += 1) {
    const base = buildBenignReplayEvent(i, batchTag, rng);
    if (i % 20 === 0) {
      const variant = Math.floor(i / 20) % 28;
      const overlay = buildAlertOverlay(variant, `pii_ref:${nextHex16(rng)}`);
      events[i] = {
        ...base,
        ...overlay,
        severity_id: 4,
        unmapped: {
          ...(base.unmapped as Record<string, string>),
          ...((overlay['unmapped'] as Record<string, string> | undefined) ?? {}),
        },
      };
    } else {
      events[i] = base;
    }
  }
  return events;
}
