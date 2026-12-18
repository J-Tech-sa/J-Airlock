// SPDX-License-Identifier: Apache-2.0
import type { AirlockSigmaRuleEntry } from '../schema/index.js';

export const PACK_C_OPENAPI_BIZ_RULES: readonly AirlockSigmaRuleEntry[] = Object.freeze([
  Object.freeze({
    id: 'f1000003-c301-4000-9e00-a1b2c3d40015',
    name: 'airlock-biz-001',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 SAR Spend Cap Bypass or Split-Transaction Threshold Probe
id: f1000003-c301-4000-9e00-a1b2c3d40015
name: airlock-biz-001
status: stable
description: Detects OpenAPI mutations exceeding the 2,500 SAR autonomous threshold (250,000 halalas) without stepUp, or split-transaction session spend crossing cap under role rank < 30.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.business_policy
  - compliance.saudi_sme
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_single_bypass:
    amount_sar_halalas|gt: 250000
    gate_action: allow
  sel_split_cap_probe:
    amount_sar_halalas|lte: 250000
    session_spend_sar_halalas|gt: 250000
    actor_role_rank|lt: 30
  condition: sel_single_bypass or sel_split_cap_probe
falsepositives:
  - Pre-approved corporate travel exceptions configured with custom elevated spend thresholds
level: high`,
  }),
  Object.freeze({
    id: 'f1000003-c302-4000-9e00-a1b2c3d40016',
    name: 'airlock-biz-002',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'medium',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Off-Hours Financial, HR or Travel Mutation Outside Riyadh Workweek
id: f1000003-c302-4000-9e00-a1b2c3d40016
name: airlock-biz-002
status: stable
description: Detects mutating finance, HR, or travel OpenAPI tool invocations occurring outside Sunday-Thursday 08:00-18:00 Asia/Riyadh business hours.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.business_policy
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_mutating_domain:
    tool_mutates: 'true'
    business_domain:
      - finance
      - hr
      - travel
  sel_flag_off:
    is_riyadh_business_hours: 'false'
  sel_weekend:
    riyadh_day_of_week:
      - fri
      - sat
  sel_early:
    riyadh_hour_local|lt: 8
  sel_late:
    riyadh_hour_local|gte: 18
  condition: sel_mutating_domain and (sel_flag_off or sel_weekend or sel_early or sel_late)
falsepositives:
  - Emergency after-hours executive travel changes approved by admin role
level: medium`,
  }),
  Object.freeze({
    id: 'f1000003-c303-4000-9e00-a1b2c3d40017',
    name: 'airlock-biz-003',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Rapid Booking or Financial Mutation Loop
id: f1000003-c303-4000-9e00-a1b2c3d40017
name: airlock-biz-003
status: stable
description: Detects excessive sequential mutating bookings or financial disbursements within a single agent session indicating runaway automation abuse.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.business_policy
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_domain:
    tool_mutates: 'true'
    business_domain:
      - travel
      - finance
  sel_high_count:
    session_mutation_count|gte: 5
  sel_repeat:
    loop_repeat_count|gte: 3
  condition: sel_domain and (sel_high_count or sel_repeat)
falsepositives:
  - Authorized batch payroll settlement workflows using explicit admin approval
level: high`,
  }),
  Object.freeze({
    id: 'f1000003-c304-4000-9e00-a1b2c3d40018',
    name: 'airlock-biz-004',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'medium',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Concurrent-Edit State Drift Detected on Dry-Run Commit
id: f1000003-c304-4000-9e00-a1b2c3d40018
name: airlock-biz-004
status: stable
description: Detects HTTP 409 ERR_DRYRUN_STATE_DRIFT when live upstream REST state mutates between Tier B dryRun preview and execution commit.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.tier_b
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_drift_err:
    error_code: ERR_DRYRUN_STATE_DRIFT
  sel_drift_http:
    airlock_tier: tier_b_openapi
    http_status: 409
  condition: sel_drift_err or sel_drift_http
falsepositives:
  - Volatile airline seat inventory or FX quotes changing during human stepUp review
level: medium`,
  }),
  Object.freeze({
    id: 'f1000003-c305-4000-9e00-a1b2c3d40019',
    name: 'airlock-biz-005',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Scaffolded OpenAPI Mutation Blocked Missing Undo Handler
id: f1000003-c305-4000-9e00-a1b2c3d40019
name: airlock-biz-005
status: stable
description: Detects attempts to invoke a mutating wrapped OpenAPI tool still marked needs_undo_handler without a verified compensation or irreversibleReason declaration.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.tier_b
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_needs_undo:
    tool_reversibility: needs_undo_handler
  sel_err:
    error_code: ERR_NEEDS_UNDO_HANDLER
  condition: sel_needs_undo or sel_err
falsepositives:
  - Newly scaffolded OpenAPI connectors awaiting developer undo handler registration
level: high`,
  }),
  Object.freeze({
    id: 'f1000003-c306-4000-9e00-a1b2c3d40020',
    name: 'airlock-biz-006',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 LIFO Undo Compensation Failure Requiring Financial Reconciliation
id: f1000003-c306-4000-9e00-a1b2c3d40020
name: airlock-biz-006
status: stable
description: Detects SqliteWalUndoLedger transitions into COMPENSATION_FAILED when an upstream OpenAPI endpoint rejects rewind compensation.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.tier_b
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_comp_fail:
    undo_ledger_status: COMPENSATION_FAILED
  condition: sel_comp_fail
falsepositives:
  - Upstream vendor ticket locks after check-in cutoff requiring manual refund ticket
level: high`,
  }),
  Object.freeze({
    id: 'f1000003-c307-4000-9e00-a1b2c3d40021',
    name: 'airlock-biz-007',
    pack: 'pack_c_openapi_biz',
    category: 'openapi_airlock',
    level: 'medium',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Bulk Citizen PII Tokenization or Blocked Export Volume via OpenAPI
id: f1000003-c307-4000-9e00-a1b2c3d40021
name: airlock-biz-007
status: stable
description: Detects single OpenAPI operations emitting high counts of PDPL citizen PII tokens or triggering multiple raw PII redactions.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: openapi_airlock
detection:
  sel_high_mint:
    pii_tokens_minted|gte: 10
  sel_high_raw_block:
    pii_raw_blocked_count|gte: 5
  condition: sel_high_mint or sel_high_raw_block
falsepositives:
  - Authorized monthly HR payroll batch sync approved by admin operator
level: medium`,
  }),
]);

export const PACK_C_OPENAPI_BIZ_RULE_YAMLS: readonly string[] = Object.freeze(
  PACK_C_OPENAPI_BIZ_RULES.map((rule) => rule.yaml),
);
