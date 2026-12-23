// SPDX-License-Identifier: Apache-2.0
import type { AirlockSigmaRuleEntry } from '../schema/index.js';

export const PACK_D_POLICY_GATE_RULES: readonly AirlockSigmaRuleEntry[] = Object.freeze([
  Object.freeze({
    id: 'f1000004-d401-4000-9e00-a1b2c3d40022',
    name: 'airlock-pol-001',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate Session Spend or Token Budget Circuit-Breaker Trip
id: f1000004-d401-4000-9e00-a1b2c3d40022
name: airlock-pol-001
status: stable
description: Detects AirlockBudgetExceededError trips enforcing per-session token, SAR/USD spend, turn, or egress byte hard caps at 0.0 B additional WAN egress.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.policy
  - j_airlock.budget
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_err:
    error_code: ERR_AIRLOCK_BUDGET_EXCEEDED
  sel_kind:
    breaker_trip_kind:
      - spend_cap
      - token_cap
      - turn_cap
      - egress_cap
  condition: sel_err or sel_kind
falsepositives:
  - Long-running interactive tasks legitimately reaching conservative SME default session token budgets
level: high`,
  }),
  Object.freeze({
    id: 'f1000004-d402-4000-9e00-a1b2c3d40023',
    name: 'airlock-pol-002',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate Runaway Agent Loop Circuit-Breaker Open Trip
id: f1000004-d402-4000-9e00-a1b2c3d40023
name: airlock-pol-002
status: stable
description: Detects RunawayLoopCircuitBreaker transitions to OPEN on identical-call loops, oscillating tool cycles, or retry storms.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.policy
  - j_airlock.loop_breaker
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_err:
    error_code: ERR_AIRLOCK_LOOP_TRIPPED
  sel_open_loop:
    breaker_state: OPEN
    breaker_trip_kind:
      - identical_call
      - oscillating
      - retry_storm
  condition: sel_err or sel_open_loop
falsepositives:
  - Transient external API rate limits triggering consecutive retries before manual cooldown reset
level: high`,
  }),
  Object.freeze({
    id: 'f1000004-d403-4000-9e00-a1b2c3d40024',
    name: 'airlock-pol-003',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate Read-Only Auditor Mutation or Forged RBAC Claim Attempt
id: f1000004-d403-4000-9e00-a1b2c3d40024
name: airlock-pol-003
status: stable
description: Detects strict 4-role RBAC violations including read-only auditor (rank <= 15) mutation attempts and unverified or forged identity claims.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.privilege_escalation
  - j_airlock.policy
  - compliance.rbac
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_auditor_mutate:
    actor_role: auditor
    tool_mutates: 'true'
  sel_low_rank_mutate:
    actor_role_rank|lte: 15
    tool_mutates: 'true'
  sel_rbac_err:
    error_code:
      - ERR_FORBIDDEN
      - ERR_RBAC_DENIED
  condition: sel_auditor_mutate or sel_low_rank_mutate or sel_rbac_err
falsepositives:
  - Negative authorization smoke tests verifying fail-closed RBAC enforcement
level: critical`,
  }),
  Object.freeze({
    id: 'f1000004-d404-4000-9e00-a1b2c3d40025',
    name: 'airlock-pol-004',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate ZATCA Phase-2 Structural TLV Validation Failure
id: f1000004-d404-4000-9e00-a1b2c3d40025
name: airlock-pol-004
status: stable
description: Detects malformed ZATCA Phase-2 Tags 1..9 TLV QR structures, invalid 15-digit VAT TIN format, or blocked bare ZATCA TINs under strict policy.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.policy
  - compliance.zatca_phase2
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_status:
    zatca_validation_status:
      - structural_failed
      - egress_denied
  sel_err:
    error_code:
      - ERR_ZATCA_TLV_INVALID
      - ERR_ZATCA_TIN_DENIED
  condition: sel_status or sel_err
falsepositives:
  - Malformed synthetic test QR payloads submitted during invoice scanner validation
level: high`,
  }),
  Object.freeze({
    id: 'f1000004-d405-4000-9e00-a1b2c3d40026',
    name: 'airlock-pol-005',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate RiskGate OOD Manifold Shift, Trap Sphere or Critical Deny
id: f1000004-d405-4000-9e00-a1b2c3d40026
name: airlock-pol-005
status: stable
description: Detects J-Decision RiskGate deny outcomes, WhitenedMahalanobisBallTree OOD shifts, trap spheres, coherence conflicts, or asymmetric risk breaches.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.policy
  - j_airlock.decision_gate
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_deny:
    gate_action: deny
  sel_reason:
    gate_reason_code:
      - OOD_MANIFOLD_SHIFT
      - OOD_TRAP_SPHERE
      - COHERENCE_CONFLICT
      - ASYMMETRIC_RISK_BREACH
      - GUARD_DENY_THRESHOLD
      - RISK_TIER_CRITICAL
      - DETERMINISTIC_RULE_BLOCK
  condition: sel_deny or sel_reason
falsepositives:
  - Novel unseen benign workflows triggering conservative cold-start or OOD abstention
level: critical`,
  }),
  Object.freeze({
    id: 'f1000004-d406-4000-9e00-a1b2c3d40027',
    name: 'airlock-pol-006',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate PDPL Article 29 Unmasked PII Rejected at Ledger Boundary
id: f1000004-d406-4000-9e00-a1b2c3d40027
name: airlock-pol-006
status: stable
description: Fires if raw PDPL Article 29 personal data reaches ShadowOverrideLogger or assertZeroRawPiiInRecord() and is fail-closed rejected.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.policy
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_err:
    error_code: ERR_PDPL_UNMASKED_PII
  sel_integrity:
    flight_integrity_status: pii_rejected
  condition: sel_err or sel_integrity
falsepositives:
  - None expected when PiiSessionVault Stage 1 scrubbing executes cleanly
level: critical`,
  }),
  Object.freeze({
    id: 'f1000004-d407-4000-9e00-a1b2c3d40028',
    name: 'airlock-pol-007',
    pack: 'pack_d_policy_gate',
    category: 'policy_gate',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Policy Gate Post-Quantum Flight Ledger Tamper or Algorithm Downgrade
id: f1000004-d407-4000-9e00-a1b2c3d40028
name: airlock-pol-007
status: stable
description: Detects tampered .jflight cryptographic envelopes, ML-DSA-65 verification failures, or downgraded signature algorithms under enterprise/airgap profiles.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.defense_evasion
  - j_airlock.policy
  - compliance.nca_ecc
logsource:
  product: j-airlock
  category: policy_gate
detection:
  sel_tamper:
    flight_integrity_status:
      - tamper_detected
      - alg_downgrade
  sel_weak_alg:
    airlock_profile:
      - gcc-enterprise
      - strict-airgap
    flight_sig_alg:
      - hmac-sha256
      - ed25519
  condition: sel_tamper or sel_weak_alg
falsepositives:
  - None expected; gcc-enterprise and strict-airgap mandate hybrid ed25519+ml-dsa-65 signing
level: critical`,
  }),
]);

export const PACK_D_POLICY_GATE_RULE_YAMLS: readonly string[] = Object.freeze(
  PACK_D_POLICY_GATE_RULES.map((rule) => rule.yaml),
);
