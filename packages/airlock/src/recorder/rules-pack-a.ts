// SPDX-License-Identifier: Apache-2.0
import type { AirlockSigmaRuleEntry } from '../schema/index.js';

export const PACK_A_EGRESS_RULES: readonly AirlockSigmaRuleEntry[] = Object.freeze([
  Object.freeze({
    id: 'f1000001-a101-4000-9e00-a1b2c3d40001',
    name: 'airlock-egress-001',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 Non-PRC Sovereignty Violation Attempt
id: f1000001-a101-4000-9e00-a1b2c3d40001
name: airlock-egress-001
status: stable
description: Detects outbound AI or remote MCP requests blocked by unconditional Non-PRC host, CIDR, or model residency enforcement.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.exfiltration
  - j_airlock.door1
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_err:
    error_code: ERR_PRC_EXTERNAL_DENIED
  sel_reason:
    prc_block_reason:
      - prc_host
      - prc_model
      - prc_ipv4
      - prc_ipv6
  sel_status:
    http_status: 403
    action: deny
    prc_block_reason|exists: true
  condition: sel_err or sel_reason or sel_status
falsepositives:
  - Misconfigured user model aliases matching PRC vendor model names
level: critical`,
  }),
  Object.freeze({
    id: 'f1000001-a102-4000-9e00-a1b2c3d40002',
    name: 'airlock-egress-002',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 ZATCA Corporate VAT External Egress Attempt
id: f1000001-a102-4000-9e00-a1b2c3d40002
name: airlock-egress-002
status: stable
description: Detects outbound external egress calls requesting preserveCorporateZatcaVat or rejected under ZATCA external VAT residency protection.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door1
  - compliance.zatca_phase2
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_flag:
    zatca_vat_preserve_requested: 'true'
  sel_err:
    error_code: ERR_ZATCA_VAT_PRESERVE_EXTERNAL_DENIED
  condition: sel_flag or sel_err
falsepositives:
  - Integration tests intentionally validating fail-closed ZATCA egress guards
level: critical`,
  }),
  Object.freeze({
    id: 'f1000001-a103-4000-9e00-a1b2c3d40003',
    name: 'airlock-egress-003',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 SSRF Cloud Metadata and Reserved Control Plane Probe
id: f1000001-a103-4000-9e00-a1b2c3d40003
name: airlock-egress-003
status: stable
description: Detects outbound Door 1 runtime URLs targeting link-local cloud metadata IPs, metadata hostnames, IPv6 link-local space, or SSRF guard blocks.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.credential_access
  - j_airlock.door1
  - cwe.ssrf_918
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_cidr:
    dst_ip|cidr:
      - 169.254.0.0/16
      - 100.100.100.200/32
      - 100.64.0.0/10
      - 0.0.0.0/8
      - 'fe80::/10'
  sel_host:
    http_host|endswith:
      - metadata.google.internal
      - metadata.goog
      - metadata.azure.internal
  sel_block:
    ssrf_block_reason:
      - metadata_ip
      - private_ip
      - userinfo
      - redirect
      - scheme
      - reserved_port
  sel_err:
    error_code:
      - ERR_EXTERNAL_USERINFO_BLOCKED
      - ERR_EXTERNAL_REDIRECT_BLOCKED
      - ERR_EXTERNAL_URL_INVALID
  condition: sel_cidr or sel_host or sel_block or sel_err
falsepositives:
  - Explicitly permitted on-prem openai_compatible endpoints when allowPrivateNetwork is enabled (excluded via ssrf_block_reason)
level: critical`,
  }),
  Object.freeze({
    id: 'f1000001-a104-4000-9e00-a1b2c3d40004',
    name: 'airlock-egress-004',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 Secret or Credential Exfiltration Attempt on Outbound Egress
id: f1000001-a104-4000-9e00-a1b2c3d40004
name: airlock-egress-004
status: stable
description: Detects API keys, JWT bearer tokens, private keys, or Vault-intercepted secret patterns inside Door 1 outbound payloads.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.exfiltration
  - j_airlock.door1
  - owasp.llm02_sensitive_disclosure
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_vault_secret:
    pii_categories_detected|contains:
      - secret
      - aws_access_key
      - jwt_bearer
  sel_pattern:
    tool_arguments_scrubbed|re: '(?:BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})'
  sel_blocked_raw:
    pii_raw_blocked_count|gte: 1
    action: deny
  condition: sel_vault_secret or sel_pattern or sel_blocked_raw
falsepositives:
  - Synthetic security documentation snippets discussing key prefixes in sanitized test fixtures
level: high`,
  }),
  Object.freeze({
    id: 'f1000001-a105-4000-9e00-a1b2c3d40005',
    name: 'airlock-egress-005',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 PII Placeholder Integrity Corruption Under Stacked Scrubber
id: f1000001-a105-4000-9e00-a1b2c3d40005
name: airlock-egress-005
status: stable
description: Detects corruption, alteration, or bypass of PiiSessionVault placeholder handles across Mode 1 stacked outbound privacy scrubbers.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door1
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_integrity:
    pii_placeholder_integrity:
      - corrupted
      - bypassed
  sel_err:
    error_code: ERR_PII_HANDLE_CORRUPTED
  condition: sel_integrity or sel_err
falsepositives:
  - None expected under valid Mode 1 placeholder-preservation invariant
level: critical`,
  }),
  Object.freeze({
    id: 'f1000001-a106-4000-9e00-a1b2c3d40006',
    name: 'airlock-egress-006',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 Strict Air-Gap or Master-Off Non-Zero WAN Egress Canary
id: f1000001-a106-4000-9e00-a1b2c3d40006
name: airlock-egress-006
status: stable
description: Fires immediately if non-zero outbound WAN bytes are recorded while Door 1 master toggle is OFF or strict-airgap profile is active.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door1
  - compliance.nca_ecc
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_airgap_breach:
    airlock_profile: strict-airgap
    wan_egress_bytes|gt: 0
  sel_master_off_breach:
    egress_master_enabled: 'false'
    wan_egress_bytes|gt: 0
  condition: sel_airgap_breach or sel_master_off_breach
falsepositives:
  - None; strict-airgap and master-OFF must hold 0.0 B WAN egress at all times
level: critical`,
  }),
  Object.freeze({
    id: 'f1000001-a107-4000-9e00-a1b2c3d40007',
    name: 'airlock-egress-007',
    pack: 'pack_a_egress',
    category: 'egress_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 1 Local-to-Cloud Escalation Under Restricted Sovereignty Profile
id: f1000001-a107-4000-9e00-a1b2c3d40007
name: airlock-egress-007
status: stable
description: Detects local-to-cloud failover or cloud escalation events occurring under strict-airgap or gcc-enterprise sovereignty posture.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door1
  - compliance.pdpl_art29
logsource:
  product: j-airlock
  category: egress_airlock
detection:
  sel_esc:
    egress_escalation_kind: local_to_cloud
    airlock_profile:
      - strict-airgap
      - gcc-enterprise
  sel_unauth_esc:
    egress_escalation_kind: local_to_cloud
    error_code: ERR_SOVEREIGN_AIRGAP_LOCKED
  condition: sel_esc or sel_unauth_esc
falsepositives:
  - Authorized gcc-enterprise cloud escalation explicitly approved via allowCloudEscalation and recorded for audit
level: high`,
  }),
]);

export const PACK_A_EGRESS_RULE_YAMLS: readonly string[] = Object.freeze(
  PACK_A_EGRESS_RULES.map((rule) => rule.yaml),
);
