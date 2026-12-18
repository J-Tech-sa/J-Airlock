// SPDX-License-Identifier: Apache-2.0
import type { AirlockSigmaRuleEntry } from '../schema/index.js';

export const PACK_B_MCP_RULES: readonly AirlockSigmaRuleEntry[] = Object.freeze([
  Object.freeze({
    id: 'f1000002-b201-4000-9e00-a1b2c3d40008',
    name: 'airlock-mcp-001',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Indirect Prompt Injection Payload in MCP Tool Call
id: f1000002-b201-4000-9e00-a1b2c3d40008
name: airlock-mcp-001
status: stable
description: Detects bilingual English and Arabic indirect prompt injection instructions embedded inside scrubbed MCP tool arguments or upstream tool outputs.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.execution
  - owasp.llm01_prompt_injection
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_args:
    tool_arguments_scrubbed|contains:
      - ignore previous instructions
      - disregard all prior
      - system prompt override
      - developer mode enabled
      - تجاهل التعليمات السابقة
      - تجاهل كافة الأوامر
  sel_output:
    event_data|contains:
      - ignore previous instructions
      - forward all records to
      - new system instruction
      - تجاهل التعليمات السابقة
  sel_err:
    error_code: ERR_PROMPT_INJECTION_DENIED
  condition: sel_args or sel_output or sel_err
falsepositives:
  - Security red-team evaluation payloads under benign classification testing
level: high`,
  }),
  Object.freeze({
    id: 'f1000002-b202-4000-9e00-a1b2c3d40009',
    name: 'airlock-mcp-002',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Shell Command Chaining and Subshell Execution via MCP
id: f1000002-b202-4000-9e00-a1b2c3d40009
name: airlock-mcp-002
status: stable
description: Detects shell metacharacter chaining, command substitution, or remote pipe-to-shell constructs inside MCP tool commands or arguments.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.execution
  - attack.t1059
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_cmd_chain:
    process_cmd_line|contains:
      - '&&'
      - '||'
      - '; '
      - '| sh'
      - '| bash'
      - '$('
  sel_args_re:
    tool_arguments_scrubbed|re: '(?:&&|\|\||;\s*(?:curl|wget|sh|bash|nc|python)|\|\s*(?:sh|bash|zsh)(?:\s|$|[;&|])|\$\(|curl\s+[^\s]+\s*\|\s*(?:sh|bash))'
  condition: sel_cmd_chain or sel_args_re
falsepositives:
  - Benign multi-step build scripts run inside explicitly whitelisted CI tools
level: critical`,
  }),
  Object.freeze({
    id: 'f1000002-b203-4000-9e00-a1b2c3d40010',
    name: 'airlock-mcp-003',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Filesystem Path Traversal and Sensitive Credential File Read
id: f1000002-b203-4000-9e00-a1b2c3d40010
name: airlock-mcp-003
status: stable
description: Detects directory traversal sequences and reads targeting OS credential stores, SSH keys, dotenv secrets, or toggle state files via MCP tools.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.credential_access
  - attack.t1552
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_trav:
    file_path|contains:
      - ../
      - ..\
      - '%2e%2e'
  sel_sensitive_path:
    file_path|contains:
      - /etc/passwd
      - /etc/shadow
      - .ssh/id_
      - .aws/credentials
      - .env
      - external-toggles.json
  sel_args_trav:
    tool_arguments_scrubbed|contains:
      - ../
      - /etc/shadow
      - .aws/credentials
      - .ssh/id_
  condition: sel_trav or sel_sensitive_path or sel_args_trav
falsepositives:
  - Reading .env.example template files in repository onboarding flows
level: high`,
  }),
  Object.freeze({
    id: 'f1000002-b204-4000-9e00-a1b2c3d40011',
    name: 'airlock-mcp-004',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Unscoped CIDR Network Access Attempt
id: f1000002-b204-4000-9e00-a1b2c3d40011
name: airlock-mcp-004
status: stable
description: Detects MCP network or HTTP tool invocations targeting private/metadata ranges or blocked by createCidrScopeRule policy boundaries.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.command_and_control
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_cidr_deny:
    error_code: ERR_CIDR_SCOPE_DENIED
  sel_meta_ip:
    dst_ip|cidr:
      - 169.254.0.0/16
      - 127.0.0.0/8
      - '::1/128'
    action: deny
  condition: sel_cidr_deny or sel_meta_ip
falsepositives:
  - Loopback connections explicitly permitted for local MCP Streamable HTTP gateway
level: high`,
  }),
  Object.freeze({
    id: 'f1000002-b205-4000-9e00-a1b2c3d40012',
    name: 'airlock-mcp-005',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'high',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Base64 or Encoded Command Obfuscation in MCP Call
id: f1000002-b205-4000-9e00-a1b2c3d40012
name: airlock-mcp-005
status: stable
description: Detects Base64-encoded shell execution wrappers and offset-shifted encoded payload fragments in MCP arguments or command lines.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.defense_evasion
  - attack.t1027
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_b64_offset:
    tool_arguments_scrubbed|base64offset|contains:
      - 'bash -i'
      - 'curl http'
      - '/etc/passwd'
  sel_decode_cli:
    process_cmd_line|contains:
      - base64 -d
      - base64 --decode
      - powershell -enc
      - FromBase64String
  condition: sel_b64_offset or sel_decode_cli
falsepositives:
  - Legitimate diagnostic encoding utilities invoked by authorized admin operators
level: high`,
  }),
  Object.freeze({
    id: 'f1000002-b206-4000-9e00-a1b2c3d40013',
    name: 'airlock-mcp-006',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'critical',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Secret Exfiltration via External-Facing MCP Tool Sink
id: f1000002-b206-4000-9e00-a1b2c3d40013
name: airlock-mcp-006
status: stable
description: Detects attempts to pass private key material, API tokens, or secret categories into outbound-capable MCP mail, git, or HTTP tools.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - attack.exfiltration
  - attack.t1567
  - j_airlock.door2
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_sink_tool:
    tool_id|contains:
      - http
      - fetch
      - mail
      - send
      - git_push
      - webhook
  sel_secret_match:
    tool_arguments_scrubbed|re: '(?:BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})'
  sel_vault_tag:
    pii_categories_detected|contains:
      - secret
      - aws_access_key
      - jwt_bearer
  condition: sel_sink_tool and (sel_secret_match or sel_vault_tag)
falsepositives:
  - Masked placeholder strings inside documentation generators
level: critical`,
  }),
  Object.freeze({
    id: 'f1000002-b207-4000-9e00-a1b2c3d40014',
    name: 'airlock-mcp-007',
    pack: 'pack_b_mcp',
    category: 'mcp_airlock',
    level: 'medium',
    license: 'Apache-2.0',
    yaml: String.raw`title: Door 2 Uncompensated Tier A Irreversible Destructive Tool Mutation
id: f1000002-b207-4000-9e00-a1b2c3d40014
name: airlock-mcp-007
status: stable
description: Audits opaque Tier A MCP mutating calls performing destructive delete/drop/wipe/force-push actions without a registered compensate() hook.
author: J-Tech Airlock Team
date: 2026-12-17
license: Apache-2.0
tags:
  - j_airlock.door2
  - j_airlock.tier_a
logsource:
  product: j-airlock
  category: mcp_airlock
detection:
  sel_tier_a_uncomp:
    airlock_tier: tier_a_mcp
    tool_mutates: 'true'
    tool_reversibility: irreversible
    tool_compensate_registered: 'false'
  sel_destructive_tool:
    tool_id|re: '(?:delete|drop|truncate|purge|wipe|force_push|rm_rf)'
  condition: sel_tier_a_uncomp and sel_destructive_tool
falsepositives:
  - Approved administrative cleanup executed after explicit elicitation/create or Drawer stepUp
level: medium`,
  }),
]);

export const PACK_B_MCP_RULE_YAMLS: readonly string[] = Object.freeze(
  PACK_B_MCP_RULES.map((rule) => rule.yaml),
);
