// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { PdplUnmaskedPiiError as DecisionTaacPdplUnmaskedPiiError } from '@j-tech-sa/decision-taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockConfigSchema,
  AirlockEgressDisabledError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  OCSF_AGENT_SCHEMA_PROFILE,
  PdplUnmaskedPiiError,
  ROLE_RANKS,
  createOcsfAgentSchemaRegistry,
  normalizeExternalRuntimeId,
  type PrivacyScrubMode,
} from '../index.js';

test('schema layer defines 8 canonical runtimes, ROLE_RANKS, ERR_AIRLOCK_EGRESS_DISABLED, and canonical PdplUnmaskedPiiError', () => {
  assert.equal(CANONICAL_EXTERNAL_RUNTIME_IDS.length, 8);
  assert.equal(normalizeExternalRuntimeId('google'), 'gemini');
  assert.equal(normalizeExternalRuntimeId('xai'), 'grok');
  assert.equal(normalizeExternalRuntimeId('openai-compatible'), 'openai_compatible');
  assert.equal(normalizeExternalRuntimeId('unknown'), null);
  assert.equal(Object.getPrototypeOf(ROLE_RANKS), null);
  assert.deepEqual({ ...ROLE_RANKS }, { admin: 40, team: 30, user: 20, auditor: 15 });

  assert.equal(AIRLOCK_ERROR_CODES.EGRESS_DISABLED, 'ERR_AIRLOCK_EGRESS_DISABLED');
  assert.equal(Object.keys(AIRLOCK_ERROR_CODES).length, 24);

  const err = new AirlockEgressDisabledError();
  assert.equal(err.code, AIRLOCK_ERROR_CODES.EGRESS_DISABLED);
  assert.equal(err.status, 503);
  assert.equal(err.details?.['wanEgressBytes'], 0);

  // Canonical single class identity from @j-tech-sa/decision-taac (0 duplicate class)
  assert.equal(PdplUnmaskedPiiError, DecisionTaacPdplUnmaskedPiiError);
  const pdplErr = new PdplUnmaskedPiiError('payload.text', ['national_id']);
  assert.ok(pdplErr instanceof DecisionTaacPdplUnmaskedPiiError);

  const strictMode: PrivacyScrubMode = 'STRICT_PDPL_EXPORT_MODE';
  const ideMode: PrivacyScrubMode = 'IDE_WORKSPACE_MODE';
  assert.equal(strictMode, 'STRICT_PDPL_EXPORT_MODE');
  assert.equal(ideMode, 'IDE_WORKSPACE_MODE');

  const cfg = AirlockConfigSchema.parse({});
  assert.equal(cfg.profile, 'saudi-sme');
  assert.equal(cfg.allowCloudEscalation, false);
});

test('ocsf-agent-v1 extends ocsf-extended-v1 fail-closed with 99 columns and 294 aliases', () => {
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.id, 'ocsf-agent-v1');
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.columns.length, 99);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.unmappedFieldAliases.size, 294);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.allowArbitraryUnmappedKeys, false);

  const reg = createOcsfAgentSchemaRegistry();
  assert.equal(reg.resolveField('agent.tool_args').column, 'tool_arguments_scrubbed');
  assert.throws(() => reg.resolveField('unknown_field_xyz'), /ERR_SIGMA_UNMAPPED_FIELD/);
  assert.throws(() => reg.resolveField('__proto__'), /ERR_SIGMA_DISALLOWED_FIELD/);
});
