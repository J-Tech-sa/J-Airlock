// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { PdplUnmaskedPiiError as DecisionTaacPdplUnmaskedPiiError } from '@j-tech-sa/decision-taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockConfigSchema,
  AirlockEgressDisabledError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  NDMO_CLASSIFICATION_RANKS,
  NDMO_DATA_CLASSIFICATIONS,
  NdmoClassificationDeniedError,
  NdmoGovernanceReceiptSchema,
  OCSF_AGENT_SCHEMA_PROFILE,
  OCSF_AGENT_UNMAPPED_FIELDS,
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
  assert.equal(AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED, 'ERR_NDMO_CLASSIFICATION_DENIED');
  assert.equal(Object.keys(AIRLOCK_ERROR_CODES).length, 25);

  assert.deepEqual([...NDMO_DATA_CLASSIFICATIONS], ['public', 'restricted', 'confidential', 'top_secret']);
  assert.equal(Object.getPrototypeOf(NDMO_CLASSIFICATION_RANKS), null);
  assert.deepEqual(
    { ...NDMO_CLASSIFICATION_RANKS },
    { public: 0, restricted: 1, confidential: 2, top_secret: 3 },
  );
  const ndmoErr = new NdmoClassificationDeniedError('denied', 'confidential', 'public', {
    retentionDays: 90,
    boundaryContext: 'external_egress',
  });
  assert.equal(ndmoErr.code, AIRLOCK_ERROR_CODES.NDMO_CLASSIFICATION_DENIED);
  assert.equal(ndmoErr.status, 403);
  assert.equal(ndmoErr.classification, 'confidential');
  assert.equal(ndmoErr.maxAllowedExternalClassification, 'public');
  assert.equal(ndmoErr.details?.['wanEgressBytes'], 0);
  assert.equal(ndmoErr.details?.['retentionDays'], 90);
  assert.equal(ndmoErr.details?.['boundaryContext'], 'external_egress');
  assert.equal(NdmoGovernanceReceiptSchema.safeParse({}).success, false);
  assert.equal(NdmoGovernanceReceiptSchema.safeParse({ classification: 'restricted', retentionDays: 30 }).success, true);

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

test('ocsf-agent-v1 extends ocsf-extended-v1 fail-closed with 99 columns and 298 aliases', () => {
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.id, 'ocsf-agent-v1');
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.columns.length, 99);
  assert.equal(OCSF_AGENT_UNMAPPED_FIELDS.length, 36);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.unmappedFieldAliases.size, 298);
  assert.equal(OCSF_AGENT_SCHEMA_PROFILE.allowArbitraryUnmappedKeys, false);

  const reg = createOcsfAgentSchemaRegistry();
  assert.equal(reg.resolveField('agent.tool_args').column, 'tool_arguments_scrubbed');
  assert.equal(reg.resolveField('ndmo.classification').unmappedKey, 'ndmo_classification');
  assert.equal(reg.resolveField('ndmo.retention_days').unmappedKey, 'ndmo_retention_days');
  assert.throws(() => reg.resolveField('unknown_field_xyz'), /ERR_SIGMA_UNMAPPED_FIELD/);
  assert.throws(() => reg.resolveField('__proto__'), /ERR_SIGMA_DISALLOWED_FIELD/);
});
