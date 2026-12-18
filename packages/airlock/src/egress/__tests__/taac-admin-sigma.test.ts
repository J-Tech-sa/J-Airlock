// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AirlockBudgetExceededError,
  AirlockLoopTrippedError,
  PRCExternalDeniedError,
  ZatcaExternalDeniedError,
  type OutboundPrivacyPort,
} from '../../schema/index.js';
import type { ExternalFetchTransport } from '../../policy/index.js';
import {
  createAirlockExternalAddonAdapter,
  createAirlockOutboundPrivacyAdapter,
  createDoor1EgressAirlock,
} from '../door1-airlock.js';
import { createAirlockAdminToolset } from '../taac-admin-tools.js';

describe('J-TaaC Admin Tools, SqliteSigmaEngine Telemetry & External/Privacy Port Adapters', () => {
  it('enforces boot-time goldenTests, Rule B RBAC, and dryRun -> execute -> LIFO undo on Door 1 admin tools', async () => {
    const airlock = createDoor1EgressAirlock({
      config: { budgetCaps: { maxSessionTokens: 4000, maxSessionSpendSar: 10 } },
    });
    const toolset = await createAirlockAdminToolset({
      toggleStore: airlock.toggleStore,
      breaker: airlock.loopBreaker,
      budgetLedger: airlock.budgetLedger,
    });

    try {
      assert.equal(toolset.registry.size(), 3);
      const makeCtx = (
        callerRole: 'admin' | 'team' | 'user' | 'auditor',
        idempotencyKey: string,
        dryRunApprovalToken?: string,
      ) => ({
        tenantId: 'tenant-1',
        callerId: `${callerRole}-1`,
        callerRole,
        idempotencyKey,
        ...(dryRunApprovalToken !== undefined ? { dryRunApprovalToken } : {}),
        ports: {},
        computeStateHash: async () => '',
        nowIso: () => new Date().toISOString(),
        nowMs: () => Date.now(),
      });

      await assert.rejects(
        () =>
          toolset.runtime.dryRun(
            'airlock.egress.setToggle',
            makeCtx('auditor', 'idem-toggle-1'),
            { masterEnabled: true, runtimes: { ollama: true } },
          ),
        (err: unknown) => (err as { statusCode?: number }).statusCode === 403,
      );

      const adminCtx = makeCtx('admin', 'idem-toggle-admin-1');
      const adminDry = await toolset.runtime.dryRun('airlock.egress.setToggle', adminCtx, {
        masterEnabled: true,
        runtimes: { ollama: true },
      });
      assert.equal(adminDry.canExecute, true);

      await assert.rejects(
        () =>
          toolset.runtime.execute(
            'airlock.egress.setToggle',
            makeCtx('auditor', 'idem-toggle-aud-exec', adminDry.dryRunApprovalToken),
            { masterEnabled: true, runtimes: { ollama: true } },
          ),
        (err: unknown) => (err as { statusCode?: number }).statusCode === 403,
      );

      const execRes = await toolset.runtime.execute(
        'airlock.egress.setToggle',
        makeCtx('admin', 'idem-toggle-admin-1', adminDry.dryRunApprovalToken),
        { masterEnabled: true, runtimes: { ollama: true } },
      );
      assert.equal(airlock.toggleStore.isMasterEnabled(), true);
      assert.equal(airlock.toggleStore.isRuntimeEnabled('ollama'), true);

      await toolset.runtime.undo(execRes.undoToken!, adminCtx);
      assert.equal(airlock.toggleStore.isMasterEnabled(), false);
      assert.equal(airlock.toggleStore.isRuntimeEnabled('ollama'), false);

      const capCtx = makeCtx('admin', 'idem-caps-1');
      const capDry = await toolset.runtime.dryRun('airlock.egress.updateBudgetCaps', capCtx, {
        caps: { maxSessionTokens: 9000, maxSessionSpendSar: 40 },
      });
      const capExec = await toolset.runtime.execute(
        'airlock.egress.updateBudgetCaps',
        makeCtx('admin', 'idem-caps-1', capDry.dryRunApprovalToken),
        { caps: { maxSessionTokens: 9000, maxSessionSpendSar: 40 } },
      );
      assert.equal(airlock.budgetLedger.getSnapshot().caps.maxSessionTokens, 9000);
      await toolset.runtime.undo(capExec.undoToken!, capCtx);
      assert.equal(airlock.budgetLedger.getSnapshot().caps.maxSessionTokens, 4000);

      await assert.rejects(
        () =>
          toolset.runtime.execute(
            'airlock.egress.resetBreaker',
            makeCtx('user', 'idem-brk-1'),
            { reason: 'retry' },
          ),
        (err: unknown) => (err as { statusCode?: number }).statusCode === 403,
      );
      const teamCtx = makeCtx('team', 'idem-brk-2');
      const brkDry = await toolset.runtime.dryRun('airlock.egress.resetBreaker', teamCtx, {
        reason: 'verified safe',
      });
      const brkExec = await toolset.runtime.execute(
        'airlock.egress.resetBreaker',
        makeCtx('team', 'idem-brk-2', brkDry.dryRunApprovalToken),
        { reason: 'verified safe' },
      );
      assert.equal(brkExec.data.currentState, 'CLOSED');
    } finally {
      await toolset.close();
      await airlock.close();
    }
  });

  it('emits zero-PII ocsf-agent-v1 events into SqliteSigmaEngine and evaluates Door 1 + Policy Gate rules', async () => {
    const transport: ExternalFetchTransport = async () =>
      new Response(
        JSON.stringify({
          message: { role: 'assistant', content: 'ok' },
          done: true,
          prompt_eval_count: 20,
          eval_count: 10,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    const airlock = createDoor1EgressAirlock({
      config: { budgetCaps: { maxSessionTokens: 2500 } },
    });
    try {
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'openai',
            baseUrl: 'https://api.deepseek.com/v1',
            prompt: 'Citizen 1023456789',
            transport,
          }),
        PRCExternalDeniedError,
      );

      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'openai',
            prompt: 'Check VAT 310123456789013',
            preserveCorporateZatcaVat: true,
            transport,
          }),
        ZatcaExternalDeniedError,
      );

      airlock.toggleStore.setToggleState({ masterEnabled: true, runtimes: { ollama: true } }, 'admin');
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'ollama',
            estimatedPromptTokens: 2000,
            maxTokens: 1000,
            prompt: 'Budget breach',
            transport,
          }),
        AirlockBudgetExceededError,
      );

      for (let i = 0; i < 2; i++) {
        await airlock.invoke({
          runtime: 'ollama',
          prompt: 'Identical loop probe',
          estimatedPromptTokens: 50,
          maxTokens: 50,
          transport,
        });
      }
      await assert.rejects(
        () =>
          airlock.invoke({
            runtime: 'ollama',
            prompt: 'Identical loop probe',
            estimatedPromptTokens: 50,
            maxTokens: 50,
            transport,
          }),
        AirlockLoopTrippedError,
      );

      assert.ok(airlock.sigmaEvaluator.countEvents() >= 4);
      const evalRes = airlock.sigmaEvaluator.evaluateAll();
      assert.ok((evalRes.matchesByRuleName['airlock-egress-001']?.length ?? 0) >= 1);
      assert.ok((evalRes.matchesByRuleName['airlock-egress-002']?.length ?? 0) >= 1);
      assert.ok((evalRes.matchesByRuleName['airlock-pol-001']?.length ?? 0) >= 1);
      assert.ok((evalRes.matchesByRuleName['airlock-pol-002']?.length ?? 0) >= 1);
    } finally {
      await airlock.close();
    }
  });

  it('exposes clean ExternalAddonPort and OutboundPrivacyPort adapters cleanly', async () => {
    const airlock = createDoor1EgressAirlock();
    const addon = createAirlockExternalAddonAdapter(airlock);
    const privacyPort = createAirlockOutboundPrivacyAdapter(airlock.privacyStack);

    try {
      assert.equal(addon.isPresent(), true);
      assert.equal(addon.isEnabled(), false);
      assert.equal(addon.listExternalProviders().length, 8);
      assert.equal(addon.getBoundOutboundPrivacy(), undefined);

      const mockExternalScrubber: OutboundPrivacyPort = {
        scrubForOutbound: (text) => ({
          scrubbedText: text,
          totalRedactions: 0,
          mode: 'IDE_WORKSPACE_MODE',
          latencyMs: 0,
          boundaryContext: 'external_egress',
        }),
        assertNonPrcTarget: () => {},
        assertZatcaVatEgressPolicy: () => {},
      };
      addon.bindOutboundPrivacy(mockExternalScrubber);
      assert.equal(addon.getBoundOutboundPrivacy(), mockExternalScrubber);
      assert.equal(addon.getStatus().outboundPrivacyBound, true);

      const scrubbed = await privacyPort.scrubForOutbound('ID 1023456789');
      assert.equal(scrubbed.scrubbedText.includes('1023456789'), false);
      assert.throws(() => privacyPort.assertNonPrcTarget('https://api.deepseek.com', 'endpoint'), PRCExternalDeniedError);
      assert.throws(
        () => privacyPort.assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: true, boundaryContext: 'external_egress' }),
        ZatcaExternalDeniedError,
      );
    } finally {
      await airlock.close();
    }
  });
});
