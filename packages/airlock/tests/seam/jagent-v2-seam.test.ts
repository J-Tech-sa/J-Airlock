// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PiiSessionVault } from '@j-tech-sa/taac';
import {
  AIRLOCK_ERROR_CODES,
  AirlockEgressDisabledError,
  AirlockForbiddenError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  ExternalSsrfDeniedError,
  PRCExternalDeniedError,
  PiiHandleCorruptedError,
  ZatcaExternalDeniedError,
  type OutboundPrivacyPort,
} from '../../src/schema/index.js';
import type { DnsLookupFn, ExternalFetchTransport } from '../../src/policy/index.js';
import {
  SessionHandleAliasTable,
  createAirlockExternalAddonAdapter,
  createAirlockOutboundPrivacyAdapter,
  createDoor1EgressAirlock,
  createStackedOutboundPrivacyPort,
} from '../../src/egress/index.js';

const PUBLIC_DNS_MOCK: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
const LOCAL_DNS_MOCK: DnsLookupFn = async () => [{ address: '127.0.0.1', family: 4 }];

describe('Downstream Host Seam Conformance (ExternalAddonPortLike & OutboundPrivacyPort)', () => {
  it('defaults OFF with ERR_AIRLOCK_EGRESS_DISABLED (HTTP 503), enforces extraAirgapEnvKeys & reservedControlPorts', async () => {
    const offAirlock = createDoor1EgressAirlock({
      reservedControlPorts: [9001, [9100, 9110]],
    });
    const addon = createAirlockExternalAddonAdapter(offAirlock);
    try {
      assert.equal(addon.isPresent(), true);
      assert.equal(addon.isEnabled(), false);
      assert.deepEqual(addon.listExternalProviders(), [...CANONICAL_EXTERNAL_RUNTIME_IDS]);

      await assert.rejects(
        () => addon.invokeExternalModel({ runtime: 'openai', prompt: 'hello' }),
        (err: unknown) =>
          err instanceof AirlockEgressDisabledError &&
          err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED &&
          err.status === 503 &&
          err.details?.['wanEgressBytes'] === 0,
      );

      // Reserved host control ports are blocked via SSRF guard
      assert.throws(
        () => addon.setToggleState({ baseUrls: { ollama: 'http://127.0.0.1:9104' } }, 'admin'),
        (err: unknown) => err instanceof ExternalSsrfDeniedError && err.ssrfBlockReason === 'reserved_port',
      );
    } finally {
      await offAirlock.close();
    }

    // Airgap locks via J_AIRLOCK_AIRGAP_LOCK and configurable extraAirgapEnvKeys
    for (const opts of [
      { env: { J_AIRLOCK_AIRGAP_LOCK: '1' } },
      { env: { HOST_CUSTOM_AIRGAP_LOCK: '1' }, extraAirgapEnvKeys: ['HOST_CUSTOM_AIRGAP_LOCK'] },
    ]) {
      const locked = createDoor1EgressAirlock(opts);
      const lockedAddon = createAirlockExternalAddonAdapter(locked);
      try {
        assert.equal(lockedAddon.getStatus().airgapLocked, true);
        assert.throws(
          () => lockedAddon.setToggleState({ masterEnabled: true }, 'admin'),
          (err: unknown) =>
            err instanceof AirlockEgressDisabledError &&
            err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED &&
            err.details?.['reasonCode'] === AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
        );
        await assert.rejects(
          () => lockedAddon.invokeExternalModel({ runtime: 'openai', prompt: 'blocked' }),
          (err: unknown) =>
            err instanceof AirlockEgressDisabledError &&
            err.details?.['reasonCode'] === AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
        );
      } finally {
        await locked.close();
      }
    }
  });

  it('invokes all 8 canonical runtimes and MCP relay through ExternalAddonPortLike with PDPL scrubbing & 403 precedence', async () => {
    const seenPrompts: string[] = [];
    let mcpSeenArgs: Record<string, unknown> | undefined;

    const transport: ExternalFetchTransport = async (url, init) => {
      const bodyStr = String(init.body ?? '');
      seenPrompts.push(bodyStr);
      if (url.includes('/api/chat')) {
        return new Response(
          `${JSON.stringify({ message: { role: 'assistant', content: 'ok-ollama' }, done: true, prompt_eval_count: 8, eval_count: 4 })}\n`,
          { status: 200, headers: { 'content-type': 'application/x-ndjson' } },
        );
      }
      if (url.includes('generativelanguage.googleapis.com')) {
        return new Response(
          `data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: 'ok-gemini' }] } }], usageMetadata: { promptTokenCount: 8, candidatesTokenCount: 4, totalTokenCount: 12 } })}\n\n`,
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        );
      }
      if (url.includes('api.anthropic.com')) {
        return new Response(
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok-anthropic' } })}\n\n`,
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        );
      }
      if (url.includes('mcp.example.com')) {
        const parsed = JSON.parse(bodyStr) as { params?: { arguments?: Record<string, unknown> } };
        mcpSeenArgs = parsed.params?.arguments;
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'mcp-ok' }] } }),
          { status: 200, headers: { 'content-type': 'application/json', 'mcp-session-id': 'mcp-seam-1' } },
        );
      }
      return new Response(
        JSON.stringify({
          choices: [{ message: { role: 'assistant', content: 'ok-chat' } }],
          usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const airlock = createDoor1EgressAirlock({
      config: { allowCloudEscalation: true, allowPrivateNetworkGateway: true },
    });
    const addon = createAirlockExternalAddonAdapter(airlock);

    try {
      // 403 Non-PRC & 403 ZATCA evaluate BEFORE ERR_AIRLOCK_EGRESS_DISABLED even while OFF
      await assert.rejects(
        () => addon.invokeExternalModel({ runtime: 'openai_compatible', baseUrl: 'https://api.deepseek.com/v1', prompt: 'hi' }),
        PRCExternalDeniedError,
      );
      await assert.rejects(
        () => addon.invokeExternalModel({ runtime: 'ollama', model: 'qwen-2.5-72b', prompt: 'hi' }),
        PRCExternalDeniedError,
      );
      await assert.rejects(
        () => addon.invokeMcpRelay({ action: 'connect', endpoint: 'https://api.deepseek.com/mcp' }),
        PRCExternalDeniedError,
      );
      await assert.rejects(
        () => addon.invokeExternalModel({ runtime: 'openai', prompt: '300000000000003', preserveCorporateZatcaVat: true, boundaryContext: 'external_egress' }),
        ZatcaExternalDeniedError,
      );

      // Rule B RBAC
      assert.throws(() => addon.setToggleState({ masterEnabled: true }, 'auditor'), AirlockForbiddenError);
      assert.throws(() => addon.setToggleState({ masterEnabled: true }, 'user'), AirlockForbiddenError);

      // MCP relay fails closed 503 before enabling
      await assert.rejects(
        () => addon.invokeMcpRelay({ action: 'list_tools', endpoint: 'https://mcp.example.com/mcp', dnsLookup: PUBLIC_DNS_MOCK, transport }),
        AirlockEgressDisabledError,
      );

      addon.setToggleState({ masterEnabled: true, enableAll: true, includeRemoteMcp: true }, 'admin');
      assert.equal(addon.isEnabled(), true);

      for (const runtimeId of ['ollama', 'lmstudio', 'openai', 'gemini', 'anthropic', 'grok', 'openai_compatible'] as const) {
        const res = await addon.invokeExternalModel({
          runtime: runtimeId,
          apiKey: 'test-token',
          prompt: `Check citizen 1099000001 on ${runtimeId}`,
          dnsLookup: runtimeId === 'ollama' || runtimeId === 'lmstudio' || runtimeId === 'openai_compatible'
            ? LOCAL_DNS_MOCK
            : PUBLIC_DNS_MOCK,
          transport,
        });
        assert.ok(res.text.length > 0);
      }

      const mcpRes = await addon.invokeMcpRelay({
        action: 'call_tool',
        endpoint: 'https://mcp.example.com/mcp',
        toolName: 'echo_safe',
        toolArgs: { citizen: '1099000001' },
        dnsLookup: PUBLIC_DNS_MOCK,
        transport,
      });
      assert.equal(mcpRes.ok, true);
      assert.equal(JSON.stringify(mcpSeenArgs).includes('1099000001'), false);
      assert.equal(seenPrompts.every((p) => !p.includes('1099000001')), true);

      // Anti-cannibalization checks
      assert.equal('acpCore' in addon, false);
      assert.equal('invokeAcpBridge' in addon, false);
      assert.equal('setDistillationAttestation' in addon, false);
      assert.equal('getDistillationAttestations' in addon, false);
    } finally {
      await airlock.close();
    }
  });

  it('proves Mode 1 PiiSessionVault-first -> secondaryRedactor ordering, re-entrancy safety, Mode 2 detectSpans, and RAM wipe', async () => {
    const sample =
      'Citizen 1099000001 Iqama 2099000002 IBAN SA0000000000000000000001 Phone +966550000001 VAT 300000000000003 Arabic ١٠٩٩٠٠٠٠٠١ Name Dr. Khalid Al-Mansoor';

    let secondaryCalls = 0;
    const stack = createStackedOutboundPrivacyPort({
      wireAliasFormat: 'canonical',
      stackingMode: 'mode1',
      secondaryRedactor: (text) => {
        secondaryCalls += 1;
        const scrubbedText = text.replace(/Dr\. Khalid Al-Mansoor/g, '[REDACTED_PERSON]');
        return {
          scrubbedText,
          totalRedactions: scrubbedText === text ? 0 : 1,
          mode: 'STRICT_PDPL_EXPORT_MODE',
          latencyMs: 0.1,
          boundaryContext: 'external_egress',
        };
      },
    });
    assert.equal(stack.vault instanceof PiiSessionVault, true);

    const { scrubbedText, telemetry } = await stack.scrubOutboundText(sample);
    assert.equal(secondaryCalls, 1);
    assert.equal(telemetry.placeholderIntegrity, 'verified');
    assert.ok(telemetry.tokensMinted >= 5);
    assert.equal(scrubbedText.includes('1099000001'), false);
    assert.equal(scrubbedText.includes('2099000002'), false);
    assert.equal(scrubbedText.includes('SA0000000000000000000001'), false);
    assert.equal(scrubbedText.includes('+966550000001'), false);
    assert.equal(scrubbedText.includes('300000000000003'), false);
    assert.equal(scrubbedText.includes('١٠٩٩٠٠٠٠٠١'), false);
    assert.equal(scrubbedText.includes('Dr. Khalid Al-Mansoor'), false);
    assert.equal(scrubbedText.includes('[REDACTED_PERSON]'), true);

    const restored = stack.detokenizeInboundInRam(scrubbedText, { strict: true });
    assert.equal(restored.includes('1099000001'), true);
    assert.equal(restored.includes('2099000002'), true);
    assert.equal(restored.includes('SA0000000000000000000001'), true);
    assert.equal(restored.includes('+966550000001'), true);
    assert.equal(restored.includes('300000000000003'), true);
    assert.equal(restored.includes('[REDACTED_PERSON]'), true);

    // OutboundPrivacyPort adapter conformance + re-entrancy guard when bound back to itself
    const privacyPort: OutboundPrivacyPort = createAirlockOutboundPrivacyAdapter(stack);
    assert.throws(() => privacyPort.assertNonPrcTarget('http://[::ffff:114.114.114.114]/v1', 'endpoint'), PRCExternalDeniedError);
    assert.throws(
      () => privacyPort.assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: true, boundaryContext: 'external_egress' }),
      ZatcaExternalDeniedError,
    );
    stack.setExternalPort(privacyPort);
    const reentrantOut = await stack.scrubOutboundText('Citizen 1099000001');
    assert.equal(reentrantOut.scrubbedText.includes('1099000001'), false);

    // Corruption guard fails closed
    stack.setExternalPort({
      scrubForOutbound: (t) => ({
        scrubbedText: t.replace(/pii_ref:[a-f0-9]{16}/, 'pii_ref:DEAD'),
        totalRedactions: 1,
        mode: 'IDE_WORKSPACE_MODE',
        latencyMs: 0,
        boundaryContext: 'external_egress',
      }),
      assertNonPrcTarget() {},
      assertZatcaVatEgressPolicy() {},
    });
    await assert.rejects(() => stack.scrubOutboundText('Citizen 1099000001'), PiiHandleCorruptedError);

    const aliasTbl = new SessionHandleAliasTable({ format: 'short_checksummed', categoryResolver: () => 'national_id' });
    const wire = aliasTbl.toWireHandle('pii_ref:0123456789abcdef');
    assert.throws(() => aliasTbl.toCanonicalValue(`${wire.slice(0, -1)}Z`, { strict: true }), PiiHandleCorruptedError);

    const wiped = await stack.wipeAirlockSessionRam();
    assert.equal(wiped.wiped, true);
    assert.equal(wiped.secretAllZeroBytes, true);
    assert.equal(stack.vault.size, 0);
  });
});
