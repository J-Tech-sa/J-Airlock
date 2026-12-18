// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  PiiHandleCorruptedError,
  ZatcaExternalDeniedError,
  type OutboundPrivacyPort,
} from '../../schema/index.js';
import type { ExternalFetchTransport } from '../../policy/index.js';
import { SessionHandleAliasTable, verifyShortChecksummedSyntax } from '../alias-table.js';
import { createStackedOutboundPrivacyPort } from '../privacy-stack.js';
import { AirlockToggleStore } from '../toggle-store.js';
import { streamActiveExternalModel } from '../router-stream.js';

describe('PiiSessionVault Stacking, Wire Alias Bijection, Streamed RAM Detokenization & Wipe', () => {
  it('supports canonical, short_unchecksummed, and short_checksummed bijective alias round-trips and fails closed on corruption', () => {
    const canonRef = 'pii_ref:0123456789abcdef';
    const iqamaRef = 'pii_ref:fedcba9876543210';

    const tableCanon = new SessionHandleAliasTable({ format: 'canonical' });
    assert.equal(tableCanon.toWireValue(canonRef), canonRef);
    assert.equal(tableCanon.toCanonicalValue(canonRef, { strict: true }), canonRef);
    assert.throws(
      () => tableCanon.toCanonicalValue('pii_ref:012345', { strict: true }),
      PiiHandleCorruptedError,
    );

    const tableShort = new SessionHandleAliasTable({
      format: 'short_unchecksummed',
      categoryResolver: (h) => (h === canonRef ? 'national_id' : 'iqama'),
    });
    assert.equal(tableShort.toWireHandle(canonRef), '@NID_01');
    assert.equal(tableShort.toWireHandle(iqamaRef), '@IQM_01');
    assert.equal(tableShort.toCanonicalValue({ id: '@NID_01' }, { strict: true }).id, canonRef);

    const tableChk = new SessionHandleAliasTable({
      format: 'short_checksummed',
      categoryResolver: (h) => (h === canonRef ? 'national_id' : 'saudi_iban'),
    });
    const w1 = tableChk.toWireHandle(canonRef);
    const w2 = tableChk.toWireHandle(iqamaRef);
    assert.match(w1, /^@NID_[0-9A-HJKMNP-TV-Z]+_[0-9A-HJKMNP-TV-Z]{2}$/);
    assert.ok(w1.length >= 9 && w1.length <= 11);
    assert.equal(verifyShortChecksummedSyntax(w1), true);
    assert.equal(tableChk.toWireHandle(canonRef), w1);

    const nested = { passenger: { nid: w1, payouts: [{ iban: w2 }] } };
    const restored = tableChk.toCanonicalValue(nested, { strict: true });
    assert.equal(restored.passenger.nid, canonRef);
    assert.equal(restored.passenger.payouts[0]!.iban, iqamaRef);

    // Tampered checksum, truncated alias, forbidden Crockford char, and unknown alias all throw 400 PiiHandleCorruptedError
    const badCheck = `${w1.slice(0, -1)}${w1.endsWith('0') ? '1' : '0'}`;
    assert.throws(() => tableChk.toCanonicalValue(badCheck, { strict: true }), PiiHandleCorruptedError);
    assert.throws(() => tableChk.toCanonicalValue(w1.slice(0, -1), { strict: true }), PiiHandleCorruptedError);
    assert.throws(() => tableChk.toCanonicalValue('@NID_1_O7', { strict: true }), PiiHandleCorruptedError);
    assert.throws(() => tableChk.toCanonicalValue('@NID_1_K7', { strict: true }), PiiHandleCorruptedError);

    tableChk.zero();
    assert.equal(tableChk.size(), 0);
    assert.throws(() => tableChk.toCanonicalValue(w1, { strict: true }), PiiHandleCorruptedError);
  });

  it('scrubs ASCII & Arabic-Indic Saudi PDPL entities reversibly and enforces Mode 1 placeholder preservation + secondaryRedactor', async () => {
    const mockCatchAllPort: OutboundPrivacyPort = {
      scrubForOutbound(text) {
        const scrubbed = text.replace(/CONFIDENTIAL_MARKER/g, '[REDACTED_CONTEXT]');
        return {
          scrubbedText: scrubbed,
          totalRedactions: scrubbed === text ? 0 : 1,
          mode: 'STRICT_PDPL_EXPORT_MODE',
          latencyMs: 0.1,
          boundaryContext: 'external_egress',
        };
      },
      assertNonPrcTarget() {},
      assertZatcaVatEgressPolicy() {},
    };

    const stack = createStackedOutboundPrivacyPort({
      wireAliasFormat: 'short_checksummed',
      externalPort: mockCatchAllPort,
      stackingMode: 'mode1',
    });

    const rawInput = {
      note: 'Citizen ١٠٢٣٤٥٦٧٨٩ resident ٢١٢٣٤٥٦٧٨٩ phone +٩٦٦٥٠١٢٣٤٥٦٧ email user١٢@example.com tin ٣١٠١٢٣٤٥٦٧٨٩٠١٣ iban SA0380000000608010167519 CONFIDENTIAL_MARKER',
    };

    const { scrubbedPayload, telemetry } = await stack.scrubOutboundPayload(rawInput);
    assert.equal(telemetry.placeholderIntegrity, 'verified');
    assert.ok(telemetry.tokensMinted >= 6);
    assert.equal(scrubbedPayload.note.includes('1023456789'), false);
    assert.equal(scrubbedPayload.note.includes('١٠٢٣٤٥٦٧٨٩'), false);
    assert.equal(scrubbedPayload.note.includes('2123456789'), false);
    assert.equal(scrubbedPayload.note.includes('SA0380000000608010167519'), false);
    assert.equal(scrubbedPayload.note.includes('310123456789013'), false);
    assert.equal(scrubbedPayload.note.includes('user١٢@example.com'), false);
    assert.equal(scrubbedPayload.note.includes('[REDACTED_CONTEXT]'), true);
    assert.match(scrubbedPayload.note, /@NID_[0-9A-HJKMNP-TV-Z]+_[0-9A-HJKMNP-TV-Z]{2}/);

    const inRam = stack.detokenizeInboundInRam(scrubbedPayload, { strict: true });
    assert.equal(inRam.note.includes('1023456789'), true);
    assert.equal(inRam.note.includes('SA0380000000608010167519'), true);

    // Generic secondaryRedactor hook runs as Pass 2 after PiiSessionVault while preserving vault handles
    const secondaryStack = createStackedOutboundPrivacyPort({
      wireAliasFormat: 'canonical',
      stackingMode: 'mode1',
      secondaryRedactor: (text) => {
        const next = text.replace(/Dr\. Khalid Al-Mansoor/g, '[REDACTED_PERSON]');
        return {
          scrubbedText: next,
          totalRedactions: next === text ? 0 : 1,
          mode: 'STRICT_PDPL_EXPORT_MODE',
          latencyMs: 0.1,
          boundaryContext: 'external_egress',
        };
      },
    });
    const secOut = await secondaryStack.scrubOutboundText('Citizen 1023456789 with Dr. Khalid Al-Mansoor');
    assert.equal(secOut.scrubbedText.includes('[REDACTED_PERSON]'), true);
    assert.equal(secOut.scrubbedText.includes('1023456789'), false);
    assert.equal(secondaryStack.detokenizeInboundInRam(secOut.scrubbedText).includes('1023456789'), true);

    // ZATCA preservation blocked on external egress
    await assert.rejects(
      () => stack.scrubOutboundText('310123456789013', { preserveCorporateZatcaVat: true }),
      ZatcaExternalDeniedError,
    );

    // Mode 1 placeholder corruption guard MUST fail closed
    const corruptingPort: OutboundPrivacyPort = {
      scrubForOutbound(text) {
        return {
          scrubbedText: text.replace(/pii_ref:[a-f0-9]{16}/, 'pii_ref:CORRUPTED'),
          totalRedactions: 1,
          mode: 'IDE_WORKSPACE_MODE',
          latencyMs: 0.1,
          boundaryContext: 'external_egress',
        };
      },
      assertNonPrcTarget() {},
      assertZatcaVatEgressPolicy() {},
    };
    stack.setExternalPort(corruptingPort);
    await assert.rejects(
      () => stack.scrubOutboundText('Citizen 1023456789'),
      PiiHandleCorruptedError,
    );

    const wiped = await stack.wipeAirlockSessionRam();
    assert.equal(wiped.wiped, true);
    assert.equal(wiped.secretAllZeroBytes, true);
  });

  it('supports Mode 2 detectSpans() injecting reversible non-secret spans while redacting secret spans', async () => {
    const mode2Port: OutboundPrivacyPort = {
      scrubForOutbound(text) {
        return {
          scrubbedText: text,
          totalRedactions: 0,
          mode: 'IDE_WORKSPACE_MODE',
          latencyMs: 0,
          boundaryContext: 'external_egress',
        };
      },
      assertNonPrcTarget() {},
      assertZatcaVatEgressPolicy() {},
      detectSpans(text) {
        const spans: Array<{
          start: number;
          end: number;
          category: string;
          originalText: string;
          reversible?: boolean | undefined;
        }> = [];
        const nameIdx = text.indexOf('Tariq Al-Harbi');
        if (nameIdx >= 0) {
          spans.push({
            start: nameIdx,
            end: nameIdx + 'Tariq Al-Harbi'.length,
            category: 'name',
            originalText: 'Tariq Al-Harbi',
            reversible: true,
          });
        }
        const secretIdx = text.indexOf('sk_live_secret_token_999');
        if (secretIdx >= 0) {
          spans.push({
            start: secretIdx,
            end: secretIdx + 'sk_live_secret_token_999'.length,
            category: 'API_SECRET',
            originalText: 'sk_live_secret_token_999',
            reversible: false,
          });
        }
        return spans;
      },
    };

    const stack = createStackedOutboundPrivacyPort({
      wireAliasFormat: 'short_checksummed',
      externalPort: mode2Port,
      stackingMode: 'mode2',
    });

    const { scrubbedText } = await stack.scrubOutboundText(
      'Traveler Tariq Al-Harbi (ID 1023456789) key sk_live_secret_token_999',
    );
    assert.equal(scrubbedText.includes('Tariq Al-Harbi'), false);
    assert.equal(scrubbedText.includes('1023456789'), false);
    assert.equal(scrubbedText.includes('sk_live_secret_token_999'), false);
    assert.equal(scrubbedText.includes('[REDACTED_SECRET]'), true);
    assert.match(scrubbedText, /@NAM_[0-9A-HJKMNP-TV-Z]+_[0-9A-HJKMNP-TV-Z]{2}/);

    const restored = stack.detokenizeInboundInRam(scrubbedText, { strict: true });
    assert.equal(restored.includes('Tariq Al-Harbi'), true);
    assert.equal(restored.includes('1023456789'), true);
    assert.equal(restored.includes('sk_live_secret_token_999'), false);

    const wipe = await stack.wipeAirlockSessionRam();
    assert.equal(wipe.secretAllZeroBytes, true);
  });

  it('resolves streamed toolcall_delta strictly in RAM, scrubs tool outputs back to ai, and wipes session RAM in finally', async () => {
    const toggleStore = new AirlockToggleStore();
    toggleStore.setToggleState({ masterEnabled: true, runtimes: { ollama: true } }, 'admin');
    const stack = createStackedOutboundPrivacyPort({ wireAliasFormat: 'short_checksummed' });

    const seenCloudBodies: string[] = [];
    let turnIndex = 0;
    const transport: ExternalFetchTransport = async (_url, init) => {
      const bodyStr = String(init.body ?? '');
      seenCloudBodies.push(bodyStr);
      turnIndex += 1;

      if (turnIndex === 1) {
        const nidMatch = bodyStr.match(/@NID_[0-9A-HJKMNP-TV-Z]+_[0-9A-HJKMNP-TV-Z]{2}/);
        assert.ok(nidMatch);
        const argsStr = JSON.stringify({ nationalId: nidMatch[0] });
        const splitAt = Math.floor(argsStr.length / 2);
        return new Response(
          [
            JSON.stringify({
              message: {
                role: 'assistant',
                content: '',
                tool_calls: [{ id: 'tc_1', function: { name: 'lookup_citizen', arguments: argsStr.slice(0, splitAt) } }],
              },
              done: false,
            }),
            JSON.stringify({
              message: {
                role: 'assistant',
                content: '',
                tool_calls: [{ id: 'tc_1', function: { name: 'lookup_citizen', arguments: argsStr.slice(splitAt) } }],
              },
              done: true,
              prompt_eval_count: 10,
              eval_count: 8,
            }),
          ].join('\n'),
          { status: 200, headers: { 'content-type': 'application/x-ndjson' } },
        );
      }

      const ibanMatch = bodyStr.match(/@IBN_[0-9A-HJKMNP-TV-Z]+_[0-9A-HJKMNP-TV-Z]{2}/);
      assert.ok(ibanMatch);
      return new Response(
        JSON.stringify({
          message: { role: 'assistant', content: `Refund prepared for ${ibanMatch[0]}` },
          done: true,
          prompt_eval_count: 15,
          eval_count: 10,
        }),
        { status: 200, headers: { 'content-type': 'application/x-ndjson' } },
      );
    };

    let rawNidSeenByLocalTool = '';
    const uiDeltas: string[] = [];

    for await (const _chunk of streamActiveExternalModel({
      toggleStore,
      privacyStack: stack,
      detokenizeForLocalUi: true,
      onHumanTextDelta: (txt) => {
        uiDeltas.push(txt);
      },
      localToolExecutor: async ({ args }) => {
        const typed = args as { nationalId: string };
        rawNidSeenByLocalTool = typed.nationalId;
        return { iban: 'SA0380000000608010167519', status: 'verified' };
      },
      request: {
        runtime: 'ollama',
        prompt: 'Verify citizen 1023456789 and issue reimbursement.',
        transport,
      },
    })) {
      // Iterate stream
    }

    assert.equal(rawNidSeenByLocalTool, '1023456789');
    assert.equal(uiDeltas.join('').includes('SA0380000000608010167519'), true);
    assert.equal(seenCloudBodies.length, 2);
    for (const cloudBody of seenCloudBodies) {
      assert.equal(cloudBody.includes('1023456789'), false);
      assert.equal(cloudBody.includes('SA0380000000608010167519'), false);
    }

    // Vault and aliasTable were wiped in finally
    assert.equal(stack.vault.size, 0);
    assert.equal(stack.aliasTable.size(), 0);
  });
});
