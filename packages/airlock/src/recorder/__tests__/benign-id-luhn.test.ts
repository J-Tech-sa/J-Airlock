// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';
import { detectUnmaskedPii } from '@j-tech-sa/decision-taac';
import { PdplUnmaskedPiiError } from '../../schema/index.js';
import {
  assertZeroRawPiiInRecord,
  assertZeroRawPiiInText,
  isBenignIdentifierLuhnMatch,
  mintCleanHexToken,
  mintCleanUuid,
  scrubTextWithZeroPiiPipeline,
  sweepTextForPii,
} from '../index.js';

const EMPIRICAL_COLLISIONS: readonly string[] = [
  '67259418-5719-4225-a307-a6695b0cf3cd',
  'cc093450-0202-4826-bf31-53730e4a8fa2',
  'evt_78246215-4946-4412-99aa-f5302f4db24f',
  'undo_7602986886120648',
  'undo_cc09345002024826',
  'tok_6199571910283256',
];

const POSITIVE_PAN_MATRIX: readonly string[] = [
  '4111111111111111',
  '4532-0151-1283-0366',
  '4111 1111 1111 1111',
  '378282246310005',
  '30569309025904',
  '4222222222222',
  '{"card":"4111111111111111"}',
  'pan=undo_4111111111111111',
];

const CARD_CONTEXT_PROBES: readonly string[] = [
  '{"card_number":"tok_6199571910283256"}',
  'credit_card: 67259418-5719-4225-a307-a6695b0cf3cd',
  'cc=undo_7602986886120648',
  'undo_card_4111111111111111',
];

const PHONE_UUID_COLLISIONS: readonly string[] = [
  '96654439-0055-4c08-a5b4-bddac029a5ce',
  'evt_96654439-0055-4c08-a5b4-bddac029a5ce',
  '53532783-6f5b-4180-b35c-966521959982',
  'evt_53532783-6f5b-4180-b35c-966521959982',
  '12345678-9665-4321-8765-abcdef012345',
];

const POSITIVE_PHONE_PROBES: readonly string[] = [
  '966544390055',
  '+966544390055',
  '0550000001',
  'phone=96654439-0055-4c08-a5b4-bddac029a5ce',
  '{"mobile":"53532783-6f5b-4180-b35c-966521959982"}',
  'جوال: evt_96654439-0055-4c08-a5b4-bddac029a5ce',
];

describe('UUID & Short-Hex Luhn Benign-ID Guard', () => {
  it('suppresses seeded empirical collisions across sweep, assertZeroRawPiiInText, and ZeroPiiPipeline without mutating handles', () => {
    for (const sample of EMPIRICAL_COLLISIONS) {
      const rawMatches = detectUnmaskedPii(sample, { includeCorporateTin: true });
      assert.ok(
        rawMatches.some((m) => m.category === 'credit_card'),
        `Expected raw upstream detector to flag credit_card on collision seed: ${sample}`,
      );
      assert.equal(sweepTextForPii(sample, 'json', 'ws9').findingCount, 0);
      assert.doesNotThrow(() => assertZeroRawPiiInText(sample, 'ws9', { includeCorporateTin: true }));
      assert.doesNotThrow(() =>
        assertZeroRawPiiInRecord({ id: sample, event_uid: sample }, { includeCorporateTin: true }),
      );
      assert.equal(scrubTextWithZeroPiiPipeline(sample, { includeCorporateTin: true }), sample);
    }

    for (const pan of [...POSITIVE_PAN_MATRIX, ...CARD_CONTEXT_PROBES]) {
      const res = sweepTextForPii(pan, 'json', 'ws9-pan');
      assert.ok(res.categories.includes('credit_card'), `Expected credit_card finding for: ${pan}`);
      assert.throws(
        () => assertZeroRawPiiInText(pan, 'ws9-pan', { includeCorporateTin: true }),
        (err: unknown) => err instanceof PdplUnmaskedPiiError,
      );
      assert.throws(
        () => assertZeroRawPiiInRecord({ payload: pan }, { includeCorporateTin: true }),
        (err: unknown) => err instanceof PdplUnmaskedPiiError,
      );
    }

    assert.equal(
      isBenignIdentifierLuhnMatch('4111111111111111', { category: 'credit_card', start: 0, end: 16 }),
      false,
    );

    for (const phoneUuid of PHONE_UUID_COLLISIONS) {
      const rawMatches = detectUnmaskedPii(phoneUuid, { includeCorporateTin: true });
      assert.ok(
        rawMatches.some((m) => m.category === 'phone'),
        `Expected raw upstream detector to flag phone on collision seed: ${phoneUuid}`,
      );
      assert.equal(sweepTextForPii(phoneUuid, 'json', 'ws9-phone-uuid').findingCount, 0);
      assert.doesNotThrow(() => assertZeroRawPiiInText(phoneUuid, 'ws9-phone-uuid', { includeCorporateTin: true }));
      assert.doesNotThrow(() =>
        assertZeroRawPiiInRecord({ id: phoneUuid, event_uid: phoneUuid }, { includeCorporateTin: true }),
      );
      assert.equal(scrubTextWithZeroPiiPipeline(phoneUuid, { includeCorporateTin: true }), phoneUuid);
    }

    for (const phoneSample of POSITIVE_PHONE_PROBES) {
      const res = sweepTextForPii(phoneSample, 'json', 'ws9-phone-pos');
      assert.ok(res.categories.includes('phone'), `Expected phone finding for: ${phoneSample}`);
      assert.throws(
        () => assertZeroRawPiiInText(phoneSample, 'ws9-phone-pos', { includeCorporateTin: true }),
        (err: unknown) => err instanceof PdplUnmaskedPiiError,
      );
      assert.throws(
        () => assertZeroRawPiiInRecord({ payload: phoneSample }, { includeCorporateTin: true }),
        (err: unknown) => err instanceof PdplUnmaskedPiiError,
      );
    }
  });

  it('guarantees clean Layer-1 minting under forced collisions and 1,000 live calls', () => {
    const forcedUuid = mintCleanUuid('', () => '67259418-5719-4225-a307-a6695b0cf3cd');
    assert.match(forcedUuid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
    assert.equal(detectUnmaskedPii(forcedUuid, { includeCorporateTin: true }).length, 0);

    const forcedEvt = mintCleanUuid('evt_', () => '67259418-5719-4225-a307-a6695b0cf3cd');
    assert.match(forcedEvt, /^evt_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
    assert.equal(detectUnmaskedPii(forcedEvt, { includeCorporateTin: true }).length, 0);

    const forcedUndo = mintCleanHexToken('undo_', 16, () => '7602986886120648');
    assert.match(forcedUndo, /^undo_[0-9a-f]{16}$/i);
    assert.equal(detectUnmaskedPii(forcedUndo, { includeCorporateTin: true }).length, 0);

    for (let i = 0; i < 1_000; i += 1) {
      assert.equal(detectUnmaskedPii(mintCleanUuid(), { includeCorporateTin: true }).length, 0);
      assert.equal(detectUnmaskedPii(mintCleanUuid('evt_'), { includeCorporateTin: true }).length, 0);
      assert.equal(detectUnmaskedPii(mintCleanHexToken('undo_', 16), { includeCorporateTin: true }).length, 0);
      assert.equal(detectUnmaskedPii(mintCleanHexToken('tok_', 16), { includeCorporateTin: true }).length, 0);
    }
  });

  it('achieves 0/100,000 false positives across all 5 ID shapes in sweepTextForPii, assertZeroRawPiiInText, and assertZeroRawPiiInRecord', () => {
    const TRIALS = 100_000;
    const shapes: ReadonlyArray<{ readonly name: string; readonly make: () => string }> = [
      { name: 'randomUUID', make: () => randomUUID() },
      { name: 'evt_uuid', make: () => `evt_${randomUUID()}` },
      { name: 'undo_16hex', make: () => `undo_${randomBytes(8).toString('hex')}` },
      { name: 'tok_16hex', make: () => `tok_${randomBytes(8).toString('hex')}` },
      { name: 'tok_24hex', make: () => `tok_${randomBytes(12).toString('hex')}` },
    ];

    for (const shape of shapes) {
      let fpCount = 0;
      for (let i = 0; i < TRIALS; i += 1) {
        const id = shape.make();
        if (sweepTextForPii(id, 'json', shape.name).findingCount > 0) {
          fpCount += 1;
          continue;
        }
        try {
          assertZeroRawPiiInText(id, shape.name, { includeCorporateTin: true });
          assertZeroRawPiiInRecord({ id }, { includeCorporateTin: true });
        } catch {
          fpCount += 1;
        }
      }
      assert.equal(fpCount, 0, `Expected 0/100000 false positives for ${shape.name}, got ${fpCount}`);
    }
  });
});
