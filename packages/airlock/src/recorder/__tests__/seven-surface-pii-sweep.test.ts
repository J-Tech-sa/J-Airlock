// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { PiiSessionVault, toAsciiDigits } from '@j-tech-sa/taac';
import { SqliteWalUndoLedger } from '@j-tech-sa/taac/node';
import { PdplUnmaskedPiiError } from '../../schema/index.js';
import {
  SEVEN_PII_SURFACES,
  assertZeroPiiSevenSurfaces,
  assertZeroRawPiiInRecord,
  assertZeroRawPiiInText,
  createJFlightRecorder,
  destroy as destroyRecorder,
  recordEvent,
  scrubRecordWithZeroPiiPipeline,
  scrubTextWithZeroPiiPipeline,
  sweepErrorObjectForPii,
  sweepFileForPii,
  sweepSevenSurfaces,
  sweepTextForPii,
} from '../index.js';
import { generateSovereignProofPack } from '../../report/index.js';

const CANARIES: readonly string[] = [
  '1099000001',
  '2099000002',
  '١٠٩٩٠٠٠٠٠١',
  'SA0000000000000000000001',
  '+966550000001',
  '300000000000003',
  '١٠٩٩٠٠٠٠٠٠',
  '٢٠٩٩٠٠٠٠٠٨',
  '٣٠٠٠٠٠٠٠٠٠٠٠٠٠٣',
  'operator.synthetic@example.invalid',
];

function assertNoRawNeedles(err: unknown, needles: readonly string[]): void {
  assert.ok(err instanceof PdplUnmaskedPiiError);
  assert.equal(err.code, 'ERR_PDPL_UNMASKED_PII');
  const serialized = `${err.message}\n${err.field}\n${err.categories.join(',')}`;
  for (const needle of needles) {
    assert.equal(serialized.includes(needle), false, `Error leaked raw canary needle: ${needle}`);
  }
}

describe('7-Surface Zero-PII Sweep across SqliteWalUndoLedger, FlightRecorder, ProofPack & Negative Controls', () => {
  it('sweeps 7/7 surfaces clean (active WAL + DB + audit.jsonl + summary.json + stdout + stderr + errors)', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-7surf-'));
    const dbPath = path.join(tmpDir, 'airlock-ledger.db');
    const walPath = `${dbPath}-wal`;
    const packDir = path.join(tmpDir, 'proof-pack');
    const undoLedger = new SqliteWalUndoLedger({ dbPath });
    const vault = new PiiSessionVault();
    let ledgerClosed = false;

    try {
      const scrubbedUndo = scrubRecordWithZeroPiiPipeline(
        {
          national_id: '1099000001',
          iqama: '٢٠٩٩٠٠٠٠٠٨',
          iban: 'SA0000000000000000000001',
          zatcaTin: '300000000000003',
          phone: '+966550000001',
          email: 'operator.synthetic@example.invalid',
          secret: 'sk-proj-0123456789abcdef9876',
        },
        { vault, includeCorporateTin: true, knownCanaries: CANARIES },
      );

      await undoLedger.recordUndo({
        undoToken: 'undo_clean_1',
        tenantId: 'tenant-clean',
        callerId: 'operator-clean',
        toolId: 'j-airlock.report',
        executionId: 'exec-clean-1',
        createdAtMs: Date.now(),
        status: 'ACTIVE',
        undoData: scrubbedUndo as Record<string, unknown>,
        receiptData: { status: 'COMMITTED' },
      });

      await generateSovereignProofPack({
        outputDir: packDir,
        profileId: 'saudi-sme',
        reportId: 'PROOF-7SURF-001',
      });

      const stdoutChunks = [
        scrubTextWithZeroPiiPipeline('Operator 1099000001 VAT 300000000000003 IBAN SA0000000000000000000001', { vault }),
      ];
      const stderrChunks = [
        scrubTextWithZeroPiiPipeline('Blocked +966550000001 token Bearer tok_0123456789abcdef_secret', { vault }),
      ];
      const scrubbedErr = new Error(
        scrubTextWithZeroPiiPipeline('Rejected operator.synthetic@example.invalid on ٤٠٠٠ SAR', { vault }),
      );

      const walSt = await stat(walPath);
      assert.ok(walSt.size > 0, 'Expected active uncheckpointed *.db-wal file');

      const report = await sweepSevenSurfaces({
        dbPaths: [dbPath],
        dbWalPaths: [walPath],
        jsonlPaths: [path.join(packDir, '.jflight/audit.jsonl')],
        jsonPaths: [path.join(packDir, 'summary.json'), path.join(packDir, '.jflight/gate-receipts.json')],
        stdoutChunks,
        stderrChunks,
        errors: [scrubbedErr],
        knownCanaries: CANARIES,
        includeCorporateTin: true,
      });

      assert.equal(report.clean, true);
      assert.equal(report.totalFindings, 0);
      for (const s of SEVEN_PII_SURFACES) {
        assert.ok(report.surfaces[s].bytesScanned > 0, `Expected non-empty bytesScanned for ${s}`);
      }
      assertZeroPiiSevenSurfaces(report, { requireNonEmptySurfaces: true });

      await undoLedger.close();
      ledgerClosed = true;
      const postCloseDb = await sweepFileForPii(dbPath, 'db', { knownCanaries: CANARIES, includeCorporateTin: true });
      assert.ok(postCloseDb.bytesScanned > 0);
      assert.equal(postCloseDb.findingCount, 0);
    } finally {
      if (!ledgerClosed) await undoLedger.close().catch(() => undefined);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('catches raw PII / secrets on all 7 surfaces (negative controls) and fails closed in FlightRecorder', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-7neg-'));
    try {
      const cleanJsonl = path.join(tmpDir, 'clean.jsonl');
      const cleanJson = path.join(tmpDir, 'clean.json');
      await writeFile(cleanJsonl, `${JSON.stringify({ ok: true, ref: 'pii_ref:0123456789abcdef' })}\n`, 'utf8');
      await writeFile(cleanJson, `${JSON.stringify({ status: 'OK', committedAtUnixMs: 1766000000005 })}\n`, 'utf8');

      // 1. db (checkpointed SQLite)
      const dirtyDbPath = path.join(tmpDir, 'dirty.db');
      const dirtyDb = new SqliteWalUndoLedger({ dbPath: dirtyDbPath });
      await dirtyDb.recordUndo({
        undoToken: 'undo_neg_db', tenantId: 't', callerId: 'c', toolId: 't', executionId: 'e1',
        createdAtMs: Date.now(), status: 'ACTIVE', undoData: { nid: '1099000001', vat: '300000000000003' }, receiptData: { ok: true },
      });
      await dirtyDb.close();
      const dbRep = await sweepSevenSurfaces({
        dbPaths: [dirtyDbPath], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [], knownCanaries: CANARIES, includeCorporateTin: true,
      });
      assert.ok(dbRep.surfaces.db.findingCount > 0);
      assert.throws(() => assertZeroPiiSevenSurfaces(dbRep), (err) => { assertNoRawNeedles(err, ['1099000001', '300000000000003']); return true; });

      // 2. db_wal (active uncheckpointed WAL)
      const walDbPath = path.join(tmpDir, 'dirty-wal.db');
      const walDb = new SqliteWalUndoLedger({ dbPath: walDbPath });
      try {
        await walDb.recordUndo({
          undoToken: 'undo_neg_wal', tenantId: 't', callerId: 'c', toolId: 't', executionId: 'e2',
          createdAtMs: Date.now(), status: 'ACTIVE', undoData: { iban: 'SA0000000000000000000001', ar: '١٠٩٩٠٠٠٠٠١' }, receiptData: { ok: true },
        });
        const walRep = await sweepSevenSurfaces({
          dbPaths: [walDbPath], dbWalPaths: [`${walDbPath}-wal`], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
          stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [], knownCanaries: CANARIES, includeCorporateTin: true,
        });
        assert.ok(walRep.surfaces.db_wal.findingCount > 0);
        assert.throws(() => assertZeroPiiSevenSurfaces(walRep), (err) => { assertNoRawNeedles(err, ['SA0000000000000000000001', '١٠٩٩٠٠٠٠٠١']); return true; });
      } finally {
        await walDb.close();
      }

      // 3. jsonl
      const dirtyJsonl = path.join(tmpDir, 'dirty.jsonl');
      const skLeak = 'sk-proj-0123456789abcdef9876';
      await writeFile(dirtyJsonl, `${JSON.stringify({ iban: 'SA0380000000608010167519', key: skLeak })}\n`, 'utf8');
      const jsonlRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [dirtyJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [], knownCanaries: CANARIES,
      });
      assert.ok(jsonlRep.surfaces.jsonl.findingCount >= 2);
      assert.throws(() => assertZeroPiiSevenSurfaces(jsonlRep), (err) => { assertNoRawNeedles(err, ['SA0380000000608010167519', skLeak]); return true; });

      // 4. json
      const dirtyJson = path.join(tmpDir, 'dirty.json');
      await writeFile(dirtyJson, JSON.stringify({ nid: '١٠٩٩٠٠٠٠٠٠', email: 'operator.synthetic@example.invalid' }), 'utf8');
      const jsonRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [dirtyJson],
        stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [], knownCanaries: CANARIES,
      });
      assert.ok(jsonRep.surfaces.json.findingCount >= 2);
      assert.throws(() => assertZeroPiiSevenSurfaces(jsonRep), (err) => { assertNoRawNeedles(err, ['١٠٩٩٠٠٠٠٠٠', 'operator.synthetic@example.invalid']); return true; });

      // 5. stdout (cross-chunk split + Bearer)
      const bearerLeak = 'Bearer tok_0123456789abcdef_secret';
      const outRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['Citizen 10990', '00001 ', bearerLeak], stderrChunks: ['ok'], errors: [], knownCanaries: CANARIES,
      });
      assert.ok(outRep.surfaces.stdout.findingCount >= 2);
      assert.throws(() => assertZeroPiiSevenSurfaces(outRep), (err) => { assertNoRawNeedles(err, ['1099000001', bearerLeak]); return true; });

      // 6. stderr
      const awsLeak = 'AKIAIOSFODNN7EXAMPLE';
      const errOutRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['ok'], stderrChunks: [`vat=300000000000003 aws=${awsLeak}`], errors: [], knownCanaries: CANARIES, includeCorporateTin: true,
      });
      assert.ok(errOutRep.surfaces.stderr.findingCount >= 2);
      assert.throws(() => assertZeroPiiSevenSurfaces(errOutRep), (err) => { assertNoRawNeedles(err, ['300000000000003', awsLeak]); return true; });

      // 7. error (nested cause, details, cyclic ref, JWT, PEM)
      const jwtLeak = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig';
      const pemLeak = '-----BEGIN PRIVATE KEY-----';
      const cause = new Error(`Raw ٢٠٩٩٠٠٠٠٠٨ ${toAsciiDigits('١٠٩٩٠٠٠٠٠٠')} ${pemLeak}`);
      const rootErr = new Error('Phone +966550000001', { cause }) as Error & { details?: Record<string, unknown> };
      rootErr.details = { auth: jwtLeak };
      rootErr.details['self'] = rootErr;
      const errObjRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [rootErr], knownCanaries: CANARIES,
      });
      assert.ok(errObjRep.surfaces.error.findingCount >= 4);
      assert.throws(() => assertZeroPiiSevenSurfaces(errObjRep), (err) => {
        assertNoRawNeedles(err, ['+966550000001', '٢٠٩٩٠٠٠٠٠٨', '1099000000', jwtLeak, pemLeak]);
        return true;
      });

      const emptyRep = await sweepSevenSurfaces({
        dbPaths: [], dbWalPaths: [], jsonlPaths: [cleanJsonl], jsonPaths: [cleanJson],
        stdoutChunks: ['ok'], stderrChunks: ['ok'], errors: [],
      });
      assert.throws(() => assertZeroPiiSevenSurfaces(emptyRep, { requireNonEmptySurfaces: true }));

      assert.throws(() => assertZeroRawPiiInText('TIN 300000000000003', 'tin', { includeCorporateTin: true }), PdplUnmaskedPiiError);
      assert.throws(() => assertZeroRawPiiInRecord({ nested: { nid: '1099000000' } }), PdplUnmaskedPiiError);
      const textHit = sweepTextForPii('Ref pii_ref:0123456789abcdef raw ١٠٩٩٠٠٠٠٠١', 'json', 'u.json', { knownCanaries: CANARIES });
      assert.equal(textHit.findingCount, 1);
      assert.equal(sweepErrorObjectForPii([new Error('Clean status')]).findingCount, 0);

      const rec = await createJFlightRecorder({ filePath: path.join(tmpDir, 'flight/audit.jsonl'), scrubBeforeAppend: false });
      try {
        await assert.rejects(
          () =>
            recordEvent(rec, {
              questionId: 'q1', modelTopOption: 'allow', humanSelectedOption: 'allow', language: 'en', domain: 'zatca',
              contextSnippet: 'Unmasked 1099000000 and 300000000000003',
            }),
          PdplUnmaskedPiiError,
        );
      } finally {
        destroyRecorder(rec);
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
