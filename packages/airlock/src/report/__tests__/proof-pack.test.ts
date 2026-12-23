// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { InMemoryUndoLedger, createRuntime } from '@j-tech-sa/taac';
import { ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES } from '@j-tech-sa/decision-taac';
import {
  codeSeg,
  createAuditVerifyTool,
  createProofPackReportTool,
  createProofPackToolRegistry,
  formatInlineCodeBdi,
  generateSovereignProofPack,
  renderProofPackHtml,
  renderProofPackSummaryMarkdown,
  renderTextSegmentsHtml,
  renderTextSegmentsMarkdown,
  runOneBitTamperSelfTest,
  textSeg,
  verifySovereignProofPack,
} from '../index.js';

const JARGON_CS = ['AST', 'DAG', 'DDL', 'JCS', 'NDJSON', 'MRL', 'UDS', 'BPE', 'WAL'];
const JARGON_CI = ['Tarjan', 'Myers diff', 'QVAC', 'SIMD', 'Synthesis', 'synthesized', 'GBNF', 'Float64', 'FP64', 'HMAC', 'TOCTOU', 'Bitmask', 'AsyncLocalStorage', 'KV cache', 'POSIX', 'mTLS', 'LoRA', 'DPO', 'EWC', 'SQLite', 'Wasm'];
const BANNED_STATUTE_RE = new RegExp('\\bArt(?:icle|\\.)\\s*3' + '3\\b|المادة\\s*(?:3' + '3|٣' + '٣)', 'i');
const AR_PHONETICS = /(?:جاي|جي)[\s-]*(?:تك|تيك|إيرلوك|ايرلوك|سيجما|تاسك|ديسيجن|أيجنت|ايجنت|سايبر|ستار)|(?:أوبن|اوبن)[\s-]*كلو/;

function scanJargonTerms(text: string): string[] {
  const hits: string[] = [];
  for (const t of JARGON_CS) if (new RegExp(`\\b${t.replace(/\s+/g, '\\s+')}\\b`).test(text)) hits.push(t);
  for (const t of JARGON_CI) if (new RegExp(`\\b${t.replace(/\s+/g, '\\s+')}\\b`, 'i').test(text)) hits.push(t);
  return hits;
}

describe('Sovereign Proof Pack, Hybrid ML-DSA-65 Audit Verification & 6-Vector Tamper Self-Test', () => {
  it('generates zero-PII bilingual Proof Pack with scrubbed neutral IDs, passes offline verify & 6/6 tamper vectors', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-pp-test-'));
    const packDir = path.join(tmpDir, 'proof-pack');
    try {
      const res = await generateSovereignProofPack({
        outputDir: packDir,
        profileId: 'saudi-sme',
        reportId: 'PROOF-TEST-001',
      });
      assert.equal(res.publicKeyBytes, ML_DSA_65_PUBLIC_KEY_BYTES);
      assert.equal(res.signatureBytes, ML_DSA_65_SIGNATURE_BYTES);

      const jflightStat = await stat(path.join(packDir, '.jflight'));
      assert.equal(jflightStat.mode & 0o007, 0);
      assert.equal(jflightStat.mode & 0o777, 0o700);

      const verifyRes = await verifySovereignProofPack(packDir);
      assert.equal(verifyRes.ok, true);
      assert.equal(verifyRes.exitCode, 0);
      assert.equal(verifyRes.piiFindings, 0);
      assert.ok(verifyRes.entriesVerified >= 3);
      assert.ok(verifyRes.gateReceiptsVerified >= 1);

      const tamperReport = await runOneBitTamperSelfTest(packDir);
      assert.equal(tamperReport.ok, true);
      assert.equal(tamperReport.totalVectors, 6);
      assert.equal(tamperReport.passedVectors, 6);
      for (const vec of tamperReport.vectors) {
        assert.equal(vec.rejected, true, `Expected tamper vector ${vec.id} to reject`);
        assert.equal(vec.exitCode, 1);
      }

      const [enHtml, arHtml, summaryMd, summaryJson, auditJsonl] = await Promise.all([
        readFile(path.join(packDir, 'proof-pack.en.html'), 'utf8'),
        readFile(path.join(packDir, 'proof-pack.ar.html'), 'utf8'),
        readFile(path.join(packDir, 'summary.md'), 'utf8'),
        readFile(path.join(packDir, 'summary.json'), 'utf8'),
        readFile(path.join(packDir, '.jflight/audit.jsonl'), 'utf8'),
      ]);

      const legacyEgressCode = ['503', 'NO', 'WEIGHTS'].join('_');
      const legacyTrvId = '#TRV' + '-204';
      const legacyHtlId = '#HTL' + '-882';
      for (const [label, html] of [['en', enHtml], ['ar', arHtml]] as const) {
        assert.ok(html.includes('http-equiv="Content-Security-Policy"'), `${label}: missing CSP meta`);
        assert.equal(/<style[\s>]/i.test(html), false, `${label}: inline <style> forbidden`);
        assert.equal(/\sstyle=/i.test(html), false, `${label}: inline style= forbidden`);
        assert.equal(/url\(["']?data:/i.test(html), false, `${label}: data: URI forbidden`);
        assert.equal(/<kbd[\s>]|data-shortcut=|aria-keyshortcuts=/i.test(html), false, `${label}: keyboard shortcut markup forbidden`);
        assert.equal(/\.(?:jt-composer|jt-user-msg|jt-textarea|jt-login-split|jt-btn-login)\b/.test(html), false);
        assert.ok(html.includes('logo-cyan-rev.png') && html.includes('logo-cyan.png'), `${label}: missing logo lockup`);
        const footerMatch = html.match(/<footer class="pp-footer">[\s\S]*?<\/footer>/);
        assert.ok(footerMatch && !footerMatch[0].replace(/alt="J-Tech"/g, '').toLowerCase().includes('j-tech'));
        assert.equal(BANNED_STATUTE_RE.test(html), false, `${label}: banned statutory article`);
        assert.equal(AR_PHONETICS.test(html), false, `${label}: AR phonetics forbidden`);
        assert.deepEqual(scanJargonTerms(html), [], `${label}: internal jargon leak`);
        assert.equal(html.includes('`'), false, `${label}: raw Markdown backtick forbidden`);
        assert.equal(html.includes('<bdi dir="ltr"><code class="jt-mono">0.0 B WAN</code></bdi>'), true, `${label}: expected structured WAN code span`);
        assert.equal(html.includes('<bdi dir="ltr"><code class="jt-mono">Ed25519 + ML-DSA-65</code></bdi>'), true, `${label}: expected structured custody code span`);
        assert.equal(html.includes('ERR_AIRLOCK_EGRESS_DISABLED'), true, `${label}: expected scrubbed egress error code`);
        assert.equal(html.includes('#POL-204'), true, `${label}: expected neutral #POL-204`);
        assert.equal(html.includes('#REW-198'), true, `${label}: expected neutral #REW-198`);
        assert.equal(html.includes('#REW-882'), true, `${label}: expected neutral #REW-882`);
        assert.equal(html.includes(legacyEgressCode), false, `${label}: legacy egress code must be scrubbed`);
        assert.equal(html.includes(legacyTrvId), false, `${label}: legacy travel id must be scrubbed`);
        assert.equal(html.includes(legacyHtlId), false, `${label}: legacy hotel id must be scrubbed`);
        assert.equal(html.includes('pii_ref:'), true, `${label}: expected masked pii_ref handles`);
      }

      assert.equal(arHtml.includes('<select id="pp-domain-select" class="jt-select" dir="rtl"'), true);
      assert.equal(enHtml.includes('<select id="pp-domain-select" class="jt-select" dir="ltr"'), true);
      assert.deepEqual(scanJargonTerms(summaryMd), []);
      assert.equal(BANNED_STATUTE_RE.test(summaryMd), false);
      assert.equal(summaryMd.includes('ERR_AIRLOCK_EGRESS_DISABLED'), true);
      assert.equal(summaryMd.includes(legacyEgressCode), false);
      assert.equal(summaryMd.includes(legacyTrvId), false);
      assert.equal(summaryMd.includes(legacyHtlId), false);
      assert.equal(summaryJson.includes('300000000000003'), false);
      assert.equal(auditJsonl.includes('1099000001'), false);
      assert.equal(auditJsonl.includes('300000000000003'), false);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects missing dirs (exitCode=2), PII injection (exitCode=1), and enforces J-TaaC RBAC', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'j-airlock-pp-rbac-'));
    try {
      const missingRes = await verifySovereignProofPack(path.join(tmpDir, 'does-not-exist'));
      assert.equal(missingRes.ok, false);
      assert.equal(missingRes.exitCode, 2);

      const packDir = path.join(tmpDir, 'pack');
      await generateSovereignProofPack({ outputDir: packDir, profileId: 'gcc-enterprise' });

      const mdPath = path.join(packDir, 'summary.md');
      const origMd = await readFile(mdPath, 'utf8');
      await writeFile(mdPath, `${origMd}\nLeaked TIN 300000000000003\n`, 'utf8');
      const dirtyRes = await verifySovereignProofPack(packDir);
      assert.equal(dirtyRes.ok, false);
      assert.equal(dirtyRes.exitCode, 1);
      assert.ok(dirtyRes.piiFindings >= 1);
      await writeFile(mdPath, origMd, 'utf8');

      await rm(path.join(packDir, 'summary.md'));
      const incompleteRes = await verifySovereignProofPack(packDir);
      assert.equal(incompleteRes.exitCode, 2);

      const registry = await createProofPackToolRegistry();
      assert.ok(registry.hasTool(createProofPackReportTool().id));
      assert.ok(registry.hasTool(createAuditVerifyTool().id));
      const runtime = createRuntime({
        registry,
        undoLedger: new InMemoryUndoLedger(),
        computeStateHash: async (v) => createHash('sha256').update(JSON.stringify(v)).digest('hex'),
      });

      await assert.rejects(
        () =>
          runtime.execute(
            'j-airlock.report',
            {
              tenantId: 't1',
              callerId: 'aud1',
              callerRole: 'auditor',
              idempotencyKey: 'idem-aud-report',
              ports: {},
              computeStateHash: async () => 'h1',
              nowIso: () => new Date().toISOString(),
              nowMs: () => Date.now(),
            },
            { outputDir: path.join(tmpDir, 'aud-pack') },
          ),
        (err: unknown) => (err as { code?: string; statusCode?: number }).code === 'ERR_FORBIDDEN' || (err as { status?: number }).status === 403,
      );

      const userPackDir = path.join(tmpDir, 'user-pack');
      const userCtx = {
        tenantId: 't1',
        callerId: 'usr1',
        callerRole: 'user' as const,
        idempotencyKey: 'idem-user-dry',
        ports: {},
        computeStateHash: async (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex'),
        nowIso: () => new Date().toISOString(),
        nowMs: () => Date.now(),
      };
      const dry = await runtime.dryRun('j-airlock.report', userCtx, { outputDir: userPackDir, profileId: 'strict-airgap' });
      assert.equal(dry.canExecute, true);
      const execRes = await runtime.execute(
        'j-airlock.report',
        { ...userCtx, idempotencyKey: 'idem-user-exec', dryRunApprovalToken: dry.dryRunApprovalToken },
        { outputDir: userPackDir, profileId: 'strict-airgap' },
      );
      assert.equal(execRes.data.publicKeyBytes, 1952);
      assert.equal(execRes.data.signatureBytes, 3309);

      const verifyExec = await runtime.execute(
        'j-airlock.audit-verify',
        {
          tenantId: 't1',
          callerId: 'aud1',
          callerRole: 'auditor',
          idempotencyKey: 'idem-aud-verify',
          ports: {},
          computeStateHash: async () => 'h2',
          nowIso: () => new Date().toISOString(),
          nowMs: () => Date.now(),
        },
        { packDir: userPackDir },
      );
      assert.equal(verifyExec.data.ok, true);
      assert.equal(verifyExec.data.exitCode, 0);

      await chmod(path.join(userPackDir, '.jflight'), 0o700);
      await runtime.undo(execRes.undoToken!);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('strips backticks before empty check in renderTextSegmentsMarkdown and hardens HTML/MD escaping', () => {
    // Regression for proof-pack-segments.ts strip-before-empty fix (CP-A3 carry-forward a)
    assert.equal(renderTextSegmentsMarkdown([codeSeg('`')]), '');
    assert.equal(renderTextSegmentsMarkdown([codeSeg('``')]), '');
    assert.equal(renderTextSegmentsMarkdown([codeSeg('```')]), '');
    assert.equal(renderTextSegmentsHtml([codeSeg('`')]), '');
    assert.equal(renderTextSegmentsHtml([codeSeg('``')]), '');
    assert.equal(
      renderTextSegmentsMarkdown([textSeg('prefix '), codeSeg('``'), textSeg('suffix')]),
      'prefix suffix',
    );
    assert.equal(
      renderTextSegmentsMarkdown([textSeg('ok '), codeSeg('`value`')]),
      'ok `value`',
    );

    assert.equal(
      formatInlineCodeBdi('Valid `code` tail'),
      'Valid <bdi dir="ltr"><code class="jt-mono">code</code></bdi> tail',
    );
    const singleOdd = formatInlineCodeBdi('Odd `unclosed tail');
    assert.equal(singleOdd.includes('`'), false);
    assert.equal(singleOdd.includes('<code'), false);
    assert.equal(singleOdd, 'Odd unclosed tail');

    const tripleOdd = formatInlineCodeBdi('Pair `ok` then `stray tail');
    assert.equal(tripleOdd.includes('`'), false);
    assert.equal(tripleOdd, 'Pair <bdi dir="ltr"><code class="jt-mono">ok</code></bdi> then stray tail');

    const emptyPair = formatInlineCodeBdi('Empty `` ticks');
    assert.equal(emptyPair.includes('`'), false);
    assert.equal(emptyPair.includes('<code'), false);
    assert.equal(emptyPair, 'Empty  ticks');

    const hostileInput = {
      reportId: 'PROOF-<script>x</script>`\n# INJECTED',
      profileId: 'saudi-sme',
      windowUtc: '2026-12-19 00:00–01:00 UTC',
      generatedAtIso: '2026-12-19T00:00:00.000Z',
      siemCoverage: '6/6',
      totalChecks: 1,
      verifiedCount: 1,
      stepUpCount: 0,
      blockedCount: 0,
      publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES,
      signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
      anchorManifest: {
        schemaVersion: 1 as const,
        chainId: 'chain-escape',
        startSeq: 1,
        endSeq: 1,
        genesisHash: '0'.repeat(64),
        tipEntrySha256: 'a'.repeat(64),
        tipKeyId: 'airlock-pq-test',
        tipSigAlg: 'ed25519+ml-dsa-65' as const,
        generatedAtIso: '2026-12-19T00:00:00.000Z',
      },
      ocsfSampleJson: '{"schema_profile":"ocsf-agent-v1"}',
      rows: [
        {
          id: '#XSS-<img onerror=1>`|col',
          tab: 'custody' as const,
          domain: 'custody' as const,
          tone: 'ok' as const,
          statusEn: 'OK | <b>bold</b>`',
          statusAr: 'تم | <b>نص</b>`',
          outcomeEn: 'Check `alpha` and `unmatched <svg>',
          outcomeAr: 'تحقق `alpha` و `غير مغلق <svg>',
          metricEn: '`0.0 B`',
          metricAr: '`0.0 B`',
        },
      ],
    };

    const enHtml = renderProofPackHtml('en', hostileInput);
    const arHtml = renderProofPackHtml('ar', hostileInput);
    for (const [label, html] of [['en', enHtml], ['ar', arHtml]] as const) {
      assert.equal(html.includes('`'), false, `${label}: raw backtick leaked`);
      assert.equal(html.includes('<script>'), false, `${label}: raw <script> leaked`);
      assert.equal(html.includes('<img onerror='), false, `${label}: raw <img> leaked`);
      assert.equal(html.includes('<b>'), false, `${label}: raw <b> leaked`);
      assert.equal(html.includes('<svg>'), false, `${label}: raw <svg> leaked`);
      assert.equal(html.includes('&lt;script&gt;'), true, `${label}: expected escaped script`);
      assert.equal(html.includes('&lt;img onerror=1&gt;'), true, `${label}: expected escaped img`);
      assert.equal(html.includes('&lt;b&gt;'), true, `${label}: expected escaped b`);
      assert.equal(html.includes('&lt;svg&gt;'), true, `${label}: expected escaped svg`);
    }

    const md = renderProofPackSummaryMarkdown(hostileInput);
    assert.equal(md.includes('\n# INJECTED'), false, 'summary.md heading injection must be blocked');
    const evidenceLine = md.split('\n').find((line) => line.startsWith('| `#XSS-'));
    assert.ok(evidenceLine, 'Expected escaped evidence row in summary.md');
    assert.equal(evidenceLine.split(/(?<!\\)\|/).length, 6, 'Escaped pipes must preserve 4-column Markdown row');
  });
});
