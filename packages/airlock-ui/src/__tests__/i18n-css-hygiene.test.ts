// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CONSOLE_I18N,
  RULE_W_CI_TERMS,
  RULE_W_CS_TERMS,
  escapeHtml,
  formatI18nTemplate,
  renderBidiText,
  scanUiTextHygiene,
} from '../i18n.js';

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const SRC_DIR = path.join(PKG_ROOT, 'src');
const STYLES_DIR = path.join(SRC_DIR, 'styles');
const PART0607_RE = /\.jt-composer|\.jt-user-msg|\.jt-textarea|\.jt-login-split|\.jt-btn-login/;
const DATA_URI_RE = /url\(\s*["']?data:/i;
const BANNED_ART_RE = new RegExp('\\bArt(?:icle|\\.)\\s*3' + '3\\b|المادة\\s*(?:3' + '3|٣' + '٣)', 'i');
const KEYBOARD_TRAP_RE = /<kbd\b|\bkeydown\b|data-shortcut|aria-keyshortcuts/i;

const BANNED_DEMO_LITERALS = [
  ['#TRV', '-204'].join(''),
  ['#HTL', '-882'].join(''),
  ['tx_trv', '_204'].join(''),
  ['tx_htl', '_882'].join(''),
  ['%23TRV', '-204'].join(''),
  ['#TRV', '-198'].join(''),
  ['#INV', '-511'].join(''),
  ['#EXP', '-309'].join(''),
  ['#MCP', '-114'].join(''),
  ['#H', '-91'].join(''),
  ['#F', '-44'].join(''),
  ['#C', '-12'].join(''),
  ['3,200', ' SAR'].join(''),
  ['30000000', '0000003'].join(''),
  ['109900', '0001'].join(''),
  ['209900', '0002'].join(''),
  ['Travel-Rewind', ' Console'].join(''),
] as const;

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') { out.push(value); return; }
  if (Array.isArray(value)) { for (const item of value) collectStrings(item, out); return; }
  if (value && typeof value === 'object') { for (const v of Object.values(value)) collectStrings(v, out); }
}

async function listSrcFiles(dir: string, out: string[]): Promise<void> {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) await listSrcFiles(full, out);
    else if (entry.isFile()) out.push(full);
  }
}

describe('@j-tech-sa/airlock-ui CSS, Assets, i18n, UI Text & Zero-Demo Hygiene', () => {
  it('verifies CSS layer files <= 400 LOC, jt-taac-bridge.css 50-65 LOC, no Geist, SPDX, and zero banned selectors', async () => {
    const cssFiles = ['jt-tokens.css', 'jt-base.css', 'jt-chrome.css', 'jt-components.css', 'jt-taac-bridge.css'];
    for (const file of cssFiles) {
      const content = await readFile(path.join(STYLES_DIR, file), 'utf8');
      const lines = content.trimEnd().split(/\r?\n/).length;
      assert.ok(content.startsWith('/* SPDX-License-Identifier: Apache-2.0 */'), `${file} missing SPDX header`);
      assert.ok(lines <= 400, `${file} exceeds 400 LOC (${lines})`);
      assert.equal(PART0607_RE.test(content), false, `${file} leaked Part 06/07 selector`);
      assert.equal(DATA_URI_RE.test(content), false, `${file} contains data: URI`);
      assert.equal(BANNED_ART_RE.test(content), false, `${file} leaked banned statutory article`);
      assert.deepEqual(scanUiTextHygiene(content, 'en'), [], `${file} triggered hygiene violation`);
      if (file === 'jt-base.css') assert.equal(content.includes('Geist'), false, 'jt-base.css must not reference Geist');
      if (file === 'jt-taac-bridge.css') {
        assert.ok(lines >= 50 && lines <= 65, `jt-taac-bridge.css must be 50-65 LOC (got ${lines})`);
        assert.equal(content.includes('--taac-'), false);
        assert.equal(content.includes('@layer jt.components'), true);
      }
    }
    const tokensCss = await readFile(path.join(STYLES_DIR, 'jt-tokens.css'), 'utf8');
    assert.equal(tokensCss.includes('--jt-brand-ink: #0369A1'), true);
    assert.equal(tokensCss.includes('--jt-ink-3: #7A7A7A'), true);
  });

  it('verifies offline brand PNGs and OFL-1.1 woff2 font files exist and geist-latin.woff2 is absent', async () => {
    const assets = [
      'assets/brand/logo-cyan.png',
      'assets/brand/logo-cyan-rev.png',
      'assets/fonts/inter-latin.woff2',
      'assets/fonts/inter-OFL.txt',
      'assets/fonts/alexandria-arabic.woff2',
      'assets/fonts/alexandria-latin.woff2',
      'assets/fonts/alexandria-OFL.txt',
      'assets/fonts/jetbrains-mono-latin.woff2',
      'assets/fonts/jetbrains-mono-OFL.txt',
    ];
    for (const rel of assets) {
      const info = await stat(path.join(PKG_ROOT, rel));
      assert.ok(info.isFile() && info.size > 0, `Missing or empty asset: ${rel}`);
    }
    const fonts = await readdir(path.join(PKG_ROOT, 'assets', 'fonts'));
    assert.equal(fonts.includes('geist-latin.woff2'), false, 'geist-latin.woff2 must not be bundled');
  });

  it('enforces EN/AR key parity, formatI18nTemplate, plain-language copy, Latin brand marks, and XSS-safe bidi escaping', () => {
    assert.equal(RULE_W_CS_TERMS.length, 9);
    assert.equal(RULE_W_CI_TERMS.length, 21);
    assert.deepEqual(Object.keys(CONSOLE_I18N.en).sort(), Object.keys(CONSOLE_I18N.ar).sort());
    assert.equal(CONSOLE_I18N.en.roles.admin, 'admin (40)');
    assert.equal(CONSOLE_I18N.ar.roles.admin, 'admin (40)');

    for (const locale of ['en', 'ar'] as const) {
      const strings: string[] = [];
      collectStrings(CONSOLE_I18N[locale], strings);
      for (const s of strings) {
        assert.deepEqual(scanUiTextHygiene(s, locale), [], `i18n.${locale} hygiene violation in "${s}"`);
      }
    }
    assert.equal(formatI18nTemplate('Review {{{amount}}} for {id}', { amount: '500 SAR', id: '#ACT-1' }), 'Review {{500 SAR}} for #ACT-1');
    assert.equal(escapeHtml(`<img src="x" onerror='y'>&`), '&lt;img src=&quot;x&quot; onerror=&#39;y&#39;&gt;&amp;');
    assert.equal(renderBidiText('Amount {{500 SAR}} & <script>'), 'Amount <bdi dir="ltr">500 SAR</bdi> &amp; &lt;script&gt;');

    const negArticle = 'Art' + 'icle 3' + '3';
    assert.ok(scanUiTextHygiene(negArticle, 'en').some((h) => h.startsWith('Legal:')));
    assert.ok(scanUiTextHygiene('Uses ' + RULE_W_CS_TERMS[8] + ' and ' + RULE_W_CI_TERMS[19], 'en').length >= 2);
    assert.ok(scanUiTextHygiene('SAR cap leak', 'ar').some((h) => h.startsWith('ArLeak:')));
    assert.ok(scanUiTextHygiene('Sign In', 'en').includes('Scope:Sign In'));
  });

  it('guarantees zero hardcoded demo IDs, zero keyboard-shortcut traps, and zero banned statute across src/', async () => {
    const files: string[] = [];
    await listSrcFiles(SRC_DIR, files);
    assert.ok(files.length >= 10);
    for (const abs of files) {
      const rel = path.relative(SRC_DIR, abs);
      const text = await readFile(abs, 'utf8');
      assert.equal(BANNED_ART_RE.test(text), false, `${rel} leaked banned statutory article`);
      if (!rel.endsWith('i18n-css-hygiene.test.ts')) {
        assert.equal(KEYBOARD_TRAP_RE.test(text), false, `${rel} violates zero keyboard-shortcut prohibition`);
      }
      for (const lit of BANNED_DEMO_LITERALS) {
        assert.equal(text.includes(lit), false, `${rel} contains banned demo literal`);
      }
    }
  });
});
