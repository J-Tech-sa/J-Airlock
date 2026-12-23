#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * J-Airlock OSS Standards, Brand, Link/TOC, Workflow SHA & Zero-Leak Gates.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CANONICAL_LICENSE_BYTES = 11357;
const CANONICAL_LICENSE_SHA256 = 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4';
const MAX_AGENTS_BYTES = 16000;

const EXPECTED_BRAND_PNGS = [
  ['logo-cyan.png', 51338, 'c7e2e8f3498d657e8073d143a9140b9557b8c0647539eef6bc0be6cab08f04b6'],
  ['logo-cyan-rev.png', 51049, '0aedbbbc4c9ea6cd9d8e03730084866d83515f1509dd123546ea849c25b99a88'],
  ['logo-black.png', 48793, '632d3db27ef59115ff19c491238e42b3ae05ca89b4bb20e74a2bc50dc89dc7a5'],
  ['logo-white.png', 49164, 'c661c0cceff6f0e6e50c5a7b58410428d51cc8f545678375c599efd1e810a608'],
];
const REQUIRED_BADGES = [
  'badge-license.svg',
  'badge-node.svg',
  'badge-typescript.svg',
  'badge-packages.svg',
  'badge-wan.svg',
];
const REQUIRED_MARKS = ['J-Tech', 'J-Airlock', 'J-TaaC', 'J-Decision', 'J-Sigma', 'J-Agent', 'J-Star', 'J-Cyber'];
const PINNED_ACTION_SHAS = new Map([
  ['actions/checkout', '3d3c42e5aac5ba805825da76410c181273ba90b1'],
  ['pnpm/action-setup', '73e46992e05b19abd31f2f3c20e0e7370d762115'],
  ['actions/setup-node', '8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce'],
  ['github/codeql-action/init', '536ab0cf61cdc964bbc218ac93b5274e7c297b2c'],
  ['github/codeql-action/analyze', '536ab0cf61cdc964bbc218ac93b5274e7c297b2c'],
  ['anchore/sbom-action', 'dfcb83b97731532d72be422cbc51ee64adb6fd56'],
  ['actions/upload-artifact', 'cf430e030ddbb5b0abf93d22962f4752f3646cd9'],
  ['actions/download-artifact', '9000827ccba6bdab643e8b6fd33ac0654aef8333'],
  ['actions/attest-build-provenance', '4d101475d8b20a2381f78447822ac1eab6504dd8'],
]);

const SKIP_DIRS = new Set(['node_modules', 'dist', '.test-dist', '.tarballs', '.git']);
const TEXT_EXTS = new Set(['.md', '.txt', '.json', '.yml', '.yaml', '.svg', '.ts', '.tsx', '.mjs', '.js', '.css', '.html']);

// Constructed dynamically so this script remains self-clean
const BANNED_STATUTE_RE = new RegExp(`\\bArt(?:icle|\\.)\\s*${'3'}${'3'}\\b`, 'i');
const MACHINE_PATH_RE = new RegExp(`\\/(?:${['work', 'space'].join('')}|${['ho', 'me'].join('')})\\/`, 'i');
const BANNED_RULE_CODE_RE = new RegExp('\\b' + ['Ru', 'le'].join('') + '\\s+[A-Z]\\b');
const BANNED_INTERNAL_ID_RE = new RegExp('\\b' + ['SD', 'AIA'].join('') + '[-\\s]?P\\d+\\b', 'i');
const BANNED_AGENTS_TERMS = [
  ['S', 'O', 'T', '/'].join(''),
  ['Pha', 'ses', '/'].join(''),
  ['Busi', 'ness', '/'].join(''),
  ['Market', 'ing', '/'].join(''),
  ['/', 'sw', 'arm'].join(''),
  ['Central', ' Control'].join(' '),
  ['Wa', 've'].join(''),
  ['Rule', ' R'].join(''),
  ['Rule', ' D'].join(''),
  ['Rule', ' W'].join(''),
  ['Gate', '-J'].join(''),
  ['/', 'work', 'space', '/'].join(''),
  ['/', 'ho', 'me', '/'].join(''),
];

function walkRepo(dirAbs, out = []) {
  if (!fs.existsSync(dirAbs)) return out;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) walkRepo(full, out);
    else if (entry.isFile()) out.push({ abs: full, rel: path.relative(ROOT, full).split(path.sep).join('/') });
  }
  return out;
}

function sha256File(abs) {
  return crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
}

function checkLicensesAndManifests(errors) {
  for (const rel of ['LICENSE', 'packages/airlock/LICENSE', 'packages/airlock-ui/LICENSE', 'packages/airlock-cli/LICENSE']) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) { errors.push(`ERR_LICENSE_MISSING: ${rel}`); continue; }
    const size = fs.statSync(abs).size;
    const digest = sha256File(abs);
    if (size !== CANONICAL_LICENSE_BYTES || digest !== CANONICAL_LICENSE_SHA256) {
      errors.push(`ERR_LICENSE_MISMATCH: ${rel} (${size} B, sha256:${digest})`);
    }
  }
  const rootPkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  if ('packageManager' in rootPkg) errors.push('ERR_ROOT_PACKAGE_MANAGER_FORBIDDEN');
  for (const pkgName of ['airlock', 'airlock-ui', 'airlock-cli']) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'packages', pkgName, 'package.json'), 'utf8'));
    if (!String(pkg.scripts?.prepublishOnly ?? '').includes('npm_execpath')) {
      errors.push(`ERR_PREPUBLISH_GUARD_MISSING: packages/${pkgName}/package.json must check npm_execpath`);
    }
  }
}

function checkBrandAssets(errors) {
  const brandDir = path.join(ROOT, 'brand', 'assets');
  for (const [name, expectedSize, expectedSha] of EXPECTED_BRAND_PNGS) {
    const abs = path.join(brandDir, name);
    if (!fs.existsSync(abs)) { errors.push(`ERR_BRAND_PNG_MISSING: ${name}`); continue; }
    const size = fs.statSync(abs).size;
    const digest = sha256File(abs);
    if (size !== expectedSize || digest !== expectedSha) {
      errors.push(`ERR_BRAND_PNG_MISMATCH: ${name} (${size} B, sha256:${digest})`);
    }
  }
  for (const badge of REQUIRED_BADGES) {
    const abs = path.join(brandDir, badge);
    if (!fs.existsSync(abs)) { errors.push(`ERR_BADGE_MISSING: ${badge}`); continue; }
    const raw = fs.readFileSync(abs, 'utf8');
    if (/https?:\/\/(?!www\.w3\.org\/2000\/svg)/i.test(raw)) errors.push(`ERR_BADGE_EXTERNAL_URL: ${badge}`);
    if (new RegExp(`<${'kbd'}\\b`, 'i').test(raw)) errors.push(`ERR_BADGE_KBD: ${badge}`);
    if (!raw.includes('role="img"') || !raw.includes('<title>')) errors.push(`ERR_BADGE_A11Y: ${badge}`);
    if (!raw.includes('height="20"')) errors.push(`ERR_BADGE_HEIGHT: ${badge}`);
  }
}

function checkGovernanceAndAgents(errors) {
  const agentsPath = path.join(ROOT, 'AGENTS.md');
  if (!fs.existsSync(agentsPath)) { errors.push('ERR_AGENTS_MISSING'); return; }
  const agentsBytes = fs.statSync(agentsPath).size;
  if (agentsBytes > MAX_AGENTS_BYTES) errors.push(`ERR_AGENTS_TOO_LARGE: ${agentsBytes} > ${MAX_AGENTS_BYTES}`);
  const agentsRaw = fs.readFileSync(agentsPath, 'utf8');
  for (const term of BANNED_AGENTS_TERMS) {
    if (agentsRaw.toLowerCase().includes(term.toLowerCase())) {
      errors.push(`ERR_AGENTS_LEAK: AGENTS.md contains banned term "${term}"`);
    }
  }
  if (BANNED_STATUTE_RE.test(agentsRaw)) errors.push('ERR_AGENTS_STATUTE_LEAK: AGENTS.md');

  for (const reqDoc of ['TRADEMARKS.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'NOTICE', 'README.md', 'README.ar.md', 'packages/airlock/NOTICE', 'packages/airlock-ui/NOTICE', 'packages/airlock-cli/NOTICE']) {
    if (!fs.existsSync(path.join(ROOT, reqDoc))) errors.push(`ERR_GOVERNANCE_DOC_MISSING: ${reqDoc}`);
  }
  for (const markDoc of ['TRADEMARKS.md', 'NOTICE', 'AGENTS.md', 'CONTRIBUTING.md']) {
    const abs = path.join(ROOT, markDoc);
    if (!fs.existsSync(abs)) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    for (const mark of REQUIRED_MARKS) {
      if (!raw.includes(mark)) errors.push(`ERR_BRAND_MARK_MISSING: ${markDoc} missing "${mark}"`);
    }
  }
}

function checkWorkflowsAndCodeql(errors) {
  const wfDir = path.join(ROOT, '.github', 'workflows');
  const seenActions = new Set();
  for (const name of ['ci.yml', 'codeql.yml', 'release.yml']) {
    const abs = path.join(wfDir, name);
    if (!fs.existsSync(abs)) { errors.push(`ERR_WORKFLOW_MISSING: ${name}`); continue; }
    const raw = fs.readFileSync(abs, 'utf8');
    if (raw.includes('--prefer-offline')) errors.push(`ERR_WORKFLOW_PREFER_OFFLINE: ${name}`);
    for (const m of raw.matchAll(/uses:\s*([^\s#]+)/g)) {
      const ref = m[1];
      const atIdx = ref.indexOf('@');
      if (atIdx === -1) { errors.push(`ERR_WORKFLOW_UNPINNED: ${name} uses ${ref}`); continue; }
      const action = ref.slice(0, atIdx);
      const sha = ref.slice(atIdx + 1);
      if (!/^[0-9a-f]{40}$/.test(sha)) { errors.push(`ERR_WORKFLOW_UNPINNED_SHA: ${name} uses ${ref}`); continue; }
      const expected = PINNED_ACTION_SHAS.get(action);
      if (!expected || sha !== expected) {
        errors.push(`ERR_WORKFLOW_SHA_MISMATCH: ${name} ${action}@${sha}`);
      } else {
        seenActions.add(action);
      }
    }
    if (name === 'release.yml' && !raw.includes('include-hidden-files: true')) {
      errors.push('ERR_RELEASE_UPLOAD_HIDDEN_FILES: release.yml must set include-hidden-files: true');
    }
  }
  for (const action of PINNED_ACTION_SHAS.keys()) {
    if (!seenActions.has(action)) errors.push(`ERR_WORKFLOW_ACTION_UNUSED: ${action}`);
  }
  const codeqlPath = path.join(ROOT, '.github', 'codeql', 'codeql-config.yml');
  if (!fs.existsSync(codeqlPath)) {
    errors.push('ERR_CODEQL_CONFIG_MISSING');
  } else {
    const raw = fs.readFileSync(codeqlPath, 'utf8');
    if (!/paths:\s*\r?\n\s*-\s*packages\s*\r?\n\s*-\s*scripts/.test(raw)) {
      errors.push('ERR_CODEQL_PATHS_INVALID: expected paths [packages, scripts]');
    }
  }
}

function gfmSlug(heading) {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[`*_~]/g, '')
    .replace(/<[^>]+>/g, '')
    .replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, '')
    .trim()
    .replace(/ /g, '-');
}

function stripFencesAndExtractHeadings(raw) {
  const nonFence = [];
  const slugs = new Set();
  const counts = new Map();
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of raw.split(/\r?\n/)) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0];
      const len = fm[1].length;
      if (!fenceChar) { fenceChar = ch; fenceLen = len; continue; }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) { fenceChar = ''; fenceLen = 0; continue; }
    }
    if (fenceChar) continue;
    nonFence.push(line);
    const hm = line.match(/^#{1,6}\s+(.+?)\s*#*$/);
    if (hm) {
      const base = gfmSlug(hm[1]);
      if (!base) continue;
      const seen = counts.get(base) ?? 0;
      counts.set(base, seen + 1);
      slugs.add(seen === 0 ? base : `${base}-${seen}`);
    }
  }
  return { prose: nonFence.join('\n').replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, ''), slugs };
}

function checkMarkdownLinks(files, errors) {
  const headingCache = new Map();
  const getSlugs = (abs) => {
    if (!headingCache.has(abs)) {
      headingCache.set(abs, stripFencesAndExtractHeadings(fs.readFileSync(abs, 'utf8')).slugs);
    }
    return headingCache.get(abs);
  };
  for (const f of files.filter((x) => x.rel.endsWith('.md'))) {
    const { prose } = stripFencesAndExtractHeadings(fs.readFileSync(f.abs, 'utf8'));
    if (new RegExp(`<${'kbd'}\\b|data-shortcut=|aria-keyshortcuts=`, 'i').test(prose)) {
      errors.push(`ERR_MD_SHORTCUT_MARKUP: ${f.rel}`);
    }
    for (const m of prose.matchAll(/!?\[[^\]]*\]\(([^)\n]+)\)/g)) {
      let target = m[1].trim().replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, '').trim();
      if (target.startsWith('<') && target.endsWith('>')) target = target.slice(1, -1).trim();
      if (!target || /^(?:https?:|mailto:|tel:|data:)/i.test(target)) continue;
      const hashIdx = target.indexOf('#');
      const filePart = hashIdx >= 0 ? target.slice(0, hashIdx) : target;
      const anchor = hashIdx >= 0 ? decodeURIComponent(target.slice(hashIdx + 1)) : '';
      const resolved = filePart ? path.resolve(path.dirname(f.abs), filePart) : f.abs;
      if (!fs.existsSync(resolved)) {
        errors.push(`ERR_BROKEN_MD_LINK: ${f.rel} -> ${target}`);
        continue;
      }
      if (anchor && resolved.endsWith('.md') && !getSlugs(resolved).has(anchor.toLowerCase())) {
        errors.push(`ERR_BROKEN_MD_ANCHOR: ${f.rel} -> ${target}`);
      }
    }
  }
}

function checkRepoHygieneAndStatutes(files, errors, notes) {
  for (const f of files) {
    const ext = path.extname(f.rel);
    const base = path.basename(f.rel);
    if (!TEXT_EXTS.has(ext) && base !== 'NOTICE' && base !== 'LICENSE' && base !== 'Dockerfile') continue;
    const raw = fs.readFileSync(f.abs, 'utf8');
    if (BANNED_STATUTE_RE.test(raw)) errors.push(`ERR_BANNED_STATUTE_LEAK: ${f.rel}`);
    if (f.rel !== 'scripts/verify-oss-gates.mjs') {
      if (BANNED_RULE_CODE_RE.test(raw)) errors.push(`ERR_INTERNAL_RULE_CODE_LEAK: ${f.rel}`);
      if (BANNED_INTERNAL_ID_RE.test(raw)) errors.push(`ERR_INTERNAL_ID_LEAK: ${f.rel}`);
    }
    if (MACHINE_PATH_RE.test(raw)) {
      if (f.rel === 'pnpm-workspace.yaml' || f.rel === 'pnpm-lock.yaml') {
        notes.push(`NOTE_PRIVATE_STAGED_FILE_REF: ${f.rel} contains local file override (strip before public push)`);
      } else if (f.rel.includes('/__tests__/')) {
        const sanitized = raw.replaceAll(`'/${['ho', 'me'].join('')}/airlock'`, "'<synthetic-home>'");
        if (MACHINE_PATH_RE.test(sanitized)) {
          errors.push(`ERR_MACHINE_PATH_LEAK: ${f.rel}`);
        } else {
          notes.push(`NOTE_SYNTHETIC_TEST_HOME: ${f.rel} uses synthetic env fixture path`);
        }
      } else {
        errors.push(`ERR_MACHINE_PATH_LEAK: ${f.rel}`);
      }
    }
  }
  try {
    const trackedTgz = execFileSync('git', ['ls-files', '*.tgz'], { cwd: ROOT, encoding: 'utf8' }).trim();
    if (trackedTgz) errors.push(`ERR_TRACKED_TGZ: ${trackedTgz.replace(/\n/g, ', ')}`);
  } catch {
    notes.push('NOTE_GIT_LS_FILES_SKIPPED');
  }
}

function main() {
  const errors = [];
  const notes = [];
  const files = walkRepo(ROOT);

  checkLicensesAndManifests(errors);
  checkBrandAssets(errors);
  checkGovernanceAndAgents(errors);
  checkWorkflowsAndCodeql(errors);
  checkMarkdownLinks(files, errors);
  checkRepoHygieneAndStatutes(files, errors, notes);

  for (const n of notes) console.log(n);
  for (const e of errors) console.error(e);
  console.log(
    JSON.stringify({
      gate: 'verify-oss-gates',
      status: errors.length === 0 ? 'PASS' : 'FAIL',
      filesScanned: files.length,
      errors: errors.length,
      notes: notes.length,
    }, null, 2),
  );
  if (errors.length > 0) process.exit(1);
}

main();
