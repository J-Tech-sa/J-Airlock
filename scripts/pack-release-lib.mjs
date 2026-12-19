// SPDX-License-Identifier: Apache-2.0
/**
 * Shared helpers for deterministic J-Airlock tarball packing and auditing.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

export const CANONICAL_LICENSE_BYTES = 11357;
export const CANONICAL_LICENSE_SHA256 =
  'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4';
export const REPO_SLUG = 'J-Tech-sa/J-Airlock';
const EXPORT_CONDITION_ORDER = ['types', 'node', 'import', 'require', 'default'];

const FORBIDDEN_MACHINE_PATH_RE = new RegExp(
  `\\/(?:${['work', 'space'].join('')}|${['ho', 'me'].join('')})\\/`,
  'i',
);
const BANNED_STATUTE_RE = new RegExp(`\\bArt(?:icle|\\.)\\s*${'3'}${'3'}\\b`, 'i');
const FORBIDDEN_INTERNAL_DIRS = new Set([
  ['S', 'O', 'T'].join(''),
  ['Pha', 'ses'].join(''),
  ['Busi', 'ness'].join(''),
  ['Market', 'ing'].join(''),
]);
const SECRET_SCAN_PATTERNS = [
  {
    label: 'PEM private key block',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{24,}/,
  },
  { label: 'GitHub token', regex: new RegExp(`\\b${['gh[pousr]', '_'].join('')}[A-Za-z0-9]{20,}\\b`) },
  { label: 'GitHub fine-grained PAT', regex: new RegExp(`\\b${['github_', 'pat_'].join('')}[A-Za-z0-9_]{22,}\\b`) },
  { label: 'Google Cloud API key', regex: new RegExp(`\\b${['AI', 'za'].join('')}[0-9A-Za-z_-]{35}\\b`) },
  { label: 'Slack token', regex: new RegExp(`\\b${['xox[baprs]', '-'].join('')}[0-9A-Za-z-]{10,}\\b`) },
  { label: 'npm access token', regex: new RegExp(`\\b${['np', 'm_'].join('')}[A-Za-z0-9]{36}\\b`) },
  { label: 'AWS access key ID', regex: new RegExp(`\\b(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}\\b`) },
];

export function failPack(message) {
  throw new Error(`[pack-release] ${message}`);
}

export function walkFilesRecursively(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFilesRecursively(full, out);
    else out.push(full);
  }
  return out.sort();
}

function compareExportKeys(a, b) {
  const ia = EXPORT_CONDITION_ORDER.indexOf(a);
  const ib = EXPORT_CONDITION_ORDER.indexOf(b);
  if (ia >= 0 && ib >= 0) return ia - ib;
  if (ia >= 0) return -1;
  if (ib >= 0) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sortObjectDeterministically(value, inExports = false) {
  if (Array.isArray(value)) {
    return value.map((item) => sortObjectDeterministically(item, false));
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).sort(inExports ? compareExportKeys : undefined);
    const out = {};
    for (const key of keys) {
      out[key] = sortObjectDeterministically(value[key], key === 'exports' || inExports);
    }
    return out;
  }
  return value;
}

function stripMarkdownCode(raw) {
  const outLines = [];
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of raw.split(/\r?\n/)) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0];
      const len = fm[1].length;
      if (!fenceChar) {
        fenceChar = ch;
        fenceLen = len;
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) {
        fenceChar = '';
        fenceLen = 0;
        continue;
      }
    }
    if (!fenceChar) outLines.push(line);
  }
  return outLines.join('\n').replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, '');
}

function isRelativeUrlTarget(rawTarget) {
  let t = rawTarget.trim().replace(/\s+(?:"[^"]*"|'[^']*')\s*$/, '').trim();
  if (t.startsWith('<') && t.endsWith('>')) t = t.slice(1, -1).trim();
  if (!t || t.startsWith('#') || /^(?:https?:|mailto:|tel:|data:)/i.test(t)) return false;
  return true;
}

function rewriteTargetUrl(rawTarget, pkgRelDir, releaseTag, mode) {
  let titleSuffix = '';
  let target = rawTarget.trim();
  const titleMatch = target.match(/\s+("[^"]*"|'[^']*')\s*$/);
  if (titleMatch) {
    titleSuffix = ` ${titleMatch[1]}`;
    target = target.slice(0, titleMatch.index).trim();
  }
  const wrapped = target.startsWith('<') && target.endsWith('>');
  if (wrapped) target = target.slice(1, -1).trim();
  if (!target || target.startsWith('#') || /^(?:https?:|mailto:|tel:|data:)/i.test(target)) {
    return rawTarget;
  }
  const hashIdx = target.indexOf('#');
  const rawFile = hashIdx >= 0 ? target.slice(0, hashIdx) : target;
  const anchor = hashIdx >= 0 ? target.slice(hashIdx) : '';
  const baseDir = pkgRelDir.split(path.sep).join('/').replace(/^\/+|\/+$/g, '');
  const resolved = path.posix.normalize(path.posix.join(baseDir, rawFile));
  if (resolved.startsWith('..') || resolved.startsWith('/')) {
    failPack(`README target "${rawTarget}" escapes repository root from "${pkgRelDir}"`);
  }
  const rewritten =
    mode === 'raw'
      ? `https://raw.githubusercontent.com/${REPO_SLUG}/${releaseTag}/${resolved}${anchor}`
      : `https://github.com/${REPO_SLUG}/blob/${releaseTag}/${resolved}${anchor}`;
  return `${wrapped ? `<${rewritten}>` : rewritten}${titleSuffix}`;
}

export function verifyPackedReadmeText(readmeRaw, releaseTag) {
  const stripped = stripMarkdownCode(readmeRaw);
  for (const m of stripped.matchAll(/!\[[^\]]*\]\(([^)\n]+)\)/g)) {
    if (isRelativeUrlTarget(m[1])) failPack(`Packed README.md has relative image URL: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/(?<!!)(?<!\\)\[(?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*\]\(([^)\n]+)\)/g)) {
    if (isRelativeUrlTarget(m[1])) failPack(`Packed README.md has relative link URL: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/\b(?:href|src)=["']([^"']+)["']/gi)) {
    if (isRelativeUrlTarget(m[1])) failPack(`Packed README.md has relative HTML target: ${m[1]}`);
  }
  for (const m of stripped.matchAll(/\bsrcset=["']([^"']+)["']/gi)) {
    for (const cand of m[1].split(',')) {
      const url = cand.trim().split(/\s+/)[0];
      if (url && isRelativeUrlTarget(url)) failPack(`Packed README.md has relative srcset target: ${url}`);
    }
  }
  const mainRe = new RegExp(
    `https?:\\/\\/(?:github\\.com\\/${REPO_SLUG}\\/(?:blob|raw|tree)\\/main\\/|raw\\.githubusercontent\\.com\\/${REPO_SLUG}\\/main\\/)`,
    'i',
  );
  if (mainRe.test(stripped)) {
    failPack('Packed README.md must not point to /main/ URLs (expected immutable release tag)');
  }
  const expectedLogo = `https://raw.githubusercontent.com/${REPO_SLUG}/${releaseTag}/brand/assets/logo-cyan.png`;
  const expectedLic = `https://github.com/${REPO_SLUG}/blob/${releaseTag}/LICENSE`;
  if (!readmeRaw.includes(expectedLogo)) failPack(`Packed README.md missing logo URL: ${expectedLogo}`);
  if (!readmeRaw.includes(expectedLic)) failPack(`Packed README.md missing LICENSE URL: ${expectedLic}`);
}

export function rewritePackedReadme(raw, pkgRelDir, releaseTag) {
  const out = [];
  let fenceChar = '';
  let fenceLen = 0;
  for (const line of raw.split(/\r?\n/)) {
    const fm = line.trim().match(/^(`{3,}|~{3,})(.*)$/);
    if (fm) {
      const ch = fm[1][0];
      const len = fm[1].length;
      if (!fenceChar) {
        fenceChar = ch;
        fenceLen = len;
        out.push(line);
        continue;
      }
      if (ch === fenceChar && len >= fenceLen && !fm[2].trim()) {
        fenceChar = '';
        fenceLen = 0;
        out.push(line);
        continue;
      }
    }
    if (fenceChar) {
      out.push(line);
      continue;
    }
    const spans = [];
    let masked = line.replace(/(?<!`)(`+)(?!`)([^\n]*?)(?<!`)\1(?!`)/g, (m) => {
      const id = `\uE000${spans.length}\uE001`;
      spans.push(m);
      return id;
    });
    masked = masked.replace(/\bsrcset=(["'])([^"']+)\1/gi, (_m, q, val) => {
      const parts = val.split(',').map((cand) => {
        const cm = cand.match(/^(\s*)(\S+)(\s+.*)?$/);
        return cm ? `${cm[1]}${rewriteTargetUrl(cm[2], pkgRelDir, releaseTag, 'raw')}${cm[3] ?? ''}` : cand;
      });
      return `srcset=${q}${parts.join(',')}${q}`;
    });
    masked = masked.replace(/\bsrc=(["'])([^"']+)\1/gi, (_m, q, val) => `src=${q}${rewriteTargetUrl(val, pkgRelDir, releaseTag, 'raw')}${q}`);
    masked = masked.replace(/\bhref=(["'])([^"']+)\1/gi, (_m, q, val) => `href=${q}${rewriteTargetUrl(val, pkgRelDir, releaseTag, 'blob')}${q}`);
    masked = masked.replace(/!\[([^\]]*)\]\(([^)\n]+)\)/g, (_m, alt, tgt) => `![${alt}](${rewriteTargetUrl(tgt, pkgRelDir, releaseTag, 'raw')})`);
    masked = masked.replace(
      /(?<!!)(?<!\\)\[((?:[^\[\]]|!\[[^\]]*\]\([^)\n]*\))*)\]\(([^)\n]+)\)/g,
      (_m, lbl, tgt) => `[${lbl}](${rewriteTargetUrl(tgt, pkgRelDir, releaseTag, 'blob')})`,
    );
    out.push(masked.replace(/\uE000(\d+)\uE001/g, (_m, idx) => spans[Number(idx)]));
  }
  const result = out.join('\n');
  verifyPackedReadmeText(result, releaseTag);
  return result;
}

function collectModuleSpecifiers(abs, raw, isDts, isCore) {
  const sf = ts.createSourceFile(abs, raw, ts.ScriptTarget.Latest, true);
  const specs = [];
  const visit = (n) => {
    if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      specs.push(n.moduleSpecifier.text);
    } else if (ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal)) {
      specs.push(n.argument.literal.text);
    } else if (ts.isCallExpression(n) && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) {
      if (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === 'require')) {
        specs.push(n.arguments[0].text);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  if (isCore && specs.some((s) => s === '@j-tech-sa/taac-ui' || s.startsWith('@j-tech-sa/taac-ui/'))) {
    failPack(`Core dist file "${abs}" references @j-tech-sa/taac-ui`);
  }
  return specs;
}

export function auditUnpackedPackageDir(pkgDir, spec) {
  const allFiles = walkFilesRecursively(pkgDir);
  for (const abs of allFiles) {
    const rel = path.relative(pkgDir, abs).replace(/\\/g, '/');
    const buf = fs.readFileSync(abs);
    if (buf.subarray(0, 8192).includes(0)) continue;
    const text = buf.toString('utf8');
    if (FORBIDDEN_MACHINE_PATH_RE.test(text)) failPack(`${spec.name} file "${rel}" leaks machine-local path`);
    if (BANNED_STATUTE_RE.test(text)) failPack(`${spec.name} file "${rel}" leaks banned statutory reference`);
    for (const { label, regex } of SECRET_SCAN_PATTERNS) {
      if (regex.test(text)) failPack(`${spec.name} file "${rel}" contains potential ${label}`);
    }
  }
  const distDir = path.join(pkgDir, 'dist');
  for (const abs of walkFilesRecursively(distDir).filter((f) => f.endsWith('.js') || f.endsWith('.d.ts'))) {
    const rel = path.relative(pkgDir, abs).replace(/\\/g, '/');
    const raw = fs.readFileSync(abs, 'utf8');
    const isDts = abs.endsWith('.d.ts');
    const specs = collectModuleSpecifiers(abs, raw, isDts, spec.name === '@j-tech-sa/airlock');
    for (const modSpec of specs) {
      if (!modSpec.startsWith('./') && !modSpec.startsWith('../')) continue;
      let target = path.resolve(path.dirname(abs), modSpec);
      if (isDts && target.endsWith('.js')) target = `${target.slice(0, -3)}.d.ts`;
      const relToDist = path.relative(distDir, target);
      if (relToDist.startsWith('..') || path.isAbsolute(relToDist) || !fs.existsSync(target)) {
        failPack(`${spec.name} file "${rel}" has broken/escaping import "${modSpec}"`);
      }
    }
  }
}

function assertTarEntryHygiene(entries, verboseList, entrySet, spec) {
  for (const entry of entries) {
    const segs = entry.split('/').filter(Boolean);
    const topChild = segs[1] ?? '';
    if (
      segs.some((s) => /^\.env(?:\.|$)/i.test(s)) ||
      /^package\/README\..+\.md$/i.test(entry) ||
      topChild === 'src' ||
      segs.includes('tests') ||
      segs.includes('__tests__') ||
      segs.includes('benchmarks') ||
      segs.includes('examples') ||
      segs.includes(['AGENTS', 'md'].join('.')) ||
      segs.some((s) => FORBIDDEN_INTERNAL_DIRS.has(s)) ||
      entry.endsWith('.map')
    ) {
      failPack(`${spec.name} tarball leaked forbidden entry: ${entry}`);
    }
  }
  for (const req of spec.requiredEntries) {
    if (!entrySet.has(req)) failPack(`${spec.name} tarball missing required asset/entry: ${req}`);
  }
  if (spec.cliBinEntry) {
    const line = verboseList.find((l) => l.endsWith(` ${spec.cliBinEntry}`));
    if (!line || !line.startsWith('-rwxr-xr-x')) {
      failPack(`${spec.name} ${spec.cliBinEntry} expected mode 0755 (-rwxr-xr-x), got: ${line ?? 'missing'}`);
    }
  }
}

function assertPackedManifest(packedPkg, entrySet, spec) {
  if (packedPkg.name !== spec.name || packedPkg.license !== 'Apache-2.0' || packedPkg.private === true) {
    failPack(`Invalid metadata in ${spec.name} packed package.json`);
  }
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
    for (const [dep, ver] of Object.entries(packedPkg[field] ?? {})) {
      if (typeof ver === 'string' && (ver.includes('workspace:') || ver.startsWith('file:'))) {
        failPack(`${spec.name} leaked non-registry ref "${dep}: ${ver}" in ${field}`);
      }
      if (spec.name === '@j-tech-sa/airlock' && dep === '@j-tech-sa/taac-ui') {
        failPack(`${spec.name} must not declare @j-tech-sa/taac-ui in ${field}`);
      }
    }
  }
  for (const [sub, exp] of Object.entries(packedPkg.exports ?? {})) {
    for (const cond of ['types', 'import', 'default']) {
      const val = exp?.[cond];
      if (typeof val !== 'string' || !entrySet.has(`package/${val.replace(/^\.\//, '')}`)) {
        failPack(`${spec.name} exports["${sub}"].${cond} missing from tarball: ${val}`);
      }
    }
  }
  if (spec.assertManifest) spec.assertManifest(packedPkg);
}

export function auditPackedTarball(tgzPath, spec) {
  const entries = execFileSync('tar', ['-tzf', tgzPath], { encoding: 'utf8' })
    .split('\n').map((l) => l.trim()).filter(Boolean);
  const verboseList = execFileSync('tar', ['-tvzf', tgzPath], { encoding: 'utf8' })
    .split('\n').map((l) => l.trim()).filter(Boolean);
  const entrySet = new Set(entries);
  assertTarEntryHygiene(entries, verboseList, entrySet, spec);

  const licBuf = execFileSync('tar', ['-xzOf', tgzPath, 'package/LICENSE']);
  const licSha = crypto.createHash('sha256').update(licBuf).digest('hex');
  if (licBuf.byteLength !== CANONICAL_LICENSE_BYTES || licSha !== CANONICAL_LICENSE_SHA256) {
    failPack(`${spec.name} LICENSE mismatch (${licBuf.byteLength} B, sha256:${licSha})`);
  }

  const packedPkg = JSON.parse(execFileSync('tar', ['-xzOf', tgzPath, 'package/package.json'], { encoding: 'utf8' }));
  assertPackedManifest(packedPkg, entrySet, spec);

  const packedReadme = execFileSync('tar', ['-xzOf', tgzPath, 'package/README.md'], { encoding: 'utf8' });
  verifyPackedReadmeText(packedReadme, `v${packedPkg.version}`);

  const buf = fs.readFileSync(tgzPath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const sri = `sha512-${crypto.createHash('sha512').update(buf).digest('base64')}`;
  return { entries, sizeBytes: buf.byteLength, sha256, sri, packedPkg };
}
