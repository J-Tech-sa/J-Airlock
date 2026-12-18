#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const ALLOWED_LICENSES = new Set([
  'Apache-2.0',
  'MIT',
  'BSD-3-Clause',
  'BSD-2-Clause',
  'ISC',
  '0BSD',
  'Unlicense',
  'CC0-1.0',
]);
const CORE_REQUIRED_PEERS = [
  '@j-tech-sa/taac',
  '@j-tech-sa/taac-http',
  '@j-tech-sa/taac-mcp',
  '@j-tech-sa/decision',
  '@j-tech-sa/decision-taac',
  '@j-tech-sa/decision-llama',
  '@j-tech-sa/sigma',
  '@duckdb/node-api',
];
const BANNED_STATUTE_RE = new RegExp(`\\bArt(?:icle|\\.)\\s*${'3'}${'3'}\\b`, 'i');
const SKIP_DIRS = new Set(['node_modules', 'dist', '.test-dist', '.git']);

function walkFiles(dirAbs, exts, out) {
  if (!fs.existsSync(dirAbs)) return;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) walkFiles(full, exts, out);
    else if (entry.isFile() && exts.has(path.extname(entry.name))) {
      out.push({ abs: full, rel: path.relative(REPO_ROOT, full).split(path.sep).join('/') });
    }
  }
}

function checkPkgLicense(pkgJsonPath, violations, seenVersions) {
  const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
  const name = pkg.name ?? pkgJsonPath;
  const version = pkg.version ?? 'unknown';
  if (!seenVersions.has(name)) seenVersions.set(name, new Set());
  seenVersions.get(name).add(version);

  const lic = typeof pkg.license === 'string' ? pkg.license : pkg.license?.type ?? '';
  if (!ALLOWED_LICENSES.has(lic)) {
    violations.push(`ERR_GATE_J_LICENSE: ${name}@${version} declares non-allowlisted license "${lic}"`);
  }
}

function collectInstalledPackages() {
  const pnpmRoot = path.join(REPO_ROOT, 'node_modules', '.pnpm');
  const violations = [];
  const seenVersions = new Map();
  let scanned = 0;

  if (!fs.existsSync(pnpmRoot)) {
    violations.push('ERR_NODE_MODULES_MISSING: Run offline pnpm install first');
    return { violations, seenVersions, scanned };
  }

  for (const storeEntry of fs.readdirSync(pnpmRoot, { withFileTypes: true })) {
    if (!storeEntry.isDirectory() || storeEntry.name === 'node_modules') continue;
    const nmDir = path.join(pnpmRoot, storeEntry.name, 'node_modules');
    if (!fs.existsSync(nmDir)) continue;
    for (const modEntry of fs.readdirSync(nmDir, { withFileTypes: true })) {
      if (modEntry.name.startsWith('.')) continue;
      if (modEntry.name.startsWith('@')) {
        const scopeDir = path.join(nmDir, modEntry.name);
        for (const sub of fs.readdirSync(scopeDir, { withFileTypes: true })) {
          const pkgJson = path.join(scopeDir, sub.name, 'package.json');
          if (fs.existsSync(pkgJson)) {
            scanned += 1;
            checkPkgLicense(pkgJson, violations, seenVersions);
          }
        }
      } else {
        const pkgJson = path.join(nmDir, modEntry.name, 'package.json');
        if (fs.existsSync(pkgJson)) {
          scanned += 1;
          checkPkgLicense(pkgJson, violations, seenVersions);
        }
      }
    }
  }
  return { violations, seenVersions, scanned };
}

function checkManifests(errors) {
  const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
  if (rootPkg.license !== 'Apache-2.0') errors.push(`ERR_ROOT_PKG_LICENSE: ${rootPkg.license}`);
  if ('packageManager' in rootPkg) errors.push('ERR_ROOT_PACKAGE_MANAGER_FORBIDDEN: omit packageManager');

  const corePkgPath = path.join(REPO_ROOT, 'packages', 'airlock', 'package.json');
  if (!fs.existsSync(corePkgPath)) {
    errors.push('ERR_CORE_PKG_MISSING: packages/airlock/package.json');
    return;
  }
  const corePkg = JSON.parse(fs.readFileSync(corePkgPath, 'utf8'));
  if (corePkg.license !== 'Apache-2.0') errors.push(`ERR_CORE_PKG_LICENSE: ${corePkg.license}`);
  for (const dep of Object.keys(corePkg.dependencies ?? {})) {
    if (dep.startsWith('@j-tech-sa/')) {
      errors.push(`ERR_PEER_DEP_LEAK: ${dep} must live in peerDependencies, not dependencies`);
    }
    if (dep === 'openapi-types') errors.push('ERR_FORBIDDEN_DEPENDENCY: openapi-types');
  }
  for (const field of ['dependencies', 'peerDependencies', 'devDependencies']) {
    if (corePkg[field]?.['@j-tech-sa/taac-ui']) {
      errors.push(`ERR_FORBIDDEN_TAAC_UI_IN_CORE: @j-tech-sa/taac-ui in packages/airlock ${field}`);
    }
    if (corePkg[field]?.['openapi-types']) {
      errors.push(`ERR_FORBIDDEN_DEPENDENCY: openapi-types in packages/airlock ${field}`);
    }
  }
  for (const peer of CORE_REQUIRED_PEERS) {
    if (!corePkg.peerDependencies?.[peer]) {
      errors.push(`ERR_MISSING_PEER_DEP: ${peer}`);
    }
  }
}

function collectSourceFiles() {
  const codeFiles = [];
  const exts = new Set(['.ts', '.tsx', '.mjs', '.js']);
  walkFiles(path.join(REPO_ROOT, 'scripts'), exts, codeFiles);
  const pkgsDir = path.join(REPO_ROOT, 'packages');
  if (fs.existsSync(pkgsDir)) {
    for (const entry of fs.readdirSync(pkgsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      walkFiles(path.join(pkgsDir, entry.name, 'src'), exts, codeFiles);
      walkFiles(path.join(pkgsDir, entry.name, 'scripts'), exts, codeFiles);
      walkFiles(path.join(pkgsDir, entry.name, 'tests'), exts, codeFiles);
    }
  }
  codeFiles.sort((a, b) => a.rel.localeCompare(b.rel));
  return codeFiles;
}

function main() {
  const errors = [];
  checkManifests(errors);

  const codeFiles = collectSourceFiles();
  for (const f of codeFiles) {
    const content = fs.readFileSync(f.abs, 'utf8');
    const head = content.split(/\r?\n/, 3).join('\n');
    if (!head.includes('SPDX-License-Identifier: Apache-2.0')) {
      errors.push(`ERR_SPDX_HEADER_MISSING: ${f.rel}`);
    }
    if (f.rel.includes('/__tests__/') && /readFileSync\s*\(/.test(content)) {
      errors.push(`ERR_RULE_T_SOURCE_GREP: ${f.rel} calls readFileSync`);
    }
    if (BANNED_STATUTE_RE.test(content)) {
      errors.push(`ERR_BANNED_STATUTE_LEAK: ${f.rel} references banned statutory article`);
    }
  }

  const { violations: licErrors, seenVersions, scanned } = collectInstalledPackages();
  errors.push(...licErrors);

  const sdkSingleInstance = {};
  for (const [name, versions] of seenVersions.entries()) {
    if (name.startsWith('@j-tech-sa/')) {
      sdkSingleInstance[name] = [...versions];
      if (versions.size !== 1) {
        errors.push(`ERR_DIAMOND_SDK_DRIFT: ${name} resolved ${versions.size} versions (${[...versions].join(', ')})`);
      }
    }
  }

  for (const e of errors) console.error(e);
  console.log(
    JSON.stringify({
      gate: 'audit-spdx',
      status: errors.length === 0 ? 'PASS' : 'FAIL',
      codeFilesChecked: codeFiles.length,
      installedPackagesScanned: scanned,
      sdkSingleInstance,
      errors,
    }, null, 2),
  );
  if (errors.length > 0) process.exit(1);
}

main();
