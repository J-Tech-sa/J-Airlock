#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * J-Airlock Deterministic 3-Package Tarball Packager & Auditor.
 *
 * Usage:
 *   node scripts/pack-release.mjs [--skip-build]
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
  CANONICAL_LICENSE_SHA256,
  auditPackedTarball,
  auditUnpackedPackageDir,
  failPack,
  rewritePackedReadme,
  sortObjectDeterministically,
  walkFilesRecursively,
} from './pack-release-lib.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TARBALLS_DIR = path.join(ROOT, '.tarballs');
const SKIP_BUILD = process.argv.includes('--skip-build');

const PACKAGE_SPECS = [
  {
    name: '@j-tech-sa/airlock',
    relDir: 'packages/airlock',
    requiredEntries: [
      'package/package.json',
      'package/LICENSE',
      'package/NOTICE',
      'package/README.md',
      'package/dist/report/styles/jt-tokens.css',
      'package/dist/report/client/proof-pack-controls.js',
      'package/assets/brand/logo-cyan.png',
      'package/assets/fonts/inter-latin.woff2',
    ],
  },
  {
    name: '@j-tech-sa/airlock-ui',
    relDir: 'packages/airlock-ui',
    requiredEntries: [
      'package/package.json',
      'package/LICENSE',
      'package/NOTICE',
      'package/README.md',
      'package/dist/styles/jt-tokens.css',
      'package/dist/client/console-client.js',
      'package/assets/brand/logo-cyan.png',
      'package/assets/fonts/inter-latin.woff2',
    ],
  },
  {
    name: '@j-tech-sa/airlock-cli',
    relDir: 'packages/airlock-cli',
    cliBinEntry: 'package/dist/cli-bin.js',
    requiredEntries: [
      'package/package.json',
      'package/LICENSE',
      'package/NOTICE',
      'package/README.md',
      'package/dist/cli-bin.js',
    ],
    assertManifest(pkg) {
      if (pkg.bin?.['j-airlock'] !== './dist/cli-bin.js') {
        failPack(`airlock-cli bin['j-airlock'] mismatch: ${JSON.stringify(pkg.bin)}`);
      }
      if (pkg.bin?.airlock !== './dist/cli-bin.js') {
        failPack(`airlock-cli bin['airlock'] mismatch: ${JSON.stringify(pkg.bin)}`);
      }
      const expectedRange = `^${pkg.version}`;
      if (pkg.dependencies?.['@j-tech-sa/airlock'] !== expectedRange) {
        failPack(`airlock-cli dependency @j-tech-sa/airlock expected ${expectedRange}, got ${pkg.dependencies?.['@j-tech-sa/airlock']}`);
      }
      if (pkg.dependencies?.['@j-tech-sa/airlock-ui'] !== expectedRange) {
        failPack(`airlock-cli dependency @j-tech-sa/airlock-ui expected ${expectedRange}, got ${pkg.dependencies?.['@j-tech-sa/airlock-ui']}`);
      }
    },
  },
];

const INTERNAL_WORKSPACE_DEPS = new Set(['@j-tech-sa/airlock', '@j-tech-sa/airlock-ui']);

function rewriteInternalWorkspaceDeps(pkgJson, version) {
  const targetRange = `^${version}`;
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
    const map = pkgJson[field];
    if (!map || typeof map !== 'object') continue;
    for (const [dep, spec] of Object.entries(map)) {
      if (typeof spec !== 'string') continue;
      if (spec.startsWith('workspace:') || (INTERNAL_WORKSPACE_DEPS.has(dep) && spec === version)) {
        map[dep] = targetRange;
      }
    }
  }
}

function deterministicRepack(tgzPath, spec) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-airlock-pack-'));
  try {
    execFileSync('tar', ['-xzf', tgzPath, '-C', tmpDir], { stdio: 'pipe' });
    const pkgDir = path.join(tmpDir, 'package');

    const leakedMaps = walkFilesRecursively(tmpDir).filter((f) => f.endsWith('.map'));
    if (leakedMaps.length > 0) {
      failPack(`${spec.name} contains sourcemap files: ${leakedMaps.join(', ')}`);
    }

    for (const entry of fs.readdirSync(pkgDir, { withFileTypes: true })) {
      if (/^README\..+\.md$/i.test(entry.name)) {
        fs.rmSync(path.join(pkgDir, entry.name), { recursive: true, force: true });
      }
    }

    const pkgJsonPath = path.join(pkgDir, 'package.json');
    if (!fs.existsSync(pkgJsonPath)) failPack(`${spec.name} missing package/package.json`);
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
    rewriteInternalWorkspaceDeps(parsed, parsed.version);
    const normalized = sortObjectDeterministically(parsed, false);
    fs.writeFileSync(pkgJsonPath, `${JSON.stringify(normalized, null, 2)}\n`, 'utf8');

    const releaseTag = `v${normalized.version}`;
    const readmePath = path.join(pkgDir, 'README.md');
    if (!fs.existsSync(readmePath)) failPack(`${spec.name} missing package/README.md`);
    const rewritten = rewritePackedReadme(fs.readFileSync(readmePath, 'utf8'), spec.relDir, releaseTag);
    fs.writeFileSync(readmePath, rewritten, 'utf8');

    if (spec.cliBinEntry) {
      const binAbs = path.join(tmpDir, spec.cliBinEntry);
      if (!fs.existsSync(binAbs)) failPack(`${spec.name} missing ${spec.cliBinEntry}`);
      fs.chmodSync(binAbs, 0o755);
    }

    auditUnpackedPackageDir(pkgDir, spec);

    const tarBuf = execFileSync(
      'tar',
      [
        '--sort=name',
        '--mtime=@1735689600',
        '--owner=0',
        '--group=0',
        '--numeric-owner',
        '--mode=u+rwX,go+rX,go-w',
        '-cf',
        '-',
        '-C',
        tmpDir,
        'package',
      ],
      { maxBuffer: 64 * 1024 * 1024 },
    );
    const gzBuf = zlib.gzipSync(tarBuf, { level: 9 });
    gzBuf.writeUInt32LE(0, 4);
    gzBuf[9] = 0x03;
    fs.writeFileSync(tgzPath, gzBuf);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function main() {
  if (!SKIP_BUILD) {
    console.log('[pack-release] Building workspace (`pnpm run build`)...');
    execFileSync('pnpm', ['run', 'build'], { cwd: ROOT, stdio: 'inherit' });
  }

  for (const spec of PACKAGE_SPECS) {
    const distMaps = walkFilesRecursively(path.join(ROOT, spec.relDir, 'dist')).filter((f) => f.endsWith('.map'));
    if (distMaps.length > 0) failPack(`${spec.relDir}/dist contains .map files: ${distMaps.join(', ')}`);
  }

  fs.rmSync(TARBALLS_DIR, { recursive: true, force: true });
  fs.mkdirSync(TARBALLS_DIR, { recursive: true });

  const manifestEntries = [];
  let releaseVersion = '';

  for (const spec of PACKAGE_SPECS) {
    const pkgAbs = path.join(ROOT, spec.relDir);
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgAbs, 'package.json'), 'utf8'));
    releaseVersion = pkgJson.version;
    const filename = `${pkgJson.name.replace(/^@/, '').replace(/\//g, '-')}-${pkgJson.version}.tgz`;
    const tgzPath = path.join(TARBALLS_DIR, filename);

    execFileSync('pnpm', ['pack', '--pack-destination', path.join(ROOT, '.tarballs')], {
      cwd: pkgAbs,
      stdio: 'pipe',
    });
    if (!fs.existsSync(tgzPath)) failPack(`Expected tarball missing: .tarballs/${filename}`);

    deterministicRepack(tgzPath, spec);
    const result = auditPackedTarball(tgzPath, spec);
    fs.writeFileSync(`${tgzPath}.sha256`, `${result.sha256}  ${filename}\n`, 'utf8');

    const record = {
      name: spec.name,
      version: result.packedPkg.version,
      filename,
      sizeBytes: result.sizeBytes,
      sha256: result.sha256,
      sri: result.sri,
      entryCount: result.entries.length,
      ...(spec.cliBinEntry ? { cliMode: '0755' } : {}),
    };
    manifestEntries.push(record);
    console.log(
      `[pack-release] OK ${filename} (${record.sizeBytes} B, ${record.entryCount} entries, sha256:${record.sha256})`,
    );
  }

  const manifest = {
    schemaVersion: 2,
    generator: 'scripts/pack-release.mjs',
    version: releaseVersion,
    license: 'Apache-2.0',
    licenseSha256: CANONICAL_LICENSE_SHA256,
    packages: manifestEntries,
  };
  fs.writeFileSync(path.join(TARBALLS_DIR, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log(`[pack-release] Wrote .tarballs/manifest.json (${manifestEntries.length}/3 packages verified)`);
}

main();
