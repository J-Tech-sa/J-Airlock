// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');

const WORKSPACE_PACKAGE_DIRS = new Map([
  ['@j-tech-sa/airlock', path.join(REPO_ROOT, 'packages', 'airlock')],
  ['@j-tech-sa/airlock-ui', path.join(REPO_ROOT, 'packages', 'airlock-ui')],
  ['@j-tech-sa/airlock-cli', path.join(REPO_ROOT, 'packages', 'airlock-cli')],
]);

function splitPackageSpecifier(specifier) {
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    if (parts.length < 2) throw new Error(`Invalid scoped package specifier: ${specifier}`);
    const pkgName = `${parts[0]}/${parts[1]}`;
    const rest = parts.slice(2).join('/');
    return { pkgName, subpath: rest ? `./${rest}` : '.' };
  }
  const slashIdx = specifier.indexOf('/');
  if (slashIdx === -1) return { pkgName: specifier, subpath: '.' };
  return { pkgName: specifier.slice(0, slashIdx), subpath: `./${specifier.slice(slashIdx + 1)}` };
}

function resolvePackageDir(pkgName) {
  const localDir = WORKSPACE_PACKAGE_DIRS.get(pkgName);
  if (localDir) return localDir;
  return path.join(REPO_ROOT, 'packages', 'airlock-cli', 'node_modules', ...pkgName.split('/'));
}

function pickExportTarget(entry) {
  if (typeof entry === 'string') return entry;
  if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
    return pickExportTarget(entry.import ?? entry.default ?? entry.node ?? entry.module);
  }
  return undefined;
}

function matchExportsSubpath(exportsField, subpath, pkgJson) {
  if (!exportsField) return subpath === '.' ? (pkgJson.module ?? pkgJson.main ?? './index.js') : undefined;
  if (typeof exportsField === 'string') return subpath === '.' ? exportsField : undefined;
  if (Object.hasOwn(exportsField, subpath)) return pickExportTarget(exportsField[subpath]);
  const starKeys = Object.keys(exportsField)
    .filter((k) => k.includes('*'))
    .sort((a, b) => b.length - a.length);
  for (const pattern of starKeys) {
    const starIdx = pattern.indexOf('*');
    const prefix = pattern.slice(0, starIdx);
    const suffix = pattern.slice(starIdx + 1);
    if (subpath.startsWith(prefix) && subpath.endsWith(suffix) && subpath.length >= prefix.length + suffix.length) {
      const wildcardMatch = subpath.slice(prefix.length, subpath.length - suffix.length);
      const rawTarget = pickExportTarget(exportsField[pattern]);
      if (rawTarget) return rawTarget.replaceAll('*', wildcardMatch);
    }
  }
  return undefined;
}

export function resolveWorkspaceModuleUrl(specifier) {
  const { pkgName, subpath } = splitPackageSpecifier(specifier);
  const pkgDir = resolvePackageDir(pkgName);
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
  const relTarget = matchExportsSubpath(pkgJson.exports, subpath, pkgJson);
  if (!relTarget) {
    throw new Error(`Cannot resolve subpath "${subpath}" from ${pkgName} (${pkgJsonPath})`);
  }
  return pathToFileURL(path.resolve(pkgDir, relTarget)).href;
}

export async function importWorkspaceModule(specifier) {
  try {
    return await import(specifier);
  } catch (err) {
    if (err?.code !== 'ERR_MODULE_NOT_FOUND') throw err;
    return await import(resolveWorkspaceModuleUrl(specifier));
  }
}

export function resolveCliBinPath() {
  return path.join(REPO_ROOT, 'packages', 'airlock-cli', 'dist', 'cli-bin.js');
}
