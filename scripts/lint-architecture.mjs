#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const SKIP_DIRS = new Set(['node_modules', 'dist', '.test-dist', '.git']);
const MAX_BARREL_LOC = 60;
const MAX_FLOW_LINES = 70;
const FORBIDDEN_COUPLE_RE = /j-agent|j-cyber|openclaw/i;
const BANNED_STATUTE_RE = new RegExp(`\\bArt(?:icle|\\.)\\s*${'3'}${'3'}\\b`, 'i');

const AIRLOCK_LAYER_RANK = new Map([
  ['schema', 0],
  ['policy', 1],
  ['recorder', 1],
  ['egress', 2],
  ['openapi', 2],
  ['report', 2],
  ['proxy', 3],
  ['cli', 4],
  ['root', 5],
]);

const STAR_ONLY_BARRELS = new Set([
  'packages/airlock/src/index.ts',
  'packages/airlock/src/policy/index.ts',
  'packages/airlock/src/recorder/index.ts',
  'packages/airlock/src/egress/index.ts',
  'packages/airlock/src/proxy/index.ts',
  'packages/airlock/src/openapi/index.ts',
  'packages/airlock/src/report/index.ts',
]);

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function isTestFile(rel) {
  return rel.includes('/__tests__/') || /\.(?:test|spec)\.(?:ts|tsx|mjs)$/.test(rel);
}

function countLines(text) {
  if (!text) return 0;
  const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
  return trimmed === '' ? 0 : trimmed.split(/\r?\n/).length;
}

function walkTs(dirAbs, out) {
  if (!fs.existsSync(dirAbs)) return;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) walkTs(full, out);
    else if (entry.isFile() && /\.(?:ts|tsx)$/.test(entry.name) && !entry.name.endsWith('.d.ts')) {
      out.push({ abs: full, rel: toPosix(path.relative(REPO_ROOT, full)) });
    }
  }
}

function getDomain(pkgName, rel) {
  const prefix = `packages/${pkgName}/src/`;
  if (!rel.startsWith(prefix)) return 'other';
  const rest = rel.slice(prefix.length).split('/');
  return rest.length === 1 ? 'root' : rest[0];
}

function resolveRel(fromRel, spec) {
  const baseDir = path.dirname(path.join(REPO_ROOT, fromRel));
  const raw = path.resolve(baseDir, spec).replace(/\.(?:js|mjs)$/, '.ts');
  if (fs.existsSync(raw) && fs.statSync(raw).isFile()) return toPosix(path.relative(REPO_ROOT, raw));
  const idx = path.resolve(baseDir, spec, 'index.ts');
  if (fs.existsSync(idx)) return toPosix(path.relative(REPO_ROOT, idx));
  return toPosix(path.relative(REPO_ROOT, raw));
}

function findTarjanCycles(adj) {
  let index = 0;
  const indices = new Map();
  const lowlink = new Map();
  const stack = [];
  const onStack = new Set();
  const sccs = [];

  function strongConnect(v) {
    indices.set(v, index);
    lowlink.set(v, index);
    index += 1;
    stack.push(v);
    onStack.add(v);
    for (const w of adj.get(v) ?? []) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v), lowlink.get(w)));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v), indices.get(w)));
      }
    }
    if (lowlink.get(v) === indices.get(v)) {
      const comp = [];
      let w;
      do {
        w = stack.pop();
        onStack.delete(w);
        comp.push(w);
      } while (w !== v);
      if (comp.length > 1 || adj.get(v)?.has(v)) sccs.push(comp);
    }
  }

  for (const node of adj.keys()) {
    if (!indices.has(node)) strongConnect(node);
  }
  return sccs;
}

function checkBarrel(sf, rel, text, violations) {
  if (path.basename(rel) !== 'index.ts') return;
  const loc = countLines(text);
  if (loc > MAX_BARREL_LOC) {
    violations.push(`ERR_NON_BARREL_INDEX: ${rel} has ${loc} LOC (ceiling ${MAX_BARREL_LOC})`);
  }
  for (const stmt of sf.statements) {
    const isReExport = ts.isExportDeclaration(stmt) && Boolean(stmt.moduleSpecifier);
    if (!isReExport) {
      const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1;
      violations.push(`ERR_NON_BARREL_INDEX: ${rel}:${line} must contain re-exports only`);
      continue;
    }
    if (STAR_ONLY_BARRELS.has(rel) && stmt.exportClause) {
      const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1;
      violations.push(`ERR_NON_BARREL_INDEX: ${rel}:${line} must use export * re-exports`);
    }
  }
}

function checkFlowDocs(pkgName, nonTestFiles, violations) {
  const dirs = new Set();
  for (const f of nonTestFiles) {
    const dom = getDomain(pkgName, f.rel);
    dirs.add(dom === 'root' ? `packages/${pkgName}/src` : `packages/${pkgName}/src/${dom}`);
  }
  for (const dir of [...dirs].sort()) {
    const flowPath = path.join(REPO_ROOT, dir, 'FLOW.md');
    if (!fs.existsSync(flowPath)) {
      violations.push(`ERR_FLOW_MD_MISSING: ${dir}/FLOW.md missing`);
    } else {
      const lines = countLines(fs.readFileSync(flowPath, 'utf8'));
      if (lines > MAX_FLOW_LINES) {
        violations.push(`ERR_FLOW_MD_TOO_LONG: ${dir}/FLOW.md has ${lines} lines (ceiling ${MAX_FLOW_LINES})`);
      }
    }
  }
}

function checkModuleSpecifier(pkgName, spec, fRel, testFlag, fromDom, fileAdj, domainAdj, violations) {
  if (FORBIDDEN_COUPLE_RE.test(spec)) {
    violations.push(`ERR_FORBIDDEN_COUPLING: ${fRel} imports ${spec}`);
  }
  if (pkgName === 'airlock' && (spec === '@j-tech-sa/taac-ui' || spec.startsWith('@j-tech-sa/taac-ui/'))) {
    violations.push(`ERR_FORBIDDEN_TAAC_UI_IN_CORE: ${fRel} must not import ${spec}`);
  }
  if (pkgName === 'airlock' && (spec === '@j-tech-sa/sigma' || spec.startsWith('@j-tech-sa/sigma/'))) {
    if (!testFlag && fromDom !== 'schema' && fromDom !== 'recorder' && fromDom !== 'cli') {
      violations.push(`ERR_SIGMA_LAYER_VIOLATION: ${fRel} (${fromDom}) must not import ${spec}`);
    }
  }
  if (spec === '@duckdb/node-api' || spec.startsWith('@duckdb/node-api/')) {
    violations.push(`ERR_DIRECT_DUCKDB_IMPORT: ${fRel} must load DuckDB lazily via @j-tech-sa/sigma/duckdb`);
  }
  if (!testFlag && spec === 'node:sqlite') {
    violations.push(`ERR_BARE_NODE_SQLITE_IMPORT: ${fRel} must load node:sqlite lazily via process.getBuiltinModule`);
  }
  if (spec === 'openapi-types' || spec.startsWith('openapi-types/')) {
    violations.push(`ERR_FORBIDDEN_DEPENDENCY: ${fRel} imports ${spec}`);
  }
  if (!spec.startsWith('.')) return;
  if (spec.includes('../../../')) {
    violations.push(`ERR_DEEP_INTERNAL_IMPORT: ${fRel} imports ${spec}`);
  }
  const targetRel = resolveRel(fRel, spec);
  const pkgSrcPrefix = `packages/${pkgName}/src/`;
  if (!testFlag && !targetRel.startsWith(pkgSrcPrefix)) {
    violations.push(`ERR_OUT_OF_PACKAGE_IMPORT: ${fRel} escapes package via ${spec}`);
    return;
  }
  if (testFlag) return;
  const toDom = getDomain(pkgName, targetRel);
  if (pkgName === 'airlock' && fromDom !== toDom) {
    const fromRank = AIRLOCK_LAYER_RANK.get(fromDom) ?? 99;
    const toRank = AIRLOCK_LAYER_RANK.get(toDom) ?? 99;
    if (fromRank <= toRank) {
      violations.push(`ERR_DAG_LAYER_VIOLATION: ${fRel} (${fromDom}:${fromRank}) -> ${targetRel} (${toDom}:${toRank})`);
    }
    domainAdj.get(fromDom).add(toDom);
  }
  fileAdj.get(fRel).add(targetRel);
}

function scanPackage(pkgName, violations) {
  const files = [];
  walkTs(path.join(REPO_ROOT, 'packages', pkgName, 'src'), files);
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  const nonTestFiles = files.filter((f) => !isTestFile(f.rel));
  const fileAdj = new Map();
  const domainAdj = new Map();

  for (const f of files) {
    if (FORBIDDEN_COUPLE_RE.test(f.rel)) {
      violations.push(`ERR_FORBIDDEN_FILENAME: ${f.rel} matches forbidden coupling pattern`);
    }
    const testFlag = isTestFile(f.rel);
    const text = fs.readFileSync(f.abs, 'utf8');
    if (BANNED_STATUTE_RE.test(text)) {
      violations.push(`ERR_BANNED_STATUTE_LEAK: ${f.rel} contains banned statutory reference`);
    }
    if (testFlag && /readFileSync\s*\(/.test(text)) {
      violations.push(`ERR_RULE_T_SOURCE_GREP: ${f.rel} calls readFileSync`);
    }
    const sf = ts.createSourceFile(f.rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const fromDom = getDomain(pkgName, f.rel);
    if (!testFlag) {
      checkBarrel(sf, f.rel, text, violations);
      if (!fileAdj.has(f.rel)) fileAdj.set(f.rel, new Set());
      if (!domainAdj.has(fromDom)) domainAdj.set(fromDom, new Set());
    }
    const specs = [];
    const visit = (n) => {
      if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
        specs.push(n.moduleSpecifier.text);
      } else if (
        ts.isCallExpression(n) &&
        n.expression.kind === ts.SyntaxKind.ImportKeyword &&
        n.arguments[0] &&
        ts.isStringLiteral(n.arguments[0])
      ) {
        specs.push(n.arguments[0].text);
      } else if (!testFlag && ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        if (n.expression.expression.getText(sf) === 'Symbol' && n.expression.name.text === 'for') {
          violations.push(`ERR_BANNED_SYMBOL_FOR: ${f.rel} uses Symbol.for`);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    for (const spec of specs) {
      checkModuleSpecifier(pkgName, spec, f.rel, testFlag, fromDom, fileAdj, domainAdj, violations);
    }
  }

  checkFlowDocs(pkgName, nonTestFiles, violations);
  for (const cycle of findTarjanCycles(fileAdj)) {
    violations.push(`ERR_DEPENDENCY_CYCLE (file, ${pkgName}): ${cycle.join(' -> ')}`);
  }
  for (const cycle of findTarjanCycles(domainAdj)) {
    violations.push(`ERR_DEPENDENCY_CYCLE (domain, ${pkgName}): ${cycle.join(' -> ')}`);
  }
  return files.length;
}

function main() {
  const violations = [];
  const pkgsDir = path.join(REPO_ROOT, 'packages');
  let totalFiles = 0;
  if (fs.existsSync(pkgsDir)) {
    for (const entry of fs.readdirSync(pkgsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isDirectory()) {
        totalFiles += scanPackage(entry.name, violations);
      }
    }
  }
  for (const v of violations) console.error(v);
  console.log(`[lint-architecture] files=${totalFiles} violations=${violations.length} ${violations.length === 0 ? 'PASS' : 'FAIL'}`);
  if (violations.length > 0) process.exit(1);
}

main();
