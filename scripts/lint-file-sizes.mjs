#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const TARGET_FILE_LOC = 400;
const HARD_FILE_LOC = 600;
const HARD_CSS_LOC = 400;
const WARN_FN_LOC = 150;
const HARD_FN_LOC = 250;

const FILE_SIZE_ALLOWLIST = new Map();
const SKIP_DIRS = new Set(['node_modules', 'dist', '.test-dist', '.git', '__tests__', 'tests']);
const CODE_EXTS = new Set(['.ts', '.tsx', '.mjs', '.js']);

function isTestFile(rel) {
  return rel.includes('/__tests__/') || /\.(?:test|spec)\.(?:ts|tsx|mjs|js)$/.test(rel);
}

function walkFiles(dirAbs, out) {
  if (!fs.existsSync(dirAbs)) return;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name);
      const rel = path.relative(REPO_ROOT, full).split(path.sep).join('/');
      if ((CODE_EXTS.has(ext) || ext === '.css') && !isTestFile(rel)) {
        out.push({ abs: full, rel });
      }
    }
  }
}

function countLines(text) {
  if (!text) return 0;
  const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
  return trimmed === '' ? 0 : trimmed.split(/\r?\n/).length;
}

function getFnLabel(node, sf) {
  if (node.name && typeof node.name.getText === 'function') return node.name.getText(sf);
  const p = node.parent;
  if (p && ts.isVariableDeclaration(p) && p.name) return p.name.getText(sf);
  if (p && ts.isPropertyAssignment(p) && p.name) return p.name.getText(sf);
  return `anonymous@L${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

function collectScanRoots() {
  const roots = [path.join(REPO_ROOT, 'scripts')];
  const pkgsDir = path.join(REPO_ROOT, 'packages');
  if (fs.existsSync(pkgsDir)) {
    for (const entry of fs.readdirSync(pkgsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      roots.push(path.join(pkgsDir, entry.name, 'src'));
      roots.push(path.join(pkgsDir, entry.name, 'scripts'));
    }
  }
  return roots;
}

function lintCodeFile(file, text, errors, warnings) {
  const kind = file.rel.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : file.rel.endsWith('.ts')
      ? ts.ScriptKind.TS
      : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(file.rel, text, ts.ScriptTarget.Latest, true, kind);
  const visit = (node) => {
    if (isFunctionLike(node) && node.body) {
      const s = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      const e = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
      const fnLoc = e - s + 1;
      const label = getFnLabel(node, sf);
      if (fnLoc > HARD_FN_LOC) {
        errors.push(`ERR_FUNCTION_LOC_CEILING_EXCEEDED: ${file.rel}:${s} ${label}() (${fnLoc} > ${HARD_FN_LOC})`);
      } else if (fnLoc > WARN_FN_LOC) {
        warnings.push(`WARN_FUNCTION_LOC_BAND: ${file.rel}:${s} ${label}() (${fnLoc} > ${WARN_FN_LOC})`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

function main() {
  const files = [];
  for (const root of collectScanRoots()) {
    walkFiles(root, files);
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel));

  const errors = [];
  const warnings = [];

  for (const file of files) {
    const text = fs.readFileSync(file.abs, 'utf8');
    const loc = countLines(text);
    const allow = FILE_SIZE_ALLOWLIST.get(file.rel);
    if (file.rel.endsWith('.css')) {
      if (loc > HARD_CSS_LOC) {
        errors.push(`ERR_FILE_LOC_CEILING_EXCEEDED: ${file.rel} (${loc} > ${HARD_CSS_LOC})`);
      }
      continue;
    }
    if (allow !== undefined) {
      if (loc > allow) errors.push(`ERR_FILE_LOC_CEILING_EXCEEDED: ${file.rel} (${loc} > ${allow})`);
    } else if (loc > HARD_FILE_LOC) {
      errors.push(`ERR_FILE_LOC_CEILING_EXCEEDED: ${file.rel} (${loc} > ${HARD_FILE_LOC})`);
    } else if (loc > TARGET_FILE_LOC) {
      warnings.push(`WARN_FILE_LOC_BAND: ${file.rel} (${loc} > ${TARGET_FILE_LOC})`);
    }
    lintCodeFile(file, text, errors, warnings);
  }

  for (const w of warnings) console.warn(w);
  for (const e of errors) console.error(e);
  console.log(
    `[lint-file-sizes] files=${files.length} warnings=${warnings.length} errors=${errors.length} ${errors.length === 0 ? 'PASS' : 'FAIL'}`,
  );
  if (errors.length > 0) process.exit(1);
}

main();
