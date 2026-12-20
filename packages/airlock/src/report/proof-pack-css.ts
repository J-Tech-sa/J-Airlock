// SPDX-License-Identifier: Apache-2.0
import { access, copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const PROOF_PACK_CSS_FILES = [
  'jt-tokens.css',
  'jt-base.css',
  'jt-chrome.css',
  'jt-components.css',
  'proof-pack.css',
] as const;

export const PROOF_PACK_CLIENT_FILES = ['proof-pack-controls.js'] as const;

export const PROOF_PACK_BRAND_FILES = ['logo-cyan.png', 'logo-cyan-rev.png'] as const;

export const PROOF_PACK_FONT_FILES = [
  'inter-latin.woff2',
  'inter-OFL.txt',
  'alexandria-arabic.woff2',
  'alexandria-latin.woff2',
  'alexandria-OFL.txt',
  'jetbrains-mono-latin.woff2',
  'jetbrains-mono-OFL.txt',
] as const;

export const MAX_PROOF_PACK_CSS_LOC = 400;

const PART_06_07_SELECTOR_RE = /\.(?:jt-composer|jt-user-msg|jt-textarea|jt-login-split|jt-btn-login)\b/;

function isCssSpace(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

function hasCssUrlScheme(css: string, schemes: readonly string[]): boolean {
  const lower = css.toLowerCase();
  let pos = 0;
  while (pos < lower.length) {
    const idx = lower.indexOf('url(', pos);
    if (idx < 0) return false;
    let cursor = idx + 4;
    while (cursor < lower.length && isCssSpace(lower.charCodeAt(cursor))) cursor += 1;
    const q = lower.charCodeAt(cursor);
    if (q === 34 || q === 39) {
      cursor += 1;
      while (cursor < lower.length && isCssSpace(lower.charCodeAt(cursor))) cursor += 1;
    }
    for (const scheme of schemes) {
      if (lower.startsWith(scheme, cursor)) return true;
    }
    pos = idx + 4;
  }
  return false;
}

export interface ProofPackAssetSources {
  readonly packageRoot: string;
  readonly stylesDir: string;
  readonly clientDir: string;
  readonly brandDir: string;
  readonly fontsDir: string;
}

export interface StagedProofPackAssets {
  readonly outputDir: string;
  readonly stylesDir: string;
  readonly clientDir: string;
  readonly brandDir: string;
  readonly fontsDir: string;
  readonly stagedFiles: readonly string[];
}

async function fileExists(targetPath: string): Promise<boolean> {
  try {
    await access(targetPath);
    return true;
  } catch {
    return false;
  }
}

function countLines(text: string): number {
  if (!text) return 0;
  const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
  return trimmed === '' ? 0 : trimmed.split(/\r?\n/).length;
}

async function findAirlockPackageRoot(): Promise<string | undefined> {
  let dir = import.meta.dirname;
  for (let depth = 0; depth < 8; depth += 1) {
    const manifestPath = path.join(dir, 'package.json');
    if (await fileExists(manifestPath)) {
      try {
        const pkg = JSON.parse(await readFile(manifestPath, 'utf8')) as { name?: string };
        if (pkg.name === '@j-tech-sa/airlock') return dir;
      } catch {
        // Ignore malformed manifests while walking upward
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return undefined;
}

export async function resolveProofPackAssetSources(): Promise<ProofPackAssetSources> {
  const walkedRoot = await findAirlockPackageRoot();
  const candidates: string[] = [];
  if (walkedRoot !== undefined) candidates.push(walkedRoot);
  for (const fallback of [
    path.resolve(import.meta.dirname, '..', '..'),
    path.resolve(import.meta.dirname, '..', '..', '..'),
    process.cwd(),
  ]) {
    if (!candidates.includes(fallback)) candidates.push(fallback);
  }

  for (const root of candidates) {
    const stylesInDist = path.join(root, 'dist', 'report', 'styles');
    const stylesInSrc = path.join(root, 'src', 'report', 'styles');
    const stylesDir = (await fileExists(path.join(stylesInSrc, 'jt-tokens.css')))
      ? stylesInSrc
      : stylesInDist;

    const clientInDist = path.join(root, 'dist', 'report', 'client');
    const clientInSrc = path.join(root, 'src', 'report', 'client');
    const clientDir = (await fileExists(path.join(clientInSrc, 'proof-pack-controls.js')))
      ? clientInSrc
      : clientInDist;

    const brandDir = path.join(root, 'assets', 'brand');
    const fontsDir = path.join(root, 'assets', 'fonts');

    const ok =
      (await fileExists(path.join(stylesDir, 'jt-tokens.css'))) &&
      (await fileExists(path.join(clientDir, 'proof-pack-controls.js'))) &&
      (await fileExists(path.join(brandDir, 'logo-cyan.png'))) &&
      (await fileExists(path.join(fontsDir, 'inter-latin.woff2')));

    if (ok) {
      return { packageRoot: root, stylesDir, clientDir, brandDir, fontsDir };
    }
  }

  throw new Error('ERR_PROOF_PACK_ASSETS_MISSING: Unable to locate proof-pack styles, client script, or assets');
}

export function validateProofPackStyleMap(cssByFile: Readonly<Record<string, string>>): void {
  for (const fileName of PROOF_PACK_CSS_FILES) {
    const css = cssByFile[fileName];
    if (typeof css !== 'string' || css.trim().length === 0) {
      throw new Error(`ERR_PROOF_PACK_CSS_MISSING: Missing stylesheet "${fileName}"`);
    }
    const loc = countLines(css);
    if (loc > MAX_PROOF_PACK_CSS_LOC) {
      throw new Error(`ERR_PROOF_PACK_CSS_LOC: "${fileName}" has ${loc} lines (max ${MAX_PROOF_PACK_CSS_LOC})`);
    }
    if (!css.split(/\r?\n/, 2).join('\n').includes('SPDX-License-Identifier: Apache-2.0')) {
      throw new Error(`ERR_PROOF_PACK_CSS_SPDX: "${fileName}" missing SPDX header`);
    }
    if (hasCssUrlScheme(css, ['data:'])) {
      throw new Error(`ERR_PROOF_PACK_CSP_DATA_URI: "${fileName}" contains forbidden data: URI`);
    }
    if (hasCssUrlScheme(css, ['http:', 'https:'])) {
      throw new Error(`ERR_PROOF_PACK_EXTERNAL_URL: "${fileName}" contains forbidden external URL`);
    }
    if (PART_06_07_SELECTOR_RE.test(css)) {
      throw new Error(`ERR_PROOF_PACK_SCOPE_CSS: "${fileName}" contains forbidden Part 06/07 selector`);
    }
  }

  const tokensCss = cssByFile['jt-tokens.css'] ?? '';
  if (!tokensCss.includes('--jt-ink-3: #7A7A7A;') || !tokensCss.includes('--jt-brand-ink: #0369A1;')) {
    throw new Error('ERR_PROOF_PACK_TOKENS_DRIFT: jt-tokens.css must retain canonical Carbon Black / Paper White AA tokens');
  }
}

export async function stageProofPackAssets(outputDir: string): Promise<StagedProofPackAssets> {
  const sources = await resolveProofPackAssetSources();
  const cssByFile: Record<string, string> = {};
  for (const fileName of PROOF_PACK_CSS_FILES) {
    cssByFile[fileName] = await readFile(path.join(sources.stylesDir, fileName), 'utf8');
  }
  validateProofPackStyleMap(cssByFile);

  const clientScript = await readFile(
    path.join(sources.clientDir, 'proof-pack-controls.js'),
    'utf8',
  );
  if (countLines(clientScript) > 120) {
    throw new Error('ERR_PROOF_PACK_CLIENT_LOC: proof-pack-controls.js exceeds 120 LOC ceiling');
  }

  const stylesDir = path.join(outputDir, 'styles');
  const clientDir = path.join(outputDir, 'client');
  const brandDir = path.join(outputDir, 'assets', 'brand');
  const fontsDir = path.join(outputDir, 'assets', 'fonts');

  await Promise.all([
    mkdir(stylesDir, { recursive: true }),
    mkdir(clientDir, { recursive: true }),
    mkdir(brandDir, { recursive: true }),
    mkdir(fontsDir, { recursive: true }),
  ]);

  const stagedFiles: string[] = [];

  for (const fileName of PROOF_PACK_CSS_FILES) {
    const dest = path.join(stylesDir, fileName);
    await writeFile(dest, cssByFile[fileName]!, 'utf8');
    stagedFiles.push(dest);
  }

  for (const fileName of PROOF_PACK_CLIENT_FILES) {
    const dest = path.join(clientDir, fileName);
    await writeFile(dest, clientScript, 'utf8');
    stagedFiles.push(dest);
  }

  for (const fileName of PROOF_PACK_BRAND_FILES) {
    const dest = path.join(brandDir, fileName);
    await copyFile(path.join(sources.brandDir, fileName), dest);
    stagedFiles.push(dest);
  }

  for (const fileName of PROOF_PACK_FONT_FILES) {
    const dest = path.join(fontsDir, fileName);
    await copyFile(path.join(sources.fontsDir, fileName), dest);
    stagedFiles.push(dest);
  }

  return { outputDir, stylesDir, clientDir, brandDir, fontsDir, stagedFiles };
}
