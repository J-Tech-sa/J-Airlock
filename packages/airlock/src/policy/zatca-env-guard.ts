// SPDX-License-Identifier: Apache-2.0
import { isValidZatcaTin } from '@j-tech-sa/decision-taac';
import { toAsciiDigits } from '@j-tech-sa/taac';
import { type BoundaryContext, ZatcaExternalDeniedError } from '../schema/index.js';

export const EXTERNAL_PROVIDER_ENV_KEYS: readonly string[] = Object.freeze([
  'OPENAI_API_KEY',
  'OPENAI_BASE_URL',
  'GEMINI_API_KEY',
  'GEMINI_BASE_URL',
  'GOOGLE_API_KEY',
  'GOOGLE_BASE_URL',
  'ANTHROPIC_API_KEY',
  'XAI_API_KEY',
  'GROK_API_KEY',
  'OPENAI_COMPATIBLE_API_KEY',
  'OPENAI_COMPATIBLE_BASE_URL',
  'OLLAMA_HOST',
  'OLLAMA_BASE_URL',
  'LMSTUDIO_API_KEY',
  'LMSTUDIO_BASE_URL',
  'HF_TOKEN',
  'HUGGING_FACE_HUB_TOKEN',
  'OPENROUTER_API_KEY',
]);

const EXTERNAL_PROVIDER_ENV_KEY_SET = new Set<string>(EXTERNAL_PROVIDER_ENV_KEYS);

const SAFE_ENV_KEYS = new Set<string>([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'LANG',
  'LC_ALL',
  'TERM',
  'COLORTERM',
  'NODE_ENV',
  'TMPDIR',
  'TMP',
  'TEMP',
  'PWD',
  'HOSTNAME',
  'TZ',
  'CI',
  'FORCE_COLOR',
  'XDG_RUNTIME_DIR',
  'XDG_CONFIG_HOME',
  'XDG_DATA_HOME',
  'XDG_CACHE_HOME',
  'CUDA_VISIBLE_DEVICES',
  'J_AIRLOCK_AIRGAP_LOCK',
]);

const SENSITIVE_KEY_PATTERNS: readonly RegExp[] = [
  /api[_-]?key/i,
  /secret/i,
  /token/i,
  /password/i,
  /passwd/i,
  /credential/i,
  /private[_-]?key/i,
  /auth/i,
  /session/i,
  /jwt/i,
  /mnemonic/i,
  /seed[_-]?phrase/i,
  /database[_-]?url/i,
  /conn[_-]?str/i,
  /^aws[_-]/i,
  /^openai[_-]/i,
  /^anthropic[_-]/i,
  /^gemini[_-]/i,
  /^google[_-]/i,
  /^xai[_-]/i,
  /^grok[_-]/i,
  /^lmstudio[_-]/i,
  /^ollama[_-]/i,
  /^hf[_-]/i,
  /^hugging_face[_-]/i,
  /^openrouter[_-]/i,
  /^azure[_-]/i,
  /^deepseek[_-]/i,
];

const SENSITIVE_VALUE_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/,
  /(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

const PRESERVED_VAULT_HANDLE_RE = /\b(?:pii_ref:[0-9a-f]{16}|pii_hash:(?:v[1-9]\d*:)?[0-9a-f]{16})\b/gi;
const ZATCA_CANDIDATE_RE = /(?:(?<![0-9A-Za-z])|(?<=tin|vat))3(?:[ \t._-]*[0-9]){13}[ \t._-]*3(?![0-9A-Za-z])/gi;

export function assertZatcaVatEgressPolicy(input: {
  readonly preserveCorporateZatcaVat?: boolean | undefined;
  readonly boundaryContext?: BoundaryContext | undefined;
} = {}): void {
  const ctx: BoundaryContext = input.boundaryContext ?? 'external_egress';
  if (input.preserveCorporateZatcaVat === true && ctx === 'external_egress') {
    throw new ZatcaExternalDeniedError();
  }
}

export function containsZatcaTin(text: string): boolean {
  if (!text) {
    return false;
  }
  const normalized = toAsciiDigits(text).replace(PRESERVED_VAULT_HANDLE_RE, ' ');
  const trimmed = normalized.trim();
  if (isValidZatcaTin(trimmed)) {
    return true;
  }
  ZATCA_CANDIDATE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ZATCA_CANDIDATE_RE.exec(normalized)) !== null) {
    const compact = match[0].replace(/[ \t._-]+/g, '');
    if (isValidZatcaTin(compact)) {
      return true;
    }
  }
  return false;
}

export interface ScrubAirlockEnvironmentOptions {
  readonly allowExternalProviderKeys?: boolean | undefined;
  readonly allowKeys?: readonly string[] | undefined;
}

export interface ScrubbedAirlockEnvironmentResult {
  readonly cleanEnv: Record<string, string>;
  readonly strippedKeys: readonly string[];
}

function isSensitiveEnvEntry(key: string, value: string): boolean {
  if (EXTERNAL_PROVIDER_ENV_KEY_SET.has(key)) {
    return true;
  }
  return (
    SENSITIVE_KEY_PATTERNS.some((pat) => pat.test(key)) ||
    SENSITIVE_VALUE_PATTERNS.some((pat) => pat.test(value))
  );
}

function isBaselineSafeEnvKey(key: string): boolean {
  if (SAFE_ENV_KEYS.has(key)) {
    return true;
  }
  if (key.startsWith('LC_') || key.startsWith('npm_config_')) {
    return true;
  }
  if (key.startsWith('J_AIRLOCK_') && !SENSITIVE_KEY_PATTERNS.some((pat) => pat.test(key))) {
    return true;
  }
  return false;
}

export function scrubAirlockEnvironment(
  baseEnv: Record<string, string | undefined> = process.env,
  options?: ScrubAirlockEnvironmentOptions,
): ScrubbedAirlockEnvironmentResult {
  const allowedSet = new Set<string>(options?.allowKeys ?? []);
  if (options?.allowExternalProviderKeys === true) {
    for (const key of EXTERNAL_PROVIDER_ENV_KEYS) {
      allowedSet.add(key);
    }
  }

  const cleanEnv: Record<string, string> = {};
  const strippedKeys: string[] = [];

  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) {
      continue;
    }
    const explicitlyAllowed = allowedSet.has(key);
    if (!explicitlyAllowed && isSensitiveEnvEntry(key, value)) {
      strippedKeys.push(key);
      continue;
    }
    if (explicitlyAllowed || isBaselineSafeEnvKey(key)) {
      cleanEnv[key] = value;
    } else {
      strippedKeys.push(key);
    }
  }

  return {
    cleanEnv,
    strippedKeys: Object.freeze(strippedKeys),
  };
}
