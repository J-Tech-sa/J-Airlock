// SPDX-License-Identifier: Apache-2.0
import { TaacError } from '@j-tech-sa/taac';
import { parse as parseYaml } from 'yaml';

export const DEFAULT_MAX_OPENAPI_SPEC_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_YAML_ALIASES = 64;
const DEFAULT_MAX_LOAD_DEPTH = 64;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const OPENAPI_VERSION_RE = /^3\.(?:0|1)(?:\.\d+(?:-[A-Za-z0-9.-]+)?)?$/;

export type OpenApiProtoKeyPolicy = 'reject' | 'strip';

export interface OpenApiDocument extends Record<string, unknown> {
  readonly openapi: string;
  readonly info?: Readonly<Record<string, unknown>> | undefined;
  readonly servers?: readonly Readonly<Record<string, unknown>>[] | undefined;
  readonly paths?: Readonly<Record<string, unknown>> | undefined;
  readonly webhooks?: Readonly<Record<string, unknown>> | undefined;
  readonly components?: Readonly<Record<string, unknown>> | undefined;
}

export interface LoadOpenApiOptions {
  readonly maxSpecBytes?: number | undefined;
  readonly protoKeyPolicy?: OpenApiProtoKeyPolicy | undefined;
  readonly maxYamlAliases?: number | undefined;
  readonly maxDepth?: number | undefined;
}

function isPlainObjectLike(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function resolvePositiveLimit(raw: number | undefined, fallback: number): number {
  return typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback;
}

function assertByteBudget(byteLength: number, maxSpecBytes: number): void {
  if (byteLength > maxSpecBytes) {
    throw TaacError.inputValidationFailed(
      `OpenAPI specification (${byteLength} bytes) exceeds maximum allowed size of ${maxSpecBytes} bytes`,
      { byteLength, maxSpecBytes },
    );
  }
}

function parseRawStringSpec(rawText: string, maxYamlAliases: number): unknown {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    throw TaacError.inputValidationFailed('OpenAPI specification string must not be empty');
  }

  if (trimmed.startsWith('{')) {
    try {
      return JSON.parse(rawText);
    } catch {
      // Fall through to YAML 1.2 parser so flow-style YAML objects also parse cleanly.
    }
  }

  try {
    return parseYaml(rawText, {
      maxAliasCount: maxYamlAliases,
      uniqueKeys: true,
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw TaacError.inputValidationFailed(`Failed to parse OpenAPI JSON/YAML document: ${detail}`, err);
  }
}

function sanitizeValue(
  value: unknown,
  policy: OpenApiProtoKeyPolicy,
  maxDepth: number,
  depth: number,
  active: WeakSet<object>,
): unknown {
  if (depth > maxDepth) {
    throw TaacError.inputValidationFailed(
      `OpenAPI specification exceeds maximum structural nesting depth of ${maxDepth}`,
    );
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (active.has(value)) {
    throw TaacError.inputValidationFailed('Circular object reference in OpenAPI specification is forbidden');
  }

  active.add(value);
  try {
    if (Array.isArray(value)) {
      const out: unknown[] = [];
      for (const item of value) {
        out.push(sanitizeValue(item, policy, maxDepth, depth + 1, active));
      }
      return out;
    }

    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw TaacError.inputValidationFailed(
        'OpenAPI specification object carries a non-plain or mutated prototype',
      );
    }

    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.getOwnPropertyNames(src)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        if (policy === 'reject') {
          throw TaacError.inputValidationFailed(
            `Forbidden prototype key '${key}' in OpenAPI specification`,
          );
        }
        continue;
      }
      const cleanChild = sanitizeValue(src[key], policy, maxDepth, depth + 1, active);
      Object.defineProperty(out, key, {
        value: cleanChild,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  } finally {
    active.delete(value);
  }
}

function assertValidOpenApiShape(doc: Record<string, unknown>): asserts doc is OpenApiDocument {
  if (typeof doc['swagger'] === 'string' || doc['swagger'] !== undefined) {
    throw TaacError.inputValidationFailed(
      'Swagger 2.0 is not supported; provide an OpenAPI 3.0.x or 3.1.x document',
    );
  }

  const openapi = doc['openapi'];
  if (typeof openapi !== 'string' || !OPENAPI_VERSION_RE.test(openapi.trim())) {
    throw TaacError.inputValidationFailed(
      `Unsupported or missing OpenAPI version '${String(openapi ?? '')}': expected OpenAPI 3.0.x or 3.1.x`,
    );
  }

  const hasPaths = doc['paths'] !== undefined;
  const hasWebhooks = doc['webhooks'] !== undefined;
  if (!hasPaths && !hasWebhooks) {
    throw TaacError.inputValidationFailed(
      'Invalid OpenAPI specification: missing required paths or webhooks object',
    );
  }
  if (hasPaths && !isPlainObjectLike(doc['paths'])) {
    throw TaacError.inputValidationFailed('Invalid OpenAPI specification: paths must be an object');
  }
  if (hasWebhooks && !isPlainObjectLike(doc['webhooks'])) {
    throw TaacError.inputValidationFailed('Invalid OpenAPI specification: webhooks must be an object');
  }

  const info = doc['info'];
  if (info !== undefined) {
    if (!isPlainObjectLike(info)) {
      throw TaacError.inputValidationFailed('Invalid OpenAPI specification: info must be an object');
    }
    if (info['title'] !== undefined && typeof info['title'] !== 'string') {
      throw TaacError.inputValidationFailed('Invalid OpenAPI info.title: expected string');
    }
    if (info['version'] !== undefined && typeof info['version'] !== 'string') {
      throw TaacError.inputValidationFailed('Invalid OpenAPI info.version: expected string');
    }
  }

  const servers = doc['servers'];
  if (servers !== undefined) {
    if (!Array.isArray(servers)) {
      throw TaacError.inputValidationFailed('Invalid OpenAPI specification: servers must be an array');
    }
    for (let i = 0; i < servers.length; i += 1) {
      const srv = servers[i];
      if (!isPlainObjectLike(srv) || typeof srv['url'] !== 'string' || srv['url'].trim().length === 0) {
        throw TaacError.inputValidationFailed(`Invalid OpenAPI servers[${i}]: expected object with non-empty string url`);
      }
    }
  }

  const components = doc['components'];
  if (components !== undefined && !isPlainObjectLike(components)) {
    throw TaacError.inputValidationFailed('Invalid OpenAPI specification: components must be an object');
  }
}

export function loadOpenApiDocument(
  source: string | Uint8Array | Record<string, unknown>,
  options: LoadOpenApiOptions = {},
): OpenApiDocument {
  const maxSpecBytes = resolvePositiveLimit(options.maxSpecBytes, DEFAULT_MAX_OPENAPI_SPEC_BYTES);
  const protoPolicy = options.protoKeyPolicy ?? 'reject';
  const maxYamlAliases = resolvePositiveLimit(options.maxYamlAliases, DEFAULT_MAX_YAML_ALIASES);
  const maxDepth = resolvePositiveLimit(options.maxDepth, DEFAULT_MAX_LOAD_DEPTH);

  let parsed: unknown;
  if (typeof source === 'string') {
    assertByteBudget(Buffer.byteLength(source, 'utf8'), maxSpecBytes);
    parsed = parseRawStringSpec(source, maxYamlAliases);
  } else if (source instanceof Uint8Array) {
    assertByteBudget(source.byteLength, maxSpecBytes);
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(source);
    parsed = parseRawStringSpec(decoded, maxYamlAliases);
  } else if (isPlainObjectLike(source)) {
    parsed = source;
  } else {
    throw TaacError.inputValidationFailed(
      'OpenAPI source must be a JSON string, YAML string, Uint8Array, or plain object',
    );
  }

  const sanitized = sanitizeValue(parsed, protoPolicy, maxDepth, 0, new WeakSet<object>());
  if (!isPlainObjectLike(sanitized)) {
    throw TaacError.inputValidationFailed('OpenAPI specification root must decode to an object');
  }

  if (typeof source !== 'string' && !(source instanceof Uint8Array)) {
    const serialized = JSON.stringify(sanitized) ?? '';
    assertByteBudget(Buffer.byteLength(serialized, 'utf8'), maxSpecBytes);
  }

  assertValidOpenApiShape(sanitized);
  return sanitized;
}
