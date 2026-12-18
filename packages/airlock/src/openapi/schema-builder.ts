// SPDX-License-Identifier: Apache-2.0
import {
  pii,
  z,
  type GoldenTest,
  type PiiCategory,
} from '@j-tech-sa/taac';
import {
  inferOpenApiPiiCategory,
  type OpenApiDraftField,
  type OpenApiToolDraft,
} from '@j-tech-sa/taac-http';

export interface WrappedPiiFieldRef {
  readonly toolId: string;
  readonly direction: 'input' | 'output';
  readonly fieldName: string;
  readonly category: PiiCategory;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function tagIfPii<T extends z.ZodTypeAny>(schema: T, category: PiiCategory | undefined): T {
  return category !== undefined ? pii(schema, { category }) : schema;
}

function buildEnumSchema(values: readonly (string | number)[]): z.ZodTypeAny | undefined {
  if (values.length === 0) return undefined;
  if (values.every((v): v is string => typeof v === 'string')) {
    return z.enum(values as [string, ...string[]]);
  }
  const [first, second, ...rest] = values.map((v) => z.literal(v));
  if (!first) return undefined;
  if (!second) return first;
  return z.union([first, second, ...rest]);
}

function buildObjectZodFromRecord(
  schema: Record<string, unknown>,
  recordPii?: (fieldName: string, category: PiiCategory) => void,
  depth = 0,
): z.ZodTypeAny {
  const props = isPlainRecord(schema['properties']) ? schema['properties'] : undefined;
  if (!props || depth >= 8) {
    return z.record(z.string(), z.unknown());
  }
  const requiredSet = new Set(
    Array.isArray(schema['required']) ? schema['required'].filter((r): r is string => typeof r === 'string') : [],
  );
  const shape: Record<string, z.ZodTypeAny> = {};
  for (const [propKey, propRaw] of Object.entries(props)) {
    const propSchema = isPlainRecord(propRaw) ? propRaw : {};
    const cat = inferOpenApiPiiCategory(propKey, propSchema);
    if (cat && recordPii) recordPii(propKey, cat);
    const base = buildZodFromSchemaNode(propKey, propSchema, undefined, cat, recordPii, depth + 1);
    shape[propKey] = requiredSet.has(propKey) ? base : base.optional();
  }
  return z.object(shape);
}

export function buildZodFromSchemaNode(
  fieldName: string,
  rawSchema: Record<string, unknown>,
  enumValues: readonly (string | number)[] | undefined,
  explicitCategory: PiiCategory | undefined,
  recordPii?: (name: string, category: PiiCategory) => void,
  depth = 0,
): z.ZodTypeAny {
  const category = explicitCategory ?? inferOpenApiPiiCategory(fieldName, rawSchema);
  const rawEnum =
    enumValues ??
    (Array.isArray(rawSchema['enum'])
      ? rawSchema['enum'].filter((v): v is string | number => typeof v === 'string' || typeof v === 'number')
      : undefined);

  if (rawEnum && rawEnum.length > 0) {
    const enumSchema = buildEnumSchema(rawEnum);
    if (enumSchema) return tagIfPii(enumSchema, category);
  }

  const rawType = Array.isArray(rawSchema['type'])
    ? rawSchema['type'].find((t): t is string => typeof t === 'string' && t !== 'null')
    : rawSchema['type'];

  if (rawType === 'integer') return z.number().int();
  if (rawType === 'number') return z.number();
  if (rawType === 'boolean') return z.boolean();
  if (rawType === 'array') {
    const itemSchema = isPlainRecord(rawSchema['items']) ? rawSchema['items'] : {};
    return z.array(buildZodFromSchemaNode(`${fieldName}_item`, itemSchema, undefined, undefined, recordPii, depth + 1));
  }
  if (rawType === 'object' || isPlainRecord(rawSchema['properties'])) {
    return buildObjectZodFromRecord(rawSchema, recordPii, depth);
  }
  return tagIfPii(z.string(), category);
}

export function buildDraftFieldShape(
  fields: readonly OpenApiDraftField[],
  toolId: string,
  direction: 'input' | 'output',
  piiCollector: WrappedPiiFieldRef[],
): Record<string, z.ZodTypeAny> {
  const shape: Record<string, z.ZodTypeAny> = {};
  for (const field of fields) {
    const category = field.piiCategory ?? inferOpenApiPiiCategory(field.name, field.schema);
    if (category !== undefined) {
      piiCollector.push({ toolId, direction, fieldName: field.name, category });
    }
    const base = buildZodFromSchemaNode(
      field.name,
      field.schema,
      field.enumValues,
      category,
      (nestedName, nestedCat) => {
        piiCollector.push({ toolId, direction, fieldName: `${field.name}.${nestedName}`, category: nestedCat });
      },
    );
    shape[field.name] = field.required ? base : base.optional();
  }
  return shape;
}

function sampleValueForSchemaNode(rawSchema: Record<string, unknown>, depth = 0): unknown {
  if (Array.isArray(rawSchema['enum']) && rawSchema['enum'].length > 0) {
    return rawSchema['enum'][0];
  }
  const rawType = Array.isArray(rawSchema['type'])
    ? rawSchema['type'].find((t): t is string => typeof t === 'string' && t !== 'null')
    : rawSchema['type'];
  if (rawType === 'integer' || rawType === 'number') return 1;
  if (rawType === 'boolean') return false;
  if (rawType === 'array') return [];
  if (rawType === 'object' || isPlainRecord(rawSchema['properties'])) {
    if (depth >= 6 || !isPlainRecord(rawSchema['properties'])) return {};
    const reqSet = new Set(
      Array.isArray(rawSchema['required'])
        ? rawSchema['required'].filter((r): r is string => typeof r === 'string')
        : [],
    );
    const nested: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rawSchema['properties'])) {
      if (reqSet.has(k)) {
        nested[k] = isPlainRecord(v) ? sampleValueForSchemaNode(v, depth + 1) : 'sample';
      }
    }
    return nested;
  }
  return 'sample';
}

function sampleValueForField(field: OpenApiDraftField): unknown {
  if (field.enumValues && field.enumValues.length > 0) return field.enumValues[0];
  if (field.type === 'integer' || field.type === 'number') return 1;
  if (field.type === 'boolean') return false;
  if (field.type === 'array') return [];
  if (field.type === 'object') return sampleValueForSchemaNode(field.schema);
  return 'sample';
}

function buildSampleObject(fields: readonly OpenApiDraftField[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    if (f.required) out[f.name] = sampleValueForField(f);
  }
  return out;
}

export function createDraftBootGoldenTests(
  draft: OpenApiToolDraft,
  baseUrl: string,
  override?: GoldenTest<any, any, any>[],
): GoldenTest<any, any, any>[] {
  if (override && override.length > 0) return override;
  const sampleInput = buildSampleObject([...draft.pathParams, ...draft.queryParams, ...draft.bodyFields]);
  const sampleOutput = buildSampleObject(draft.outputFields);
  return [
    {
      name: `${draft.toolId}_boot_contract`,
      input: sampleInput,
      mockPorts: () => ({
        restProxy: {
          async request() {
            return { status: 200, ok: true, url: baseUrl, headers: {}, data: sampleOutput };
          },
        },
      }),
      expectOutput: (output) => output !== undefined,
    },
  ];
}
