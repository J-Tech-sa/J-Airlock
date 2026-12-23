// SPDX-License-Identifier: Apache-2.0
import {
  NdmoDataClassificationSchema,
  NdmoGovernanceReceiptSchema,
  NdmoRetentionDaysSchema,
  type NdmoDataClassification,
} from '../schema/index.js';
import { escapeMarkdownInlineCode } from './proof-pack-segments.js';

export interface NdmoProofPackMetadata {
  readonly classification?: NdmoDataClassification | undefined;
  readonly retentionDays?: number | undefined;
}

export function resolveNdmoProofPackMetadata(
  classification?: NdmoDataClassification | undefined,
  retentionDays?: number | undefined,
): NdmoProofPackMetadata | undefined {
  if (classification === undefined && retentionDays === undefined) return undefined;
  const parsedClass = classification !== undefined ? NdmoDataClassificationSchema.parse(classification) : undefined;
  const parsedDays = retentionDays !== undefined ? NdmoRetentionDaysSchema.parse(retentionDays) : undefined;
  return Object.freeze({
    ...(parsedClass !== undefined ? { classification: parsedClass } : {}),
    ...(parsedDays !== undefined ? { retentionDays: parsedDays } : {}),
  });
}

export function mergeNdmoOcsfAttrs(
  sample: Readonly<Record<string, unknown>>,
  ndmo?: NdmoProofPackMetadata | undefined,
): Readonly<Record<string, unknown>> {
  if (!ndmo) return sample;
  const existing = sample['unmapped_attrs'];
  const attrs: Record<string, unknown> =
    existing !== null && typeof existing === 'object' && !Array.isArray(existing)
      ? { ...(existing as Record<string, unknown>) }
      : {};
  if (ndmo.classification !== undefined) attrs['ndmo_classification'] = ndmo.classification;
  if (ndmo.retentionDays !== undefined) attrs['ndmo_retention_days'] = String(ndmo.retentionDays);
  return { ...sample, unmapped_attrs: attrs };
}

export function buildNdmoManifestRows(
  locale: 'en' | 'ar',
  ndmo?: NdmoProofPackMetadata | undefined,
): readonly (readonly [string, string])[] {
  if (!ndmo) return [];
  const rows: Array<readonly [string, string]> = [];
  if (ndmo.classification !== undefined) {
    rows.push([locale === 'ar' ? 'تصنيف البيانات (NDMO)' : 'NDMO Classification', ndmo.classification]);
  }
  if (ndmo.retentionDays !== undefined) {
    rows.push([
      locale === 'ar' ? 'سياسة الاحتفاظ' : 'Retention Policy',
      locale === 'ar' ? `${ndmo.retentionDays} يوماً` : `${ndmo.retentionDays} days`,
    ]);
  }
  return rows;
}

export function buildNdmoSummaryMarkdownSection(ndmo?: NdmoProofPackMetadata | undefined): string {
  if (!ndmo) return '';
  const lines: string[] = [];
  if (ndmo.classification !== undefined) {
    lines.push(`- **NDMO Classification:** ${escapeMarkdownInlineCode(ndmo.classification)}`);
  }
  if (ndmo.retentionDays !== undefined) {
    lines.push(`- **Retention Policy:** ${escapeMarkdownInlineCode(`${ndmo.retentionDays} days`)}`);
  }
  return lines.length > 0 ? `\n${lines.join('\n')}` : '';
}

export function verifySummaryNdmoMetadata(
  summaryObj: Readonly<Record<string, unknown>>,
  issues: Array<{ readonly code: string; readonly message: string; readonly target?: string | undefined }>,
): void {
  if (!Object.hasOwn(summaryObj, 'ndmoGovernance') || summaryObj['ndmoGovernance'] === undefined) return;
  const parsed = NdmoGovernanceReceiptSchema.safeParse(summaryObj['ndmoGovernance']);
  if (!parsed.success) {
    const detail = parsed.error.issues[0]?.message ?? 'Malformed ndmoGovernance object';
    issues.push({
      code: 'ERR_INVALID_NDMO_METADATA',
      message: `Invalid summary.json ndmoGovernance metadata: ${detail}`,
      target: 'summary.json',
    });
  }
}
