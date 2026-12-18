// SPDX-License-Identifier: Apache-2.0

export type ProofPackTextSegment = { readonly text: string } | { readonly code: string };
export type ProofPackRichText = string | readonly ProofPackTextSegment[];

export function textSeg(text: string): ProofPackTextSegment {
  return { text };
}

export function codeSeg(code: string): ProofPackTextSegment {
  return { code };
}

export function stripBackticks(value: string): string {
  return value.replaceAll('`', '');
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function escapeHtmlNoBackticks(value: string): string {
  return escapeHtml(stripBackticks(value));
}

export function formatInlineCodeBdi(raw: string): string {
  const parts = raw.split('`');
  if (parts.length === 1) return escapeHtml(raw);

  const hasUnmatchedTrailing = parts.length % 2 === 0;
  const lastCodeIdx = hasUnmatchedTrailing ? parts.length - 3 : parts.length - 2;
  const out: string[] = [];

  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i] ?? '';
    if (i % 2 === 1 && i <= lastCodeIdx) {
      if (seg.length === 0) continue;
      out.push(`<bdi dir="ltr"><code class="jt-mono">${escapeHtml(seg)}</code></bdi>`);
    } else {
      out.push(escapeHtml(seg));
    }
  }
  return out.join('');
}

export function renderTextSegmentsHtml(input: ProofPackRichText): string {
  if (typeof input === 'string') return formatInlineCodeBdi(input);
  return input
    .map((seg) => {
      if ('code' in seg) {
        const clean = stripBackticks(seg.code);
        return clean.length === 0 ? '' : `<bdi dir="ltr"><code class="jt-mono">${escapeHtml(clean)}</code></bdi>`;
      }
      return escapeHtml(stripBackticks(seg.text));
    })
    .join('');
}

function normalizeInlineMarkdown(value: string): string {
  return value.replace(/[\r\n]+/g, ' ').replaceAll('|', '\\|');
}

export function escapeMarkdownHeading(value: string): string {
  return value
    .replace(/[\r\n]+/g, ' ')
    .replaceAll('`', '')
    .replace(/#/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function escapeMarkdownInlineCode(value: string): string {
  const cleaned = normalizeInlineMarkdown(stripBackticks(value));
  return `\`${cleaned}\``;
}

export function escapeMarkdownTableCell(value: string): string {
  const parts = value.split('`');
  if (parts.length === 1) return normalizeInlineMarkdown(value);

  const hasUnmatchedTrailing = parts.length % 2 === 0;
  const lastCodeIdx = hasUnmatchedTrailing ? parts.length - 3 : parts.length - 2;
  const out: string[] = [];

  for (let i = 0; i < parts.length; i += 1) {
    const seg = normalizeInlineMarkdown(parts[i] ?? '');
    if (i % 2 === 1 && i <= lastCodeIdx) {
      if (seg.length === 0) continue;
      out.push(`\`${seg}\``);
    } else {
      out.push(seg);
    }
  }
  return out.join('');
}

export function renderTextSegmentsMarkdown(input: ProofPackRichText): string {
  if (typeof input === 'string') return escapeMarkdownTableCell(input);
  return input
    .map((seg) => {
      if ('code' in seg) {
        const clean = stripBackticks(seg.code);
        return clean.length === 0 ? '' : escapeMarkdownInlineCode(clean);
      }
      return escapeMarkdownTableCell(stripBackticks(seg.text));
    })
    .join('');
}
