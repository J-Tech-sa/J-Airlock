// SPDX-License-Identifier: Apache-2.0
import { PRCExternalDeniedError } from '../schema/index.js';
import {
  PRC_HOST_SUFFIXES,
  PRC_IPV4_CIDRS,
  PRC_IPV6_PREFIXES,
  PRC_MODEL_PATTERNS,
  extractEmbeddedIpv4FromHextets,
  ipv4InCidr,
  ipv6InPrefix,
  parseIpv4Uint32,
  parseIpv6Hextets,
} from './prc-tables.js';

export interface NonPrcAirlockTarget {
  readonly url?: string | undefined;
  readonly model?: string | undefined;
  readonly provider?: string | undefined;
  readonly resolvedIps?: readonly string[] | undefined;
}

function stripHostBracketsZoneAndDot(rawHost: string): string {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  const pct = host.indexOf('%');
  if (pct >= 0) {
    host = host.slice(0, pct);
  }
  let end = host.length;
  while (end > 0 && host.charCodeAt(end - 1) === 46) end -= 1;
  return host.slice(0, end);
}

function extractNormalizedHost(rawUrlOrHost: string): string {
  const trimmed = rawUrlOrHost.trim();
  if (!trimmed) {
    return '';
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate =
    !hasScheme && (trimmed.match(/:/g)?.length ?? 0) >= 2 && !trimmed.startsWith('[') && !trimmed.includes('/')
      ? `http://[${trimmed}]`
      : hasScheme
        ? trimmed
        : `http://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    return stripHostBracketsZoneAndDot(parsed.hostname);
  } catch {
    const afterScheme = hasScheme ? trimmed.slice(trimmed.indexOf('://') + 3) : trimmed;
    const authority = afterScheme.split(/[/?#\\]/)[0] ?? '';
    const atIdx = authority.lastIndexOf('@');
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    if (hostPort.startsWith('[')) {
      const closeIdx = hostPort.indexOf(']');
      if (closeIdx > 0) {
        return stripHostBracketsZoneAndDot(hostPort.slice(1, closeIdx));
      }
    }
    const colonCount = hostPort.match(/:/g)?.length ?? 0;
    const hostOnly = colonCount === 1 ? hostPort.slice(0, hostPort.indexOf(':')) : hostPort;
    return stripHostBracketsZoneAndDot(hostOnly);
  }
}

function assertIpNotPrc(rawIp: string): void {
  const norm = stripHostBracketsZoneAndDot(rawIp);
  if (!norm) {
    return;
  }

  const ipv4 = parseIpv4Uint32(norm);
  if (ipv4 !== null) {
    for (const cidr of PRC_IPV4_CIDRS) {
      if (ipv4InCidr(ipv4, cidr.base, cidr.prefix)) {
        throw new PRCExternalDeniedError(
          `ERR_PRC_EXTERNAL_DENIED: IPv4 '${norm}' falls within barred PRC CIDR ${cidr.label}`,
          'prc_ipv4',
          { ip: norm, cidr: cidr.label },
        );
      }
    }
    return;
  }

  const hextets = parseIpv6Hextets(norm);
  if (!hextets) {
    return;
  }

  const embedded = extractEmbeddedIpv4FromHextets(hextets);
  if (embedded !== null) {
    for (const cidr of PRC_IPV4_CIDRS) {
      if (ipv4InCidr(embedded, cidr.base, cidr.prefix)) {
        throw new PRCExternalDeniedError(
          `ERR_PRC_EXTERNAL_DENIED: IPv6-embedded IPv4 '${norm}' falls within barred PRC CIDR ${cidr.label}`,
          'prc_ipv4',
          { ip: norm, cidr: cidr.label },
        );
      }
    }
  }

  for (const prefix of PRC_IPV6_PREFIXES) {
    if (ipv6InPrefix(hextets, prefix.hextets, prefix.prefix)) {
      throw new PRCExternalDeniedError(
        `ERR_PRC_EXTERNAL_DENIED: IPv6 '${norm}' falls within barred PRC prefix ${prefix.label}`,
        'prc_ipv6',
        { ip: norm, prefix: prefix.label },
      );
    }
  }
}

function assertHostNotPrc(host: string): void {
  if (!host) {
    return;
  }
  for (const suffix of PRC_HOST_SUFFIXES) {
    const cleanSuffix = suffix.startsWith('.') ? suffix.slice(1).toLowerCase() : suffix.toLowerCase();
    if (host === cleanSuffix || host.endsWith(`.${cleanSuffix}`)) {
      throw new PRCExternalDeniedError(
        `ERR_PRC_EXTERNAL_DENIED: Host '${host}' matches barred PRC domain suffix '${suffix}'`,
        'prc_host',
        { host, suffix },
      );
    }
  }
  assertIpNotPrc(host);
}

function assertModelOrProviderNotPrc(label: string, kind: 'model' | 'provider'): void {
  const normalized = label.trim().toLowerCase();
  if (!normalized) {
    return;
  }
  for (const entry of PRC_MODEL_PATTERNS) {
    if (entry.pattern.test(normalized)) {
      throw new PRCExternalDeniedError(
        `ERR_PRC_EXTERNAL_DENIED: ${kind} '${label}' matches barred PRC lineage '${entry.lineage}'`,
        'prc_model',
        { kind, value: label, lineage: entry.lineage },
      );
    }
  }
}

export function assertNonPrcAirlockTarget(target: NonPrcAirlockTarget): void {
  if (target.url !== undefined) {
    const host = extractNormalizedHost(target.url);
    assertHostNotPrc(host);
  }
  if (target.resolvedIps !== undefined) {
    for (const ip of target.resolvedIps) {
      assertIpNotPrc(ip);
    }
  }
  if (target.model !== undefined) {
    assertModelOrProviderNotPrc(target.model, 'model');
  }
  if (target.provider !== undefined) {
    assertModelOrProviderNotPrc(target.provider, 'provider');
  }
}
