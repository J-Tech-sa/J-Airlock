// SPDX-License-Identifier: Apache-2.0
import { AIRLOCK_ERROR_CODES, ExternalSsrfDeniedError } from '../schema/index.js';
import { assertNonPrcAirlockTarget } from './non-prc-guard.js';
import {
  ALIBABA_METADATA_IPV4,
  AWS_METADATA_IPV6,
  LINK_LOCAL_IPV4_BASE,
  LINK_LOCAL_IPV6,
  METADATA_HOST_SUFFIXES,
  extractEmbeddedIpv4FromHextets,
  ipv4InCidr,
  ipv6InPrefix,
  isPrivateOrReservedIpv4,
  isPrivateOrReservedIpv6,
  isReservedControlPort,
  parseIpv4Uint32,
  parseIpv6Hextets,
} from './prc-tables.js';
import { dispatchSocketPinnedHttp } from './ssrf-transport.js';

export interface DnsResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type DnsLookupFn = (hostname: string) => Promise<readonly DnsResolvedAddress[]>;

export type ExternalFetchTransport = (
  url: string,
  init: RequestInit & { readonly pinnedIp: string; readonly family: 4 | 6 },
) => Promise<Response>;

export interface SafeResolvedIpOptions {
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly requireLocalPrivate?: boolean | undefined;
}

export interface SafeResolvedIpResult {
  readonly family: 4 | 6;
  readonly normalizedIp: string;
}

export interface SafeExternalFetchInit extends Omit<RequestInit, 'signal'> {
  readonly signal?: AbortSignal | null | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly requireLocalPrivate?: boolean | undefined;
  readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined;
  readonly dnsLookup?: DnsLookupFn | undefined;
  readonly transport?: ExternalFetchTransport | undefined;
}

const NUMERIC_LABEL_RE = /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i;

function ssrfDenied(
  message: string,
  reason: 'metadata_ip' | 'private_ip' | 'reserved_port',
  details?: Readonly<Record<string, unknown>>,
): ExternalSsrfDeniedError {
  return new ExternalSsrfDeniedError(AIRLOCK_ERROR_CODES.EXTERNAL_SSRF_DENIED, message, reason, details);
}

function invalidUrl(message: string, details?: Readonly<Record<string, unknown>>): ExternalSsrfDeniedError {
  return new ExternalSsrfDeniedError(AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID, message, 'scheme', details);
}

function sanitizeBracketedZoneInUrl(rawUrl: string, schemeEnd: number): string {
  const afterScheme = rawUrl.slice(schemeEnd);
  const sepIdx = afterScheme.search(/[/?#\\]/);
  const authority = sepIdx >= 0 ? afterScheme.slice(0, sepIdx) : afterScheme;
  const suffix = sepIdx >= 0 ? afterScheme.slice(sepIdx) : '';
  if (!authority.startsWith('[')) return rawUrl;
  const closeIdx = authority.indexOf(']');
  if (closeIdx <= 1) return rawUrl;
  const inner = authority.slice(1, closeIdx);
  const pct = inner.indexOf('%');
  if (pct < 0) return rawUrl;
  return `${rawUrl.slice(0, schemeEnd)}[${inner.slice(0, pct)}]${authority.slice(closeIdx + 1)}${suffix}`;
}

function stripTrailingDots(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 46) end -= 1;
  return value.slice(0, end);
}

function rejectNonCanonicalIpv4Host(rawHost: string, rawUrl: string): void {
  const trimmed = stripTrailingDots(rawHost);
  if (!trimmed || trimmed.startsWith('[')) return;
  const labels = trimmed.split('.');
  if (labels.length > 0 && labels.every((lbl) => NUMERIC_LABEL_RE.test(lbl))) {
    if (parseIpv4Uint32(trimmed) === null) {
      throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: Non-canonical IPv4 literal '${trimmed}' in '${rawUrl}'`, {
        host: trimmed,
      });
    }
  }
}

export function validateExternalUrl(
  rawUrl: string,
  options?: { readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined },
): URL {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw invalidUrl('ERR_EXTERNAL_URL_INVALID: External URL must be a non-empty string');
  }
  const trimmed = rawUrl.trim();
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(trimmed);
  if (!schemeMatch) {
    throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: URL '${trimmed}' must specify http:// or https://`);
  }
  const scheme = (schemeMatch[1] ?? '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: Disallowed scheme '${scheme}:'`);
  }

  const afterScheme = trimmed.slice(schemeMatch[0].length);
  const rawAuthority = afterScheme.split(/[/?#\\]/)[0] ?? '';
  if (rawAuthority.includes('@')) {
    throw new ExternalSsrfDeniedError(
      AIRLOCK_ERROR_CODES.EXTERNAL_USERINFO_BLOCKED,
      'ERR_EXTERNAL_USERINFO_BLOCKED: URL authority must not contain userinfo (@)',
      'userinfo',
    );
  }
  if (!rawAuthority.startsWith('[')) {
    const colonIdx = rawAuthority.indexOf(':');
    rejectNonCanonicalIpv4Host(colonIdx >= 0 ? rawAuthority.slice(0, colonIdx) : rawAuthority, trimmed);
  }

  let parsed: URL;
  try {
    parsed = new URL(sanitizeBracketedZoneInUrl(trimmed, schemeMatch[0].length));
  } catch {
    throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: Malformed external URL '${trimmed}'`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: Disallowed scheme '${parsed.protocol}'`);
  }
  if (parsed.username || parsed.password) {
    throw new ExternalSsrfDeniedError(
      AIRLOCK_ERROR_CODES.EXTERNAL_USERINFO_BLOCKED,
      'ERR_EXTERNAL_USERINFO_BLOCKED: URL userinfo is forbidden',
      'userinfo',
    );
  }
  if (parsed.hostname.endsWith('.')) {
    parsed.hostname = stripTrailingDots(parsed.hostname);
  }
  const normHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!normHost) {
    throw invalidUrl('ERR_EXTERNAL_URL_INVALID: External URL must contain a valid hostname');
  }
  for (const metaHost of METADATA_HOST_SUFFIXES) {
    if (normHost === metaHost || normHost.endsWith(`.${metaHost}`)) {
      throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Metadata hostname '${normHost}' is blocked`, 'metadata_ip', {
        host: normHost,
      });
    }
  }
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : parsed.protocol === 'https:' ? 443 : 80;
  if (isReservedControlPort(port, options?.reservedControlPorts)) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Port ${port} is a reserved internal control port`, 'reserved_port', {
      port,
      host: normHost,
    });
  }
  return parsed;
}

function normalizeIpLiteral(ip: string): string {
  let norm = ip.trim().toLowerCase();
  if (norm.startsWith('[') && norm.endsWith(']')) norm = norm.slice(1, -1);
  const pct = norm.indexOf('%');
  if (pct >= 0) norm = norm.slice(0, pct);
  return stripTrailingDots(norm);
}

function enforceIpVisibilityPolicy(isPrivate: boolean, norm: string, options?: SafeResolvedIpOptions): void {
  if (isPrivate && !options?.allowPrivateNetwork && !options?.requireLocalPrivate) {
    throw ssrfDenied(
      `ERR_EXTERNAL_SSRF_DENIED: Private/loopback/CGNAT/ULA IP '${norm}' requires allowPrivateNetwork or requireLocalPrivate`,
      'private_ip',
      { ip: norm },
    );
  }
  if (!isPrivate && options?.requireLocalPrivate) {
    throw ssrfDenied(
      `ERR_EXTERNAL_SSRF_DENIED: Public IP '${norm}' rejected when requireLocalPrivate is enabled`,
      'private_ip',
      { ip: norm },
    );
  }
}

function assertIpv4Safe(u: number, norm: string, options?: SafeResolvedIpOptions): SafeResolvedIpResult {
  if (ipv4InCidr(u, LINK_LOCAL_IPV4_BASE, 16) || u === ALIBABA_METADATA_IPV4) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Metadata/link-local IP '${norm}' is blocked`, 'metadata_ip', { ip: norm });
  }
  if ((u >>> 24) === 0) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Unspecified IP '${norm}' is blocked`, 'private_ip', { ip: norm });
  }
  assertNonPrcAirlockTarget({ resolvedIps: [norm] });
  if ((u >>> 24) >= 224) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Multicast/reserved IP '${norm}' is blocked`, 'private_ip', { ip: norm });
  }
  enforceIpVisibilityPolicy(isPrivateOrReservedIpv4(u), norm, options);
  return { family: 4, normalizedIp: norm };
}

function assertIpv6Safe(h: readonly number[], norm: string, options?: SafeResolvedIpOptions): SafeResolvedIpResult {
  const embedded = extractEmbeddedIpv4FromHextets(h);
  if (embedded !== null) {
    if (ipv4InCidr(embedded, LINK_LOCAL_IPV4_BASE, 16) || embedded === ALIBABA_METADATA_IPV4) {
      throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Embedded metadata IP '${norm}' is blocked`, 'metadata_ip', { ip: norm });
    }
    if ((embedded >>> 24) === 0) {
      throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Embedded unspecified IP '${norm}' is blocked`, 'private_ip', { ip: norm });
    }
  }
  if (ipv6InPrefix(h, AWS_METADATA_IPV6, 128) || ipv6InPrefix(h, LINK_LOCAL_IPV6, 10)) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: IPv6 metadata/link-local '${norm}' is blocked`, 'metadata_ip', { ip: norm });
  }
  if (h.every((x) => x === 0)) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Unspecified IPv6 '${norm}' is blocked`, 'private_ip', { ip: norm });
  }
  assertNonPrcAirlockTarget({ resolvedIps: [norm] });
  if (((h[0] ?? 0) & 0xff00) === 0xff00) {
    throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: Multicast IPv6 '${norm}' is blocked`, 'private_ip', { ip: norm });
  }
  enforceIpVisibilityPolicy(isPrivateOrReservedIpv6(h), norm, options);
  return { family: 6, normalizedIp: norm };
}

export function assertSafeResolvedIp(ip: string, options?: SafeResolvedIpOptions): SafeResolvedIpResult {
  const norm = normalizeIpLiteral(ip);
  if (!norm) {
    throw invalidUrl('ERR_EXTERNAL_URL_INVALID: Empty IP address');
  }
  const ipv4 = parseIpv4Uint32(norm);
  if (ipv4 !== null) {
    return assertIpv4Safe(ipv4, norm, options);
  }
  const hextets = parseIpv6Hextets(norm);
  if (hextets !== null) {
    return assertIpv6Safe(hextets, norm, options);
  }
  throw invalidUrl(`ERR_EXTERNAL_URL_INVALID: Invalid IP address '${ip}'`);
}

export async function safeExternalFetch(rawUrl: string, init: SafeExternalFetchInit = {}): Promise<Response> {
  const { allowPrivateNetwork, requireLocalPrivate, reservedControlPorts, dnsLookup, transport, ...requestInit } = init;

  assertNonPrcAirlockTarget({ url: rawUrl });
  const url = validateExternalUrl(rawUrl, { reservedControlPorts });

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isIpLiteral = parseIpv4Uint32(host) !== null || parseIpv6Hextets(host) !== null;
  const ipCheckOpts: SafeResolvedIpOptions = { allowPrivateNetwork, requireLocalPrivate };

  let validated: SafeResolvedIpResult[];
  if (isIpLiteral) {
    validated = [assertSafeResolvedIp(host, ipCheckOpts)];
  } else {
    const addresses = dnsLookup
      ? await dnsLookup(host)
      : await (await import('node:dns/promises')).lookup(host, { all: true, verbatim: true });
    if (!Array.isArray(addresses) || addresses.length === 0) {
      throw ssrfDenied(`ERR_EXTERNAL_SSRF_DENIED: DNS lookup returned zero addresses for '${host}'`, 'private_ip', {
        host,
      });
    }
    validated = addresses.map((rec) => assertSafeResolvedIp(rec.address, ipCheckOpts));
  }

  const primary = validated[0]!;
  const cleanRequestInit: RequestInit = {
    ...requestInit,
    signal: requestInit.signal ?? null,
    redirect: 'manual',
  };

  const response = transport
    ? await transport(url.toString(), {
        ...cleanRequestInit,
        pinnedIp: primary.normalizedIp,
        family: primary.family,
      })
    : await dispatchSocketPinnedHttp(url, primary, cleanRequestInit);

  if (response.status >= 300 && response.status < 400) {
    try {
      await response.body?.cancel();
    } catch {
      // Ignore stream cancellation error before failing closed.
    }
    throw new ExternalSsrfDeniedError(
      AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED,
      `ERR_EXTERNAL_REDIRECT_BLOCKED: HTTP ${response.status} redirect blocked for '${url.toString()}'`,
      'redirect',
      { status: response.status },
    );
  }

  return response;
}
