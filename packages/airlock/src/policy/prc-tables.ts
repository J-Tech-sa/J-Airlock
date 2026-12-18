// SPDX-License-Identifier: Apache-2.0

export const PRC_HOST_SUFFIXES: readonly string[] = Object.freeze([
  '.cn',
  '.xn--fiqs8s',
  '.xn--fiqz8s',
  '.hk',
  '.mo',
  'deepseek.com',
  'aliyun.com',
  'aliyuncs.com',
  'dashscope.aliyuncs.com',
  'baidu.com',
  'baidubce.com',
  'bigmodel.cn',
  'zhipu.ai',
  'moonshot.cn',
  'moonshot.ai',
  'lingyiwanwu.com',
  '01.ai',
  'baichuan-ai.com',
  'internlm.org',
  'openbmb.cn',
  'openbmb.org',
  'tencentcloudapi.com',
  'tencent.com',
  'myqcloud.com',
  'minimax.chat',
  'minimax.io',
  'minimaxi.com',
  'stepfun.com',
  'baai.ac.cn',
  'qianfan.baidubce.com',
  'volcengine.com',
  'volces.com',
]);

export const METADATA_HOST_SUFFIXES: readonly string[] = Object.freeze([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
]);

export interface PrcModelPattern {
  readonly pattern: RegExp;
  readonly lineage: string;
}

export const PRC_MODEL_PATTERNS: readonly PrcModelPattern[] = Object.freeze([
  { pattern: /\b(?:qwen\w*|qwq\w*)/i, lineage: 'Alibaba Qwen / QwQ' },
  { pattern: /\bdeepseek\w*/i, lineage: 'DeepSeek' },
  { pattern: /\bbaichuan\w*/i, lineage: 'Baichuan' },
  { pattern: /\b(?:chatglm\w*|glm-?\w+|cogvlm\w*|zhipu\w*)/i, lineage: 'Zhipu GLM' },
  { pattern: /\b(?:yi-?\w+|01\.ai|lingyiwanwu)/i, lineage: '01.AI Yi' },
  { pattern: /\bintern(?:lm|vl)\w*/i, lineage: 'Shanghai AI Lab InternLM' },
  { pattern: /\b(?:minicpm\w*|openbmb)/i, lineage: 'OpenBMB MiniCPM' },
  { pattern: /\bhunyuan\w*/i, lineage: 'Tencent Hunyuan' },
  { pattern: /\b(?:ernie\w*|paddlepaddle|paddleocr)/i, lineage: 'Baidu ERNIE / Paddle' },
  { pattern: /\b(?:moonshot\w*|kimi\w*)/i, lineage: 'Moonshot Kimi' },
  { pattern: /\bminimax\w*/i, lineage: 'MiniMax' },
  { pattern: /\b(?:step-?\w+|stepfun)/i, lineage: 'StepFun' },
  { pattern: /\b(?:bge-|mge-|baai)/i, lineage: 'BAAI BGE' },
]);

export function parseIpv4Uint32(ip: string): number | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) {
    return null;
  }
  let out = 0;
  for (let i = 1; i <= 4; i += 1) {
    const part = match[i];
    if (!part || (part.length > 1 && part.startsWith('0'))) {
      return null;
    }
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) {
      return null;
    }
    out = ((out << 8) | val) >>> 0;
  }
  return out;
}

function parseHextetSegments(segments: readonly string[]): number[] | null {
  const out: number[] = [];
  for (const seg of segments) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) {
      return null;
    }
    out.push(Number.parseInt(seg, 16));
  }
  return out;
}

export function parseIpv6Hextets(rawIp: string): number[] | null {
  let ip = rawIp.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx >= 0) {
    ip = ip.slice(0, zoneIdx);
  }
  if (!ip.includes(':')) {
    return null;
  }

  const lastColon = ip.lastIndexOf(':');
  const tail = ip.slice(lastColon + 1);
  if (tail.includes('.')) {
    const ipv4 = parseIpv4Uint32(tail);
    if (ipv4 === null) {
      return null;
    }
    const hi = ((ipv4 >>> 16) & 0xffff).toString(16);
    const lo = (ipv4 & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblIdx = ip.indexOf('::');
  if (dblIdx >= 0) {
    if (ip.indexOf('::', dblIdx + 2) >= 0) {
      return null;
    }
    const leftRaw = ip.slice(0, dblIdx);
    const rightRaw = ip.slice(dblIdx + 2);
    const left = parseHextetSegments(leftRaw ? leftRaw.split(':') : []);
    const right = parseHextetSegments(rightRaw ? rightRaw.split(':') : []);
    if (!left || !right || left.length + right.length >= 8) {
      return null;
    }
    const zeros = new Array<number>(8 - left.length - right.length).fill(0);
    const out = [...left, ...zeros, ...right];
    return out.length === 8 ? out : null;
  }

  const parts = ip.split(':');
  if (parts.length !== 8) {
    return null;
  }
  return parseHextetSegments(parts);
}

export function extractEmbeddedIpv4FromHextets(h: readonly number[]): number | null {
  if (h.length !== 8) {
    return null;
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    return (((h[6] ?? 0) << 16) | (h[7] ?? 0)) >>> 0;
  }
  // ::/96 (IPv4-compatible IPv6, excluding :: and ::1)
  if (
    h[0] === 0 &&
    h[1] === 0 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    (h[6] !== 0 || (h[7] ?? 0) > 1)
  ) {
    return (((h[6] ?? 0) << 16) | (h[7] ?? 0)) >>> 0;
  }
  // 64:ff9b::/96 (RFC 6052 Well-Known NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return (((h[6] ?? 0) << 16) | (h[7] ?? 0)) >>> 0;
  }
  // 64:ff9b:1::/48 (RFC 8215 Local-Use NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
    return (((h[6] ?? 0) << 16) | (h[7] ?? 0)) >>> 0;
  }
  return null;
}

export function ipv4InCidr(ipv4: number, baseUint: number, prefixLen: number): boolean {
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) {
    return false;
  }
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return ((ipv4 & mask) >>> 0) === ((baseUint & mask) >>> 0);
}

export function ipv6InPrefix(
  h: readonly number[],
  prefixHextets: readonly number[],
  prefixLen: number,
): boolean {
  if (h.length !== 8 || prefixHextets.length !== 8 || !Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 128) {
    return false;
  }
  const fullHextets = Math.floor(prefixLen / 16);
  for (let i = 0; i < fullHextets; i += 1) {
    if (h[i] !== prefixHextets[i]) {
      return false;
    }
  }
  const remBits = prefixLen % 16;
  if (remBits > 0) {
    const mask = (0xffff << (16 - remBits)) & 0xffff;
    if (((h[fullHextets] ?? 0) & mask) !== ((prefixHextets[fullHextets] ?? 0) & mask)) {
      return false;
    }
  }
  return true;
}

export interface PrcIpv4Cidr {
  readonly label: string;
  readonly base: number;
  readonly prefix: number;
}

export interface PrcIpv6Prefix {
  readonly label: string;
  readonly hextets: readonly number[];
  readonly prefix: number;
}

export const PRC_IPV4_CIDRS: readonly PrcIpv4Cidr[] = Object.freeze(
  (
    [
      ['223.5.5.5', 32],
      ['223.6.6.6', 32],
      ['114.114.114.114', 32],
      ['119.29.29.29', 32],
      ['180.76.76.76', 32],
      ['223.0.0.0', 11],
      ['119.28.0.0', 15],
      ['47.88.0.0', 13],
      ['101.226.0.0', 16],
      ['112.0.0.0', 10],
      ['113.0.0.0', 10],
      ['114.0.0.0', 10],
      ['115.0.0.0', 10],
      ['116.128.0.0', 10],
      ['117.0.0.0', 10],
      ['118.0.0.0', 10],
      ['120.0.0.0', 11],
      ['121.0.0.0', 10],
      ['180.76.0.0', 16],
      ['182.0.0.0', 11],
      ['183.0.0.0', 10],
      ['202.96.0.0', 12],
      ['218.0.0.0', 11],
      ['219.128.0.0', 11],
      ['220.160.0.0', 11],
      ['221.0.0.0', 11],
      ['222.0.0.0', 11],
    ] as const
  ).map(([addr, prefix]) => {
    const base = parseIpv4Uint32(addr);
    if (base === null) {
      throw new Error(`Invalid PRC IPv4 CIDR base: ${addr}`);
    }
    return Object.freeze({
      label: `${addr}/${prefix}`,
      base,
      prefix,
    });
  }),
);

export const PRC_IPV6_PREFIXES: readonly PrcIpv6Prefix[] = Object.freeze(
  (
    [
      ['240e::', 16],
      ['2408::', 16],
      ['2409::', 16],
      ['240c::', 16],
      ['2400:da00::', 32],
      ['2402:4e00::', 32],
      ['2400:3200::', 32],
      ['2001:da8::', 32],
      ['2001:250::', 32],
    ] as const
  ).map(([addr, prefix]) => {
    const hextets = parseIpv6Hextets(addr);
    if (!hextets) {
      throw new Error(`Invalid PRC IPv6 prefix: ${addr}`);
    }
    return Object.freeze({
      label: `${addr}/${prefix}`,
      hextets: Object.freeze(hextets),
      prefix,
    });
  }),
);

export const UNSPECIFIED_IPV4_BASE = parseIpv4Uint32('0.0.0.0')!;
export const LINK_LOCAL_IPV4_BASE = parseIpv4Uint32('169.254.0.0')!;
export const CGNAT_IPV4_BASE = parseIpv4Uint32('100.64.0.0')!;
export const ALIBABA_METADATA_IPV4 = parseIpv4Uint32('100.100.100.200')!;
export const AWS_METADATA_IPV6: readonly number[] = Object.freeze(parseIpv6Hextets('fd00:ec2::254')!);
export const LINK_LOCAL_IPV6: readonly number[] = Object.freeze(parseIpv6Hextets('fe80::')!);

export function isPrivateOrReservedIpv4(u: number): boolean {
  const first = u >>> 24;
  const second = (u >>> 16) & 0xff;
  if (first === 0 || first === 10 || first === 127) return true;
  if (first === 100 && second >= 64 && second <= 127) return true;
  if (first === 169 && second === 254) return true;
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 168) return true;
  if (first >= 224) return true;
  return false;
}

export function isPrivateOrReservedIpv6(h: readonly number[]): boolean {
  if (h.length !== 8) {
    return false;
  }
  const embedded = extractEmbeddedIpv4FromHextets(h);
  if (embedded !== null) {
    return isPrivateOrReservedIpv4(embedded);
  }
  const h0 = h[0] ?? 0;
  // :: and ::1
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && (h[7] ?? 0) <= 1) {
    return true;
  }
  // fc00::/7 (ULA)
  if ((h0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local) and fec0::/10 (Deprecated site-local)
  if ((h0 & 0xffc0) === 0xfe80 || (h0 & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((h0 & 0xff00) === 0xff00) return true;
  return false;
}

export function isReservedControlPort(
  port?: number,
  extraRanges: ReadonlyArray<number | readonly [number, number]> = [],
): boolean {
  if (port === undefined || !Number.isInteger(port) || extraRanges.length === 0) {
    return false;
  }
  for (const entry of extraRanges) {
    if (typeof entry === 'number') {
      if (port === entry) return true;
    } else {
      const [minPort, maxPort] = entry;
      if (port >= minPort && port <= maxPort) return true;
    }
  }
  return false;
}
