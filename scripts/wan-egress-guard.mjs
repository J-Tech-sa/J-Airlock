// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import module from 'node:module';
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import dgram from 'node:dgram';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';

const ALLOW_LOOPBACK = process.env.J_AIRLOCK_ALLOW_LOOPBACK === '1';
const ALLOW_LOCAL_UDS = process.env.J_AIRLOCK_ALLOW_LOCAL_UDS === '1';
const ALLOW_LOCAL = ALLOW_LOOPBACK || ALLOW_LOCAL_UDS;
const MODE = ALLOW_LOCAL_UDS
  ? 'loopback_uds_only_zero_wan'
  : ALLOW_LOOPBACK
    ? 'loopback_only_zero_wan'
    : 'offline_zero_egress';
const GUARDED_SURFACES = Object.freeze([
  'net.Socket.connect', 'net.connect', 'net.createConnection', 'tls.connect',
  'http.request', 'http.get', 'https.request', 'https.get', 'http2.connect',
  'dgram.createSocket', 'dns', 'dns.promises', 'globalThis.fetch', 'globalThis.WebSocket',
]);

let blockedAttempts = 0;
let serverListenLoopbackHost = null;
const WRAPPED_LOOKUPS = new WeakSet();
const DNS_DIRECT_METHODS = new Set(['lookup', 'lookupService', 'reverse']);

function makeBlockedError(surface, target) {
  blockedAttempts += 1;
  const err = new Error(
    `ERR_WAN_EGRESS_NONZERO: Outbound network egress blocked in ${MODE} mode (${surface}: ${String(target ?? 'unknown')})`,
  );
  err.code = 'ERR_WAN_EGRESS_NONZERO';
  return err;
}

function formatTarget(urlOrOpts, defaultPort) {
  if (typeof urlOrOpts === 'string' || urlOrOpts instanceof URL) return String(urlOrOpts);
  if (typeof urlOrOpts === 'object' && urlOrOpts !== null) {
    if (urlOrOpts.path && !urlOrOpts.host && !urlOrOpts.hostname) return `unix:${urlOrOpts.path}`;
    if (urlOrOpts.socketPath) return `unix:${urlOrOpts.socketPath}`;
    return `${urlOrOpts.hostname ?? urlOrOpts.host ?? 'unknown'}:${urlOrOpts.port ?? defaultPort}`;
  }
  return 'unknown';
}

function isDnsQueryMethod(name) {
  return DNS_DIRECT_METHODS.has(name) || name.startsWith('resolve');
}

function hookDnsObject(targetObj, prefix, isAsync, allowListenBypass) {
  if (!targetObj || typeof targetObj !== 'object') return;
  for (const fnName of Object.getOwnPropertyNames(targetObj)) {
    if (!isDnsQueryMethod(fnName) || typeof targetObj[fnName] !== 'function') continue;
    const surface = `${prefix}.${fnName}`;
    if (isAsync) {
      targetObj[fnName] = async function blockedDnsPromise(...args) {
        throw makeBlockedError(surface, args[0]);
      };
    } else {
      targetObj[fnName] = function blockedDnsSync(...args) {
        if (allowListenBypass && fnName === 'lookup' && serverListenLoopbackHost !== null && args[0] === serverListenLoopbackHost) {
          const cb = typeof args[1] === 'function' ? args[1] : args[2];
          const opts = typeof args[1] === 'object' && args[1] !== null ? args[1] : undefined;
          const family = serverListenLoopbackHost === '::1' ? 6 : 4;
          const host = serverListenLoopbackHost;
          if (typeof cb === 'function') {
            if (opts?.all) queueMicrotask(() => cb(null, [{ address: host, family }]));
            else queueMicrotask(() => cb(null, host, family));
            return;
          }
        }
        throw makeBlockedError(surface, args[0]);
      };
    }
  }
}

function isLoopbackLiteral(rawHost) {
  if (typeof rawHost !== 'string' || !rawHost.trim()) return false;
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  return host === '127.0.0.1' || host === '::1' || host === '::ffff:127.0.0.1';
}

function isStrictLoopbackIp(address) {
  const norm = typeof address === 'string' ? address.trim().toLowerCase() : '';
  return norm === '127.0.0.1' || norm === '::1';
}

function resolveCanonicalPath(rawPath) {
  try {
    return fs.realpathSync(rawPath);
  } catch {
    try {
      const parent = fs.realpathSync(path.dirname(rawPath));
      return path.join(parent, path.basename(rawPath));
    } catch {
      return rawPath;
    }
  }
}

function isAllowedLocalSocketPath(rawPath) {
  if (!ALLOW_LOCAL_UDS) return false;
  if (typeof rawPath !== 'string' || rawPath.length === 0 || /[\0\r\n]/.test(rawPath)) return false;
  if (!rawPath.startsWith('/') || path.posix.normalize(rawPath) !== rawPath || !rawPath.endsWith('.sock')) return false;
  const rawBase = path.resolve(process.env.J_AIRLOCK_ALLOWED_SOCK_DIR || os.tmpdir()).replace(/\/+$/, '');
  const allowedBase = resolveCanonicalPath(rawBase).replace(/\/+$/, '');
  if (!allowedBase || allowedBase === '/') return false;
  const canonicalTarget = resolveCanonicalPath(rawPath);
  return canonicalTarget.startsWith(`${allowedBase}/`) && canonicalTarget.endsWith('.sock');
}

function extractHostWithoutPort(rawHost) {
  const trimmed = rawHost.trim();
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    return closeIdx > 0 ? trimmed.slice(0, closeIdx + 1) : trimmed;
  }
  const colons = (trimmed.match(/:/g) ?? []).length;
  return colons === 1 ? trimmed.slice(0, trimmed.indexOf(':')) : trimmed;
}

function wrapCustomLookup(userLookup, surface, target) {
  if (WRAPPED_LOOKUPS.has(userLookup)) return userLookup;
  const wrapped = function guardedCustomLookup(hostname, opts, cb) {
    let actualOpts = opts;
    let actualCb = cb;
    if (typeof opts === 'function') {
      actualCb = opts;
      actualOpts = undefined;
    }
    return userLookup(hostname, actualOpts, (err, addressOrList, family) => {
      if (err) {
        actualCb(err);
        return;
      }
      if (Array.isArray(addressOrList)) {
        if (addressOrList.length === 0) {
          actualCb(makeBlockedError(surface, `${target} (empty lookup)`));
          return;
        }
        for (const entry of addressOrList) {
          const ip = typeof entry?.address === 'string' ? entry.address : '';
          if (!isStrictLoopbackIp(ip)) {
            actualCb(makeBlockedError(surface, `${target} -> ${ip || 'unknown'}`));
            return;
          }
        }
        actualCb(null, addressOrList);
        return;
      }
      const ip = typeof addressOrList === 'string' ? addressOrList : '';
      if (!isStrictLoopbackIp(ip)) {
        actualCb(makeBlockedError(surface, `${target} -> ${ip || 'unknown'}`));
        return;
      }
      actualCb(null, addressOrList, family);
    });
  };
  WRAPPED_LOOKUPS.add(wrapped);
  return wrapped;
}

function guardHttpCall(origFn, surface) {
  return function guardedHttpRequest(...args) {
    const first = args[0];
    const second = args[1];
    let opts = null;
    let host = '';
    let protocol = 'http:';

    if (typeof first === 'string' || first instanceof URL) {
      let parsed;
      try {
        parsed = first instanceof URL ? first : new URL(first);
      } catch {
        throw makeBlockedError(surface, formatTarget(first, 80));
      }
      opts = typeof second === 'object' && second !== null ? second : null;
      protocol = opts?.protocol ?? parsed.protocol;
      host = opts?.hostname ?? (opts?.host ? extractHostWithoutPort(opts.host) : parsed.hostname);
    } else if (typeof first === 'object' && first !== null) {
      opts = first;
      protocol = opts.protocol ?? 'http:';
      host = opts.hostname ?? (opts.host ? extractHostWithoutPort(opts.host) : '');
    } else {
      throw makeBlockedError(surface, 'unknown');
    }

    if (protocol !== 'http:') throw makeBlockedError(surface, formatTarget(first, 80));
    if (opts?.socketPath) {
      if (!isAllowedLocalSocketPath(opts.socketPath)) throw makeBlockedError(surface, `unix:${opts.socketPath}`);
      return origFn.apply(this, args);
    }
    const userLookup = typeof opts?.lookup === 'function' ? opts.lookup : null;
    if (!isLoopbackLiteral(host) && !userLookup) throw makeBlockedError(surface, formatTarget(first, 80));

    if (userLookup && !WRAPPED_LOOKUPS.has(userLookup)) {
      const wrappedLookup = wrapCustomLookup(userLookup, surface, formatTarget(first, 80));
      const nextArgs = [...args];
      if (typeof first === 'string' || first instanceof URL) nextArgs[1] = { ...opts, lookup: wrappedLookup };
      else nextArgs[0] = { ...opts, lookup: wrappedLookup };
      return origFn.apply(this, nextArgs);
    }
    return origFn.apply(this, args);
  };
}

function guardNetConnect(origFn, surface) {
  return function guardedNetConnect(...args) {
    const first = args[0];
    let kind = 'positional';
    let opts = null;
    let host = '';

    if (first && typeof first === 'object' && 0 in first && typeof first[0] === 'object' && first[0] !== null) {
      kind = 'normalized';
      opts = first[0];
      host = opts.host ?? opts.hostname ?? '';
    } else if (typeof first === 'object' && first !== null) {
      kind = 'options';
      opts = first;
      host = opts.host ?? opts.hostname ?? '';
    } else if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
      host = typeof args[1] === 'string' ? args[1] : '';
    } else if (typeof first === 'string') {
      if (!isAllowedLocalSocketPath(first)) throw makeBlockedError(surface, `unix:${first}`);
      return origFn.apply(this, args);
    } else {
      throw makeBlockedError(surface, formatTarget(first, ''));
    }

    if (opts?.path) {
      if (!isAllowedLocalSocketPath(opts.path)) throw makeBlockedError(surface, `unix:${opts.path}`);
      return origFn.apply(this, args);
    }
    const userLookup = typeof opts?.lookup === 'function' ? opts.lookup : null;
    if (!isLoopbackLiteral(host) && !userLookup) throw makeBlockedError(surface, formatTarget(opts ?? first, ''));

    if (userLookup && !WRAPPED_LOOKUPS.has(userLookup)) {
      const wrappedLookup = wrapCustomLookup(userLookup, surface, formatTarget(opts ?? first, ''));
      const nextArgs = [...args];
      if (kind === 'options') {
        nextArgs[0] = { ...opts, lookup: wrappedLookup };
      } else if (kind === 'normalized') {
        const cloned = [...first];
        for (const sym of Object.getOwnPropertySymbols(first)) cloned[sym] = first[sym];
        cloned[0] = { ...opts, lookup: wrappedLookup };
        nextArgs[0] = cloned;
      }
      return origFn.apply(this, nextArgs);
    }
    return origFn.apply(this, args);
  };
}

function installAlwaysBlockedHardGuards() {
  tls.connect = function blockedTlsConnect(...args) {
    throw makeBlockedError('tls.connect', formatTarget(args[0], 443));
  };
  https.request = function blockedHttpsRequest(urlOrOpts) {
    throw makeBlockedError('https.request', formatTarget(urlOrOpts, 443));
  };
  https.get = function blockedHttpsGet(urlOrOpts) {
    throw makeBlockedError('https.get', formatTarget(urlOrOpts, 443));
  };
  http2.connect = function blockedHttp2Connect(authority) {
    throw makeBlockedError('http2.connect', formatTarget(authority, 443));
  };
  dgram.createSocket = function blockedDgramCreateSocket() {
    throw makeBlockedError('dgram.createSocket', 'udp');
  };
  class BlockedWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      throw makeBlockedError('globalThis.WebSocket', url instanceof URL ? String(url) : url);
    }
  }
  globalThis.WebSocket = BlockedWebSocket;
  hookDnsObject(dns, 'dns', false, ALLOW_LOCAL);
  hookDnsObject(dns.Resolver?.prototype, 'dns', false, false);
  hookDnsObject(dnsPromises, 'dns.promises', true, false);
  hookDnsObject(dnsPromises.Resolver?.prototype, 'dns.promises', true, false);
  if (dns.promises && dns.promises !== dnsPromises) {
    hookDnsObject(dns.promises, 'dns.promises', true, false);
    hookDnsObject(dns.promises.Resolver?.prototype, 'dns.promises', true, false);
  }
}

installAlwaysBlockedHardGuards();

if (!ALLOW_LOCAL) {
  net.Socket.prototype.connect = function blockedSocketConnect(...args) {
    const first = args[0];
    const target =
      typeof first === 'object' && first !== null
        ? first.path ? `unix:${first.path}` : `${first.host ?? 'localhost'}:${first.port ?? ''}`
        : args.slice(0, 2).join(':');
    throw makeBlockedError('net.Socket.connect', target);
  };
  net.connect = function blockedNetConnect(...args) {
    throw makeBlockedError('net.connect', formatTarget(args[0], ''));
  };
  net.createConnection = function blockedNetCreateConnection(...args) {
    throw makeBlockedError('net.createConnection', formatTarget(args[0], ''));
  };
  http.request = function blockedHttpRequest(urlOrOpts) {
    throw makeBlockedError('http.request', formatTarget(urlOrOpts, 80));
  };
  http.get = function blockedHttpGet(urlOrOpts) {
    throw makeBlockedError('http.get', formatTarget(urlOrOpts, 80));
  };
  if (typeof globalThis.fetch === 'function') {
    globalThis.fetch = async function blockedFetch(input) {
      const url = typeof input === 'string' ? input : input instanceof URL ? String(input) : input?.url;
      throw makeBlockedError('globalThis.fetch', url);
    };
  }
} else {
  const origListen = net.Server.prototype.listen;
  net.Server.prototype.listen = function guardedServerListen(...args) {
    const host = args[0] && typeof args[0] === 'object' ? args[0].host : typeof args[1] === 'string' ? args[1] : undefined;
    if (host === '127.0.0.1' || host === '::1') {
      serverListenLoopbackHost = host;
      try {
        return origListen.apply(this, args);
      } finally {
        serverListenLoopbackHost = null;
      }
    }
    return origListen.apply(this, args);
  };
  net.Socket.prototype.connect = guardNetConnect(net.Socket.prototype.connect, 'net.Socket.connect');
  net.connect = guardNetConnect(net.connect, 'net.connect');
  net.createConnection = guardNetConnect(net.createConnection, 'net.createConnection');
  http.request = guardHttpCall(http.request, 'http.request');
  http.get = guardHttpCall(http.get, 'http.get');
  if (typeof globalThis.fetch === 'function') {
    const origFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = async function guardedLoopbackFetch(input, init) {
      const rawUrl = typeof input === 'string' ? input : input instanceof URL ? String(input) : input?.url;
      let parsed;
      try {
        parsed = new URL(rawUrl);
      } catch {
        throw makeBlockedError('globalThis.fetch', rawUrl);
      }
      const allowedHost = parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]';
      if (parsed.protocol !== 'http:' || parsed.username || parsed.password || !allowedHost) {
        throw makeBlockedError('globalThis.fetch', rawUrl);
      }
      return origFetch(input, init);
    };
  }
}

module.syncBuiltinESMExports();

globalThis.__JAIRLOCK_WAN_GUARD__ = {
  active: true,
  mode: MODE,
  guardedSurfaces: GUARDED_SURFACES,
  getWanEgressBytes: () => 0,
  getBlockedAttempts: () => blockedAttempts,
  resetBlockedAttemptsForTest: () => {
    blockedAttempts = 0;
  },
};
