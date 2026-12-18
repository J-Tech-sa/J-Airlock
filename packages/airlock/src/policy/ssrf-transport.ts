// SPDX-License-Identifier: Apache-2.0
import type { IncomingMessage } from 'node:http';
import type { LookupFunction } from 'node:net';
import { Readable } from 'node:stream';
import { AIRLOCK_ERROR_CODES, ExternalSsrfDeniedError } from '../schema/index.js';

export interface PinnedAddressTarget {
  readonly family: 4 | 6;
  readonly normalizedIp: string;
}

function toNodeHeaders(headersInit?: RequestInit['headers']): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headersInit) {
    return out;
  }
  const h = new Headers(headersInit);
  h.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

function toWebHeaders(rawHeaders: IncomingMessage['headers']): Headers {
  const out = new Headers();
  for (const [key, val] of Object.entries(rawHeaders)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) out.append(key, item);
    } else {
      out.set(key, val);
    }
  }
  return out;
}

async function writeBodyToRequest(
  req: import('node:http').ClientRequest,
  body: RequestInit['body'],
): Promise<void> {
  if (body === undefined || body === null) {
    req.end();
    return;
  }
  if (typeof body === 'string' || body instanceof Uint8Array) {
    req.end(body);
    return;
  }
  if (body instanceof ArrayBuffer) {
    req.end(Buffer.from(body));
    return;
  }
  if (body instanceof URLSearchParams) {
    req.end(body.toString());
    return;
  }
  const buf = Buffer.from(await new Response(body).arrayBuffer());
  req.end(buf);
}

export async function dispatchSocketPinnedHttp(
  url: URL,
  pinned: PinnedAddressTarget,
  requestInit: RequestInit,
): Promise<Response> {
  if (requestInit.signal?.aborted) {
    throw requestInit.signal.reason instanceof Error
      ? requestInit.signal.reason
      : new DOMException('The operation was aborted.', 'AbortError');
  }

  const isHttps = url.protocol === 'https:';
  const mod = isHttps ? await import('node:https') : await import('node:http');
  const method = (requestInit.method ?? 'GET').toUpperCase();
  const headers = toNodeHeaders(requestInit.headers);

  const pinnedLookup: LookupFunction = (_hostname, opts, cb) => {
    if (typeof opts === 'object' && opts !== null && opts.all) {
      cb(null, [{ address: pinned.normalizedIp, family: pinned.family }]);
    } else {
      cb(null, pinned.normalizedIp, pinned.family);
    }
  };

  return new Promise<Response>((resolve, reject) => {
    const req = mod.request(
      url,
      {
        method,
        headers,
        ...(requestInit.signal ? { signal: requestInit.signal } : {}),
        lookup: pinnedLookup,
      },
      (res) => {
        const status = res.statusCode ?? 200;
        if (status >= 300 && status < 400) {
          res.resume();
          reject(
            new ExternalSsrfDeniedError(
              AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED,
              `ERR_EXTERNAL_REDIRECT_BLOCKED: Redirect HTTP ${status} blocked for '${url.toString()}'`,
              'redirect',
              { status },
            ),
          );
          return;
        }
        const noBody = method === 'HEAD' || status === 204 || status === 205 || status === 304;
        const bodyStream = noBody ? null : (Readable.toWeb(res) as ReadableStream);
        resolve(
          new Response(bodyStream, {
            status,
            statusText: res.statusMessage ?? '',
            headers: toWebHeaders(res.headers),
          }),
        );
      },
    );

    req.on('error', reject);
    void writeBodyToRequest(req, requestInit.body).catch((err) => {
      req.destroy(err instanceof Error ? err : new Error(String(err)));
    });
  });
}
