// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { TaacError } from '@j-tech-sa/taac';
import { createHttpAdapter } from '@j-tech-sa/taac-http';
import { NEUTRAL_THEME, maskFreeTextForUi, toTaacUiStylesheet } from '@j-tech-sa/taac-ui';
import { Hono, type Context } from 'hono';
import { STRICT_CONSOLE_CSP, renderDrawerHtml } from './drawer-app.js';
import type { DrawerActionKind } from './drawer-data.js';
import {
  AirlockConsoleHost,
  parseAirlockRole,
  type AirlockConsoleHostOptions,
} from './drawer-runtime.js';
import { CONSOLE_I18N, type AirlockRole, type UiLocale, type UiTheme } from './i18n.js';

export interface DrawerServerOptions extends AirlockConsoleHostOptions {
  readonly host?: string | undefined;
  readonly port?: number | undefined;
  readonly packageRoot?: string | undefined;
  readonly runtime?: AirlockConsoleHost | undefined;
}

export interface DrawerServerHandle {
  readonly app: Hono;
  readonly runtime: AirlockConsoleHost;
  readonly server: http.Server;
  readonly host: string;
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

const VALID_OPS = new Set<DrawerActionKind>(['approve', 'reject', 'revert', 'resume', 'rerun']);

export function isLoopbackHost(rawHost: string): boolean {
  const norm = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return norm === '127.0.0.1' || norm === '::1';
}

function resolvePackageRoot(explicitRoot?: string): string {
  if (explicitRoot) return path.resolve(explicitRoot);
  let dir = path.resolve(import.meta.dirname);
  for (let depth = 0; depth <= 6; depth += 1) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { name?: unknown };
        if (parsed.name === '@j-tech-sa/airlock-ui') return dir;
      } catch {
        // continue walking upward
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error('ERR_AIRLOCK_UI_PACKAGE_ROOT_NOT_FOUND: Could not locate @j-tech-sa/airlock-ui package.json');
}

async function readSafeStaticAsset(baseDir: string, relFile: string): Promise<{ data: Buffer; contentType: string } | null> {
  if (!relFile || relFile.includes('..') || relFile.includes('\0')) return null;
  const realBase = await realpath(baseDir).catch(() => null);
  if (!realBase) return null;
  const candidate = path.resolve(realBase, relFile);
  if (!candidate.startsWith(realBase + path.sep)) return null;
  const resolved = await realpath(candidate).catch(() => null);
  if (!resolved || !resolved.startsWith(realBase + path.sep)) return null;
  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext];
  if (!contentType) return null;
  const fh = await open(resolved, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)).catch(() => null);
  if (!fh) return null;
  try {
    const info = await fh.stat();
    if (!info.isFile()) return null;
    return { data: await fh.readFile(), contentType };
  } finally {
    await fh.close();
  }
}

function parseLocaleQuery(raw: string | undefined): UiLocale {
  return raw === 'ar' ? 'ar' : 'en';
}

function parseThemeQuery(raw: string | undefined): UiTheme {
  return raw === 'light' ? 'light' : 'dark';
}

function resolveRequestRole(c: Context, bodyRole: unknown): AirlockRole | null {
  const hdr = c.req.header('x-caller-role');
  const raw = hdr !== undefined ? hdr : bodyRole;
  if (raw === undefined) return 'team';
  if (raw === 'admin' || raw === 'team' || raw === 'user' || raw === 'auditor') return raw;
  return null;
}

function mapActionError(err: unknown): { status: 400 | 403 | 404 | 500 | 503; code: string; message: string } {
  if (err instanceof TaacError) {
    const status =
      err.statusCode === 403 || err.statusCode === 404 || err.statusCode === 400 || err.statusCode === 503
        ? err.statusCode
        : 500;
    const code = status === 403 && err.code === 'ERR_RBAC_DENIED' ? 'ERR_FORBIDDEN' : err.code;
    return { status, code, message: maskFreeTextForUi(err.message) };
  }
  const msg = err instanceof Error ? err.message : String(err);
  return { status: 500, code: 'ERR_DRAWER_ACTION_FAILED', message: maskFreeTextForUi(msg) };
}

function mountStaticRoutes(app: Hono, pkgRoot: string): void {
  const taacUiStylesheet = toTaacUiStylesheet(NEUTRAL_THEME, { includeVars: false, layer: 'jt.components' });
  const distStylesDir = path.join(pkgRoot, 'dist', 'styles');
  const distClientDir = path.join(pkgRoot, 'dist', 'client');
  const useDist = fs.existsSync(distStylesDir);
  const stylesDir = useDist ? distStylesDir : path.join(pkgRoot, 'src', 'styles');
  const clientDir = useDist && fs.existsSync(distClientDir) ? distClientDir : path.join(pkgRoot, 'src', 'client');
  const assetsDir = path.join(pkgRoot, 'assets');

  app.get('/styles/taac-ui.css', (c) =>
    c.body(taacUiStylesheet, 200, {
      'Content-Type': 'text/css; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    }),
  );

  app.get('/styles/:file', async (c) => {
    const asset = await readSafeStaticAsset(stylesDir, c.req.param('file'));
    if (!asset) return c.text('Not Found', 404);
    return c.body(new Uint8Array(asset.data), 200, { 'Content-Type': asset.contentType });
  });

  app.get('/client/:file', async (c) => {
    const asset = await readSafeStaticAsset(clientDir, c.req.param('file'));
    if (!asset) return c.text('Not Found', 404);
    return c.body(new Uint8Array(asset.data), 200, { 'Content-Type': asset.contentType });
  });

  app.get('/assets/:folder/:file', async (c) => {
    const folder = c.req.param('folder');
    if (folder !== 'brand' && folder !== 'fonts') return c.text('Not Found', 404);
    const asset = await readSafeStaticAsset(path.join(assetsDir, folder), c.req.param('file'));
    if (!asset) return c.text('Not Found', 404);
    return c.body(new Uint8Array(asset.data), 200, { 'Content-Type': asset.contentType });
  });
}

export function createDrawerHonoApp(
  runtime: AirlockConsoleHost,
  options: { packageRoot?: string | undefined } = {},
): Hono {
  const pkgRoot = resolvePackageRoot(options.packageRoot);
  const app = new Hono();

  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Cache-Control', 'no-store');
  });

  mountStaticRoutes(app, pkgRoot);

  const renderPage = async (c: Context) => {
    const locale = parseLocaleQuery(c.req.query('lang'));
    const theme = parseThemeQuery(c.req.query('theme'));
    const role = parseAirlockRole(c.req.query('role'), 'team');
    const state = await runtime.getState();
    const html = renderDrawerHtml({
      profileId: state.profileId,
      locale,
      theme,
      role,
      records: state.records,
      fieldChangesByAction: state.fieldChangesByAction,
    });
    return c.html(html, 200, {
      'Content-Security-Policy': STRICT_CONSOLE_CSP,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    });
  };
  app.get('/', renderPage);
  app.get('/console', renderPage);

  app.get('/api/state', async (c) => {
    const role = parseAirlockRole(c.req.header('x-caller-role') ?? c.req.query('role'), 'team');
    const state = await runtime.getState();
    return c.json({ ...state, role, i18n: CONSOLE_I18N }, 200);
  });

  app.post('/api/gpu-gate', async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const role = resolveRequestRole(c, body['role']);
    if (!role) return c.json({ error: { code: 'ERR_FORBIDDEN', message: 'Invalid caller role' } }, 403);
    try {
      const gpuGate = runtime.toggleGpuGate(role, Boolean(body['enabled']));
      return c.json({ gpuGate, wanEgressBytes: 0 }, 200);
    } catch (err) {
      const mapped = mapActionError(err);
      return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.status);
    }
  });

  app.post('/api/actions/:id/:op', async (c) => {
    const op = c.req.param('op') as DrawerActionKind;
    if (!VALID_OPS.has(op)) {
      return c.json({ error: { code: 'ERR_UNKNOWN_ACTION', message: `Unsupported action '${op}'` } }, 404);
    }
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const role = resolveRequestRole(c, body['role']);
    if (!role) return c.json({ error: { code: 'ERR_FORBIDDEN', message: 'Invalid caller role' } }, 403);
    try {
      const result = await runtime.performAction(c.req.param('id'), op, {
        role,
        confirmed: Boolean(body['confirmed']),
        ...(typeof body['reason'] === 'string' ? { reason: body['reason'] } : {}),
        locale: body['locale'] === 'ar' ? 'ar' : 'en',
      });
      return c.json(result, 200);
    } catch (err) {
      const mapped = mapActionError(err);
      return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.status);
    }
  });

  const taacAdapter = createHttpAdapter(runtime.taacRuntime, {
    basePath: '/taac',
    openApiTitle: 'J-Airlock UI Console Runtime API',
    openApiVersion: '1.0.0',
    defaultTenantId: runtime.tenantId,
    defaultCallerId: 'console-ui',
    defaultCallerRole: 'team',
    defaultRecipient: 'human',
    contextFactory: (c) => ({
      callerRole: parseAirlockRole(c.req.header('x-caller-role'), 'team'),
      tenantId: runtime.tenantId,
      callerId: 'console-ui',
      recipient: 'human',
    }),
  });
  app.route('/', taacAdapter);

  return app;
}

async function readNodeRequestBody(req: http.IncomingMessage, maxBytes = 1_048_576): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) throw new Error('Payload too large');
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export async function startDrawerServer(options: DrawerServerOptions = {}): Promise<DrawerServerHandle> {
  const host = options.host ?? '127.0.0.1';
  if (!isLoopbackHost(host)) {
    throw new Error(`ERR_NON_LOOPBACK_FORBIDDEN: Refusing to bind non-loopback host '${host}'`);
  }
  const runtime = options.runtime ?? (await AirlockConsoleHost.create(options));
  const ownsRuntime = !options.runtime;
  const app = createDrawerHonoApp(runtime, options.packageRoot ? { packageRoot: options.packageRoot } : {});

  let boundPort = options.port ?? 0;
  const server = http.createServer((req, res) => {
    void (async () => {
      try {
        const origin = `http://${host.includes(':') ? `[${host}]` : host}:${boundPort}`;
        const url = new URL(req.url ?? '/', origin);
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === 'string') headers.set(k, v);
          else if (Array.isArray(v)) headers.set(k, v.join(', '));
        }
        const method = (req.method ?? 'GET').toUpperCase();
        const hasBody = method !== 'GET' && method !== 'HEAD';
        const bodyBuf = hasBody ? await readNodeRequestBody(req) : undefined;
        const request = new Request(url, {
          method,
          headers,
          ...(bodyBuf ? { body: new Uint8Array(bodyBuf) } : {}),
        });
        const response = await app.fetch(request);
        const outHeaders: Record<string, string> = {};
        response.headers.forEach((val, key) => {
          outHeaders[key] = val;
        });
        res.writeHead(response.status, outHeaders);
        res.end(method === 'HEAD' ? undefined : Buffer.from(await response.arrayBuffer()));
      } catch {
        if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Internal Server Error');
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(boundPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  const addr = server.address();
  boundPort = typeof addr === 'object' && addr ? addr.port : boundPort;
  const displayHost = host.includes(':') ? `[${host}]` : host;
  return {
    app,
    runtime,
    server,
    host,
    port: boundPort,
    url: `http://${displayHost}:${boundPort}`,
    close: async () => {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      if (ownsRuntime) await runtime.close();
    },
  };
}
