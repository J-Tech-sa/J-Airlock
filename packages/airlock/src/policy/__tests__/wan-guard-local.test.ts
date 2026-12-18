// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

async function resolveGuardPath(): Promise<string> {
  const candidates = [
    path.resolve(import.meta.dirname, '../../../../../../scripts/wan-egress-guard.mjs'),
    path.resolve(import.meta.dirname, '../../../../../scripts/wan-egress-guard.mjs'),
  ];
  for (const candidate of candidates) {
    try {
      await access(candidate);
      return candidate;
    } catch {
      // Try next relative root.
    }
  }
  throw new Error(`Could not locate scripts/wan-egress-guard.mjs from ${import.meta.dirname}`);
}

describe('WAN egress guard offline vs loopback/UDS local mode', () => {
  it('blocks loopback HTTP and local .sock UDS in default offline_zero_egress mode', async () => {
    const guard = (globalThis as { __JAIRLOCK_WAN_GUARD__?: { mode: string; getWanEgressBytes: () => number } }).__JAIRLOCK_WAN_GUARD__;
    assert.ok(guard, 'Expected WAN guard to be active in test runner');
    assert.equal(guard.mode, 'offline_zero_egress');
    assert.equal(guard.getWanEgressBytes(), 0);

    await assert.rejects(() => globalThis.fetch('http://127.0.0.1:43180/health'), (e: unknown) => (e as { code?: string })?.code === 'ERR_WAN_EGRESS_NONZERO');
    assert.throws(() => http.request({ socketPath: '/tmp/ja3-test.sock', path: '/health' }), (e: unknown) => (e as { code?: string })?.code === 'ERR_WAN_EGRESS_NONZERO');
  });

  it('permits 127.0.0.1 HTTP and temp .sock UDS while blocking WAN, DNS, TLS, UDP, WS, /var/run/*.sock, and symlink escapes', async () => {
    const guardPath = await resolveGuardPath();
    const probeScript = `
      import assert from 'node:assert/strict';
      import dgram from 'node:dgram';
      import dnsPromises from 'node:dns/promises';
      import fs from 'node:fs/promises';
      import http from 'node:http';
      import net from 'node:net';
      import os from 'node:os';
      import path from 'node:path';
      import tls from 'node:tls';

      const guard = globalThis.__JAIRLOCK_WAN_GUARD__;
      assert.equal(guard.mode, 'loopback_uds_only_zero_wan');
      assert.equal(guard.getWanEgressBytes(), 0);

      const tcpServer = http.createServer((_req, res) => { res.end('tcp-ok'); });
      await new Promise((r) => tcpServer.listen(0, '127.0.0.1', r));
      const port = tcpServer.address().port;
      const tcpResp = await globalThis.fetch('http://127.0.0.1:' + port + '/health');
      assert.equal(await tcpResp.text(), 'tcp-ok');
      await new Promise((r) => tcpServer.close(r));

      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ja3-guard-'));
      const sockPath = path.join(tmpDir, 'local.sock');
      const udsServer = http.createServer((_req, res) => { res.end('uds-ok'); });
      await new Promise((r) => udsServer.listen(sockPath, r));
      const udsBody = await new Promise((resolve, reject) => {
        const req = http.request({ socketPath: sockPath, path: '/health', method: 'GET' }, (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        });
        req.on('error', reject);
        req.end();
      });
      assert.equal(udsBody, 'uds-ok');
      await new Promise((r) => udsServer.close(r));

      // Symlink escape inside os.tmpdir() pointing outside tmp root MUST be blocked via realpath canonicalization
      const symlinkEscape = path.join(tmpDir, 'escape.sock');
      await fs.symlink('/var/run/docker.sock', symlinkEscape);

      const expectBlocked = async (fn, label) => {
        let threw = false;
        try { await fn(); } catch (err) {
          threw = err?.code === 'ERR_WAN_EGRESS_NONZERO';
        }
        assert.equal(threw, true, 'Expected ERR_WAN_EGRESS_NONZERO for ' + label);
      };

      await expectBlocked(() => globalThis.fetch('https://example.invalid'), 'https');
      await expectBlocked(() => globalThis.fetch('http://93.184.216.34'), 'public-ip');
      await expectBlocked(() => globalThis.fetch('http://10.0.0.1'), 'rfc1918');
      await expectBlocked(() => dnsPromises.lookup('example.invalid'), 'dns');
      await expectBlocked(() => tls.connect(443, 'example.invalid'), 'tls');
      await expectBlocked(() => dgram.createSocket('udp4'), 'udp');
      await expectBlocked(() => new globalThis.WebSocket('ws://127.0.0.1:1'), 'ws');
      await expectBlocked(() => http.request({ socketPath: '/var/run/docker.sock', path: '/info' }), 'docker-sock');
      await expectBlocked(() => net.createConnection('/var/run/docker.sock'), 'net-docker-sock');
      await expectBlocked(() => http.request({ socketPath: symlinkEscape, path: '/info' }), 'symlink-escape-sock');
      await fs.rm(tmpDir, { recursive: true, force: true });
      assert.equal(guard.getWanEgressBytes(), 0);
      assert.ok(guard.getBlockedAttempts() >= 10);
      console.log('LOOPBACK_UDS_GUARD_OK');
    `;
    const { stdout } = await execFileAsync(
      process.execPath,
      ['--import', guardPath, '--input-type=module', '-e', probeScript],
      { env: { ...process.env, CUDA_VISIBLE_DEVICES: '', J_AIRLOCK_ALLOW_LOOPBACK: '1', J_AIRLOCK_ALLOW_LOCAL_UDS: '1' } },
    );
    assert.match(stdout, /LOOPBACK_UDS_GUARD_OK/);
  });
});
