// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  runLoopbackWireSuite,
  startLoopbackMockServers,
  verifyAllEightRuntimesLoopback,
  verifyPinnedIpAndRebindingLoopback,
  verifyRedirectAndAbortLoopback,
  verifyWanAndDnsGuardInLoopbackMode,
} from './index.js';

describe('Real-Socket 127.0.0.1 8-Runtime Loopback Wire Integration Suite', () => {
  it('verifies all 8/8 runtimes, 302 block, AbortSignal socket close, pinned-IP rebinding, and 0.0 B WAN guard', async () => {
    const summary = await runLoopbackWireSuite({ requireWanGuard: true });

    assert.equal(summary.runtimesVerified.length, 8);
    for (const r of summary.runtimesVerified) {
      assert.equal(r.status, 200);
      assert.ok(r.chunkCount >= 3, `${r.runtime}: expected >= 3 normalized chunks`);
      assert.ok(r.toolCallCount >= 1, `${r.runtime}: expected >= 1 non-empty toolcall_delta`);
      if (r.runtime === 'mcp_http_sse') {
        assert.ok(r.mcpSessionId && r.mcpSessionId.startsWith('mcp-sess-'));
        assert.ok(r.toolCallCount >= 2, 'mcp_http_sse should verify both tools/list and tools/call');
      }
    }

    assert.equal(summary.redirectBlockedCode, 'ERR_EXTERNAL_REDIRECT_BLOCKED');
    assert.ok(summary.abortSocketStats.abortedCount >= 1);
    assert.ok(summary.abortSocketStats.serverSocketClosedCount >= 1);
    assert.equal(summary.pinnedIpSucceeded, true);
    assert.equal(summary.metadataRebindBlockedCode, 'ERR_EXTERNAL_SSRF_DENIED');
    assert.equal(summary.prcRebindBlockedCode, 'ERR_PRC_EXTERNAL_DENIED');
    assert.equal(summary.wanGuardMode, 'loopback_only_zero_wan');
    assert.equal(summary.wanEgressBytes, 0);
    assert.ok(summary.wanBlockedAttempts >= 3);
  });

  it('exercises individual loopback sub-suites cleanly and closes ephemeral 127.0.0.1 servers', async () => {
    const cluster = await startLoopbackMockServers();
    try {
      const runtimes = await verifyAllEightRuntimesLoopback(cluster);
      assert.equal(runtimes.length, 8);

      const redirectAndAbort = await verifyRedirectAndAbortLoopback(cluster);
      assert.equal(redirectAndAbort.redirectBlockedCode, 'ERR_EXTERNAL_REDIRECT_BLOCKED');
      assert.ok(redirectAndAbort.abortSocketStats.serverSocketClosedCount >= 1);

      const dnsChecks = await verifyPinnedIpAndRebindingLoopback(cluster);
      assert.equal(dnsChecks.pinnedIpSucceeded, true);
      assert.equal(dnsChecks.metadataRebindBlockedCode, 'ERR_EXTERNAL_SSRF_DENIED');
      assert.equal(dnsChecks.prcRebindBlockedCode, 'ERR_PRC_EXTERNAL_DENIED');

      const guardStats = await verifyWanAndDnsGuardInLoopbackMode(true);
      assert.equal(guardStats.wanEgressBytes, 0);
      assert.equal(guardStats.wanGuardMode, 'loopback_only_zero_wan');
    } finally {
      await cluster.close();
    }
  });
});
