// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  AIRLOCK_ERROR_CODES,
  AirlockBudgetExceededError,
  AirlockForbiddenError,
  AirlockLoopTrippedError,
  ExternalSsrfDeniedError,
  PRCExternalDeniedError,
  ZatcaExternalDeniedError,
} from '../../schema/index.js';
import {
  DEFAULT_SAR_PER_USD,
  EXTERNAL_PROVIDER_ENV_KEYS,
  METADATA_HOST_SUFFIXES,
  PRC_HOST_SUFFIXES,
  PRC_IPV4_CIDRS,
  PRC_IPV6_PREFIXES,
  PRC_MODEL_PATTERNS,
  RunawayLoopCircuitBreaker,
  SessionBudgetLedger,
  assertNonPrcAirlockTarget,
  assertSafeResolvedIp,
  assertZatcaVatEgressPolicy,
  containsZatcaTin,
  extractEmbeddedIpv4FromHextets,
  ipv4InCidr,
  ipv6InPrefix,
  isPrivateOrReservedIpv4,
  isPrivateOrReservedIpv6,
  isReservedControlPort,
  parseIpv4Uint32,
  parseIpv6Hextets,
  safeExternalFetch,
  scrubAirlockEnvironment,
  validateExternalUrl,
} from '../index.js';

test('prc-tables preserves exact cardinalities, IPv4/IPv6/NAT64 parsers, and configurable control ports', () => {
  assert.equal(PRC_HOST_SUFFIXES.length, 32);
  assert.equal(METADATA_HOST_SUFFIXES.length, 3);
  assert.equal(PRC_MODEL_PATTERNS.length, 13);
  assert.equal(PRC_IPV4_CIDRS.length, 27);
  assert.equal(PRC_IPV6_PREFIXES.length, 9);

  assert.equal(parseIpv4Uint32('223.5.5.5'), 0xdf050505);
  assert.equal(parseIpv4Uint32('0177.0.0.1'), null);
  assert.equal(parseIpv4Uint32('0x7f.0.0.1'), null);
  assert.equal(parseIpv4Uint32('127.1'), null);
  assert.equal(parseIpv4Uint32('256.0.0.1'), null);

  const mapped = parseIpv6Hextets('[::ffff:223.5.5.5]');
  assert.ok(mapped);
  assert.equal(extractEmbeddedIpv4FromHextets(mapped), 0xdf050505);

  const compat = parseIpv6Hextets('::223.5.5.5');
  assert.ok(compat);
  assert.equal(extractEmbeddedIpv4FromHextets(compat), 0xdf050505);

  const loopbackV6 = parseIpv6Hextets('::1');
  assert.ok(loopbackV6);
  assert.equal(extractEmbeddedIpv4FromHextets(loopbackV6), null);

  const nat64Wk = parseIpv6Hextets('64:ff9b::223.5.5.5');
  assert.ok(nat64Wk);
  assert.equal(extractEmbeddedIpv4FromHextets(nat64Wk), 0xdf050505);

  const nat64Local = parseIpv6Hextets('64:ff9b:1:42::169.254.169.254');
  assert.ok(nat64Local);
  assert.equal(extractEmbeddedIpv4FromHextets(nat64Local), parseIpv4Uint32('169.254.169.254'));

  assert.equal(ipv4InCidr(parseIpv4Uint32('47.88.1.2')!, PRC_IPV4_CIDRS[7]!.base, 13), true);
  assert.equal(ipv6InPrefix(parseIpv6Hextets('240e::1234')!, PRC_IPV6_PREFIXES[0]!.hextets, 16), true);

  assert.equal(isPrivateOrReservedIpv4(parseIpv4Uint32('100.64.0.1')!), true);
  assert.equal(isPrivateOrReservedIpv4(parseIpv4Uint32('203.0.113.10')!), false);
  assert.equal(isPrivateOrReservedIpv6(parseIpv6Hextets('fc00::1')!), true);
  assert.equal(isPrivateOrReservedIpv6(parseIpv6Hextets('2606:4700::1')!), false);

  // Default OSS control port list is empty; caller-configured ports/ranges are blocked
  assert.equal(isReservedControlPort(11434), false);
  assert.equal(isReservedControlPort(9001), false);
  const customPorts: ReadonlyArray<number | readonly [number, number]> = [9001, [9100, 9110]];
  assert.equal(isReservedControlPort(9001, customPorts), true);
  assert.equal(isReservedControlPort(9100, customPorts), true);
  assert.equal(isReservedControlPort(9110, customPorts), true);
  assert.equal(isReservedControlPort(11434, customPorts), false);
});

test('non-prc-guard blocks PRC domains, punycode, IPs, NAT64, and all 13 model lineages with 403', () => {
  const blockedUrls: Array<[string, 'prc_host' | 'prc_ipv4' | 'prc_ipv6']> = [
    ['https://api.deepseek.com./v1/chat/completions', 'prc_host'],
    ['https://例子.中国/v1', 'prc_host'],
    ['https://sub.xn--fiqs8s/v1', 'prc_host'],
    ['https://api.moonshot.ai/v1', 'prc_host'],
    ['https://portal.hk/api', 'prc_host'],
    ['https://host.mo/api', 'prc_host'],
    ['https://volces.com/api', 'prc_host'],
    ['http://223.5.5.5/dns', 'prc_ipv4'],
    ['http://[::ffff:223.5.5.5]/', 'prc_ipv4'],
    ['http://[64:ff9b::223.5.5.5]/', 'prc_ipv4'],
    ['http://[64:ff9b:1::223.5.5.5]/', 'prc_ipv4'],
    ['http://[240e::1]/', 'prc_ipv6'],
  ];

  for (const [url, expectedReason] of blockedUrls) {
    assert.throws(
      () => assertNonPrcAirlockTarget({ url }),
      (err: unknown) =>
        err instanceof PRCExternalDeniedError &&
        err.status === 403 &&
        err.code === AIRLOCK_ERROR_CODES.PRC_EXTERNAL_DENIED &&
        err.prcBlockReason === expectedReason,
    );
  }

  assert.throws(
    () => assertNonPrcAirlockTarget({ resolvedIps: ['64:ff9b:1:10::47.88.1.5'] }),
    (err: unknown) => err instanceof PRCExternalDeniedError && err.prcBlockReason === 'prc_ipv4',
  );

  for (const model of [
    'Qwen2.5-72B-Instruct',
    'QwQ-32B',
    'deepseek-r1',
    'Baichuan2-13B',
    'glm-4-9b',
    'yi-34b-chat',
    'InternVL2-8B',
    'MiniCPM-V-2_6',
    'hunyuan-turbo',
    'ERNIE-4.0',
    'kimi-k2',
    'MiniMax-Text-01',
    'step-2-16k',
    'BAAI/bge-m3',
  ]) {
    assert.throws(
      () => assertNonPrcAirlockTarget({ model }),
      (err: unknown) => err instanceof PRCExternalDeniedError && err.prcBlockReason === 'prc_model',
    );
  }

  assert.doesNotThrow(() =>
    assertNonPrcAirlockTarget({
      url: 'https://api.openai.com/v1/responses',
      model: 'gpt-4o-mini',
      provider: 'openai',
      resolvedIps: ['203.0.113.5'],
    }),
  );
});

test('ssrf-guard validates URLs, blocks metadata/private/rebinding/redirects/reserved ports, and pins resolved IP', async () => {
  assert.equal(validateExternalUrl('https://api.openai.com./v1').hostname, 'api.openai.com');
  assert.equal(validateExternalUrl('http://[2001:db8::1%eth0]:8080/v1').hostname, '[2001:db8::1]');

  for (const bad of [
    'ftp://api.openai.com/file',
    'http://0177.0.0.1/',
    'http://0x7f000001/',
    'http://2130706433/',
    'http://127.1/',
    'http://0x7f.0.0.1/',
  ]) {
    assert.throws(
      () => validateExternalUrl(bad),
      (err: unknown) =>
        err instanceof ExternalSsrfDeniedError &&
        err.code === AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID &&
        err.status === 403,
    );
  }

  for (const userinfoUrl of ['https://user@api.openai.com/v1', 'https://@api.openai.com/v1']) {
    assert.throws(
      () => validateExternalUrl(userinfoUrl),
      (err: unknown) =>
        err instanceof ExternalSsrfDeniedError &&
        err.code === AIRLOCK_ERROR_CODES.EXTERNAL_USERINFO_BLOCKED &&
        err.ssrfBlockReason === 'userinfo',
    );
  }

  assert.throws(
    () => validateExternalUrl('https://metadata.google.internal/computeMetadata/v1/'),
    (err: unknown) => err instanceof ExternalSsrfDeniedError && err.ssrfBlockReason === 'metadata_ip',
  );
  assert.throws(
    () => validateExternalUrl('http://127.0.0.1:9001/health', { reservedControlPorts: [9001, [9100, 9110]] }),
    (err: unknown) => err instanceof ExternalSsrfDeniedError && err.ssrfBlockReason === 'reserved_port',
  );
  assert.throws(
    () => validateExternalUrl('http://127.0.0.1:9104/embed', { reservedControlPorts: [[9100, 9110]] }),
    (err: unknown) => err instanceof ExternalSsrfDeniedError && err.ssrfBlockReason === 'reserved_port',
  );

  for (const metaIp of ['169.254.169.254', '100.100.100.200', 'fd00:ec2::254', 'fe80::1', '::ffff:169.254.169.254', '0.0.0.0', '::']) {
    assert.throws(
      () => assertSafeResolvedIp(metaIp, { allowPrivateNetwork: true, requireLocalPrivate: true }),
      ExternalSsrfDeniedError,
    );
  }

  assert.throws(() => assertSafeResolvedIp('127.0.0.1'), ExternalSsrfDeniedError);
  assert.throws(() => assertSafeResolvedIp('100.64.0.1'), ExternalSsrfDeniedError);
  assert.throws(() => assertSafeResolvedIp('fc00::1'), ExternalSsrfDeniedError);
  assert.equal(assertSafeResolvedIp('127.0.0.1', { requireLocalPrivate: true }).family, 4);
  assert.equal(assertSafeResolvedIp('10.0.0.2', { allowPrivateNetwork: true }).normalizedIp, '10.0.0.2');
  assert.throws(
    () => assertSafeResolvedIp('203.0.113.10', { requireLocalPrivate: true }),
    (err: unknown) => err instanceof ExternalSsrfDeniedError && err.ssrfBlockReason === 'private_ip',
  );

  let pinnedSeen: { pinnedIp: string; family: 4 | 6; redirect?: RequestInit['redirect'] } | undefined;
  const res = await safeExternalFetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    dnsLookup: async () => [{ address: '203.0.113.42', family: 4 }],
    transport: async (_url, init) => {
      pinnedSeen = { pinnedIp: init.pinnedIp, family: init.family, redirect: init.redirect };
      return new Response('ok', { status: 200 });
    },
  });
  assert.equal(res.status, 200);
  assert.deepEqual(pinnedSeen, { pinnedIp: '203.0.113.42', family: 4, redirect: 'manual' });

  // IP literal skips DNS lookup completely (succeeds under wan-egress-guard)
  const localRes = await safeExternalFetch('http://127.0.0.1:11434/api/tags', {
    requireLocalPrivate: true,
    transport: async (_url, init) => new Response(init.pinnedIp, { status: 200 }),
  });
  assert.equal(await localRes.text(), '127.0.0.1');

  // Pre-aborted AbortSignal rejects immediately in socket transport before connecting
  const preAborted = new AbortController();
  preAborted.abort(new Error('pre_aborted_signal'));
  await assert.rejects(
    () =>
      safeExternalFetch('http://127.0.0.1:11434/api/tags', {
        requireLocalPrivate: true,
        signal: preAborted.signal,
      }),
    /pre_aborted_signal/i,
  );

  // DNS rebinding multi-record fails closed
  await assert.rejects(
    () =>
      safeExternalFetch('https://rebind.example.com/v1', {
        dnsLookup: async () => [
          { address: '203.0.113.5', family: 4 },
          { address: '169.254.169.254', family: 4 },
        ],
        transport: async () => new Response('should not run'),
      }),
    ExternalSsrfDeniedError,
  );

  // Redirect 3xx fails closed
  await assert.rejects(
    () =>
      safeExternalFetch('https://api.openai.com/v1/redirect', {
        dnsLookup: async () => [{ address: '203.0.113.42', family: 4 }],
        transport: async () => new Response(null, { status: 302, headers: { location: 'http://169.254.169.254' } }),
      }),
    (err: unknown) =>
      err instanceof ExternalSsrfDeniedError &&
      err.code === AIRLOCK_ERROR_CODES.EXTERNAL_REDIRECT_BLOCKED &&
      err.ssrfBlockReason === 'redirect',
  );

  // Omitted dnsLookup on hostname invokes lazy node:dns/promises and is blocked by wan-egress-guard
  await assert.rejects(
    () => safeExternalFetch('https://api.openai.com/v1/chat/completions'),
    (err: unknown) => (err as { code?: string }).code === 'ERR_WAN_EGRESS_NONZERO',
  );
});

test('zatca-env-guard blocks external ZATCA VAT preserve, detects TINs, and scrubs 18 provider env keys + AKIA{16,}', () => {
  assert.throws(
    () => assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: true }),
    (err: unknown) =>
      err instanceof ZatcaExternalDeniedError &&
      err.status === 403 &&
      err.code === AIRLOCK_ERROR_CODES.ZATCA_VAT_PRESERVE_EXTERNAL_DENIED,
  );
  assert.throws(
    () => assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: true, boundaryContext: 'external_egress' }),
    ZatcaExternalDeniedError,
  );
  assert.doesNotThrow(() =>
    assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: true, boundaryContext: 'internal_onprem' }),
  );
  assert.doesNotThrow(() => assertZatcaVatEgressPolicy({ preserveCorporateZatcaVat: false }));

  assert.equal(containsZatcaTin('Vendor TIN 300000000000003 issued'), true);
  assert.equal(containsZatcaTin('رقم الضريبة ٣٠٠٠٠٠٠٠٠٠٠٠٠٠٣'), true);
  assert.equal(containsZatcaTin('300-0000-0000-0003'), true);
  assert.equal(containsZatcaTin('100000000000003'), false);
  assert.equal(containsZatcaTin('pii_ref:300000000000003a'), false);

  assert.equal(EXTERNAL_PROVIDER_ENV_KEYS.length, 18);
  const hostileEnv: Record<string, string> = {
    PATH: '/usr/bin',
    HOME: '/home/airlock',
    J_AIRLOCK_AIRGAP_LOCK: '1',
    J_AIRLOCK_AKIA_16: 'AKIA0123456789ABCDEF',
    J_AIRLOCK_AKIA_LONG: 'AKIA0123456789ABCDEF9999',
    AWS_SECRET_ACCESS_KEY: 'super-secret',
    MY_VAR: 'sk-proj-1234567890abcdef1234',
    UNKNOWN_VAR: 'dropped',
  };
  for (const key of EXTERNAL_PROVIDER_ENV_KEYS) {
    hostileEnv[key] = `val-${key}`;
  }

  const scrubbed = scrubAirlockEnvironment(hostileEnv);
  assert.equal(scrubbed.cleanEnv['PATH'], '/usr/bin');
  assert.equal(scrubbed.cleanEnv['J_AIRLOCK_AIRGAP_LOCK'], '1');
  assert.equal(scrubbed.cleanEnv['OPENAI_API_KEY'], undefined);
  assert.equal(scrubbed.cleanEnv['LMSTUDIO_API_KEY'], undefined);
  assert.equal(scrubbed.cleanEnv['HF_TOKEN'], undefined);
  assert.equal(scrubbed.cleanEnv['HUGGING_FACE_HUB_TOKEN'], undefined);
  assert.equal(scrubbed.cleanEnv['OPENROUTER_API_KEY'], undefined);
  assert.equal(scrubbed.cleanEnv['AWS_SECRET_ACCESS_KEY'], undefined);
  assert.equal(scrubbed.cleanEnv['MY_VAR'], undefined);
  assert.equal(scrubbed.cleanEnv['J_AIRLOCK_AKIA_16'], undefined);
  assert.equal(scrubbed.cleanEnv['J_AIRLOCK_AKIA_LONG'], undefined);
  assert.equal(scrubbed.cleanEnv['UNKNOWN_VAR'], undefined);
  for (const key of EXTERNAL_PROVIDER_ENV_KEYS) {
    assert.ok(scrubbed.strippedKeys.includes(key));
  }

  const optedIn = scrubAirlockEnvironment(hostileEnv, {
    allowExternalProviderKeys: true,
    allowKeys: ['UNKNOWN_VAR'],
  });
  assert.equal(optedIn.cleanEnv['OPENAI_API_KEY'], 'val-OPENAI_API_KEY');
  assert.equal(optedIn.cleanEnv['OPENROUTER_API_KEY'], 'val-OPENROUTER_API_KEY');
  assert.equal(optedIn.cleanEnv['UNKNOWN_VAR'], 'dropped');
  assert.equal(optedIn.cleanEnv['AWS_SECRET_ACCESS_KEY'], undefined);
  assert.equal(optedIn.cleanEnv['J_AIRLOCK_AKIA_16'], undefined);
  assert.equal(optedIn.cleanEnv['J_AIRLOCK_AKIA_LONG'], undefined);
});

test('SessionBudgetLedger enforces pre-flight caps atomically and reconciles SAR/USD', () => {
  assert.equal(DEFAULT_SAR_PER_USD, 3.75);

  const ledger = new SessionBudgetLedger({
    maxSessionTokens: 500,
    maxSessionSpendUsd: 0.05,
    maxSessionSpendSar: 0.1875,
    maxTurnsPerSession: 3,
    maxEgressBytesPerSession: 2048,
  });

  const r1 = ledger.reservePreFlight({
    estInputTokens: 100,
    maxOutputTokens: 150,
    estBytes: 512,
    usdPer1kTokens: 0.04,
  });
  assert.equal(r1.estTokens, 250);
  const snap1 = ledger.reconcileFinish({ promptTokens: 80, completionTokens: 20, egressBytes: 300 });
  assert.equal(snap1.totalTokens, 100);
  assert.equal(snap1.turns, 1);
  assert.equal(snap1.egressBytes, 300);
  assert.ok(Math.abs(snap1.estimatedCostUsd - 0.004) < 1e-9);
  assert.ok(Math.abs(snap1.estimatedCostSar - 0.015) < 1e-9);

  // Token cap fails pre-flight without mutating ledger
  assert.throws(
    () => ledger.reservePreFlight({ estInputTokens: 300, maxOutputTokens: 200 }),
    (err: unknown) => err instanceof AirlockBudgetExceededError && err.status === 429 && err.limitKind === 'token_cap',
  );
  assert.equal(ledger.getSnapshot().pendingTurns, 0);

  // Spend cap fails pre-flight
  assert.throws(
    () => ledger.reservePreFlight({ estInputTokens: 100, maxOutputTokens: 100, usdPer1kTokens: 1.0 }),
    (err: unknown) => err instanceof AirlockBudgetExceededError && err.limitKind === 'spend_cap',
  );

  // Egress cap fails pre-flight
  assert.throws(
    () => ledger.reservePreFlight({ estInputTokens: 10, maxOutputTokens: 10, estBytes: 2000 }),
    (err: unknown) => err instanceof AirlockBudgetExceededError && err.limitKind === 'egress_cap',
  );

  ledger.updateCaps({ maxTurnsPerSession: 1 });
  assert.throws(
    () => ledger.reservePreFlight({ estInputTokens: 10, maxOutputTokens: 10 }),
    (err: unknown) => err instanceof AirlockBudgetExceededError && err.limitKind === 'turn_cap',
  );
});

test('RunawayLoopCircuitBreaker detects identical, oscillating, retry-storm loops and enforces Role RBAC', () => {
  let now = 1_000_000;
  const breaker = new RunawayLoopCircuitBreaker({ nowMs: () => now });

  // Identical call >= 3 consecutive (volatile call IDs ignored)
  breaker.recordTurn({
    runtime: 'openai',
    model: 'gpt-4o',
    lastUserOrToolTurn: 'check status',
    pendingToolCalls: [{ id: 'call_1', name: 'getStatus', arguments: { id: 'pii_ref:0011223344556677' } }],
  });
  breaker.recordTurn({
    runtime: 'openai',
    model: 'gpt-4o',
    lastUserOrToolTurn: 'check status',
    pendingToolCalls: [{ id: 'call_2', name: 'getStatus', arguments: { id: 'pii_ref:0011223344556677' } }],
  });
  assert.throws(
    () =>
      breaker.recordTurn({
        runtime: 'openai',
        model: 'gpt-4o',
        lastUserOrToolTurn: 'check status',
        pendingToolCalls: [{ id: 'call_3', name: 'getStatus', arguments: { id: 'pii_ref:0011223344556677' } }],
      }),
    (err: unknown) => err instanceof AirlockLoopTrippedError && err.status === 429 && err.tripKind === 'identical_call',
  );
  assert.equal(breaker.getState(), 'OPEN');

  // RBAC: auditor & user blocked with 403; team resets to CLOSED
  assert.throws(() => breaker.reset('auditor'), (e: unknown) => e instanceof AirlockForbiddenError && e.status === 403);
  assert.throws(() => breaker.reset('user'), (e: unknown) => e instanceof AirlockForbiddenError && e.status === 403);
  breaker.reset('team');
  assert.equal(breaker.getState(), 'CLOSED');

  // Period-2 oscillating loop A -> B -> A -> B
  const turnA = { runtime: 'openai', model: 'gpt-4o', lastUserOrToolTurn: 'step A', pendingToolCalls: [] };
  const turnB = { runtime: 'openai', model: 'gpt-4o', lastUserOrToolTurn: 'step B', pendingToolCalls: [] };
  breaker.recordTurn(turnA);
  breaker.recordTurn(turnB);
  breaker.recordTurn(turnA);
  assert.throws(
    () => breaker.recordTurn(turnB),
    (err: unknown) => err instanceof AirlockLoopTrippedError && err.tripKind === 'oscillating',
  );

  // Cooldown -> HALF_OPEN -> clean probe -> recordSuccess -> CLOSED
  now += 30_000;
  assert.equal(breaker.getState(), 'HALF_OPEN');
  breaker.recordTurn({ runtime: 'openai', model: 'gpt-4o', lastUserOrToolTurn: 'healthy probe', pendingToolCalls: [] });
  breaker.recordSuccess();
  assert.equal(breaker.getState(), 'CLOSED');

  // Period-3 oscillating loop A -> B -> C -> A -> B -> C
  const turnC = { runtime: 'openai', model: 'gpt-4o', lastUserOrToolTurn: 'step C', pendingToolCalls: [] };
  now += 61_000;
  breaker.recordTurn(turnA);
  breaker.recordTurn(turnB);
  breaker.recordTurn(turnC);
  breaker.recordTurn(turnA);
  breaker.recordTurn(turnB);
  assert.throws(
    () => breaker.recordTurn(turnC),
    (err: unknown) => err instanceof AirlockLoopTrippedError && err.tripKind === 'oscillating',
  );
  breaker.reset('admin');

  // Retry storm: >= 4 consecutive errors within 10_000 ms
  breaker.recordError();
  now += 1000;
  breaker.recordError();
  now += 1000;
  breaker.recordError();
  now += 1000;
  assert.throws(
    () => breaker.recordError(),
    (err: unknown) => err instanceof AirlockLoopTrippedError && err.tripKind === 'retry_storm',
  );

  // Repeat trip sets stickyOpen=true (stays OPEN past cooldown)
  now += 30_000;
  assert.equal(breaker.getState(), 'HALF_OPEN');
  assert.throws(() => breaker.recordError(), AirlockLoopTrippedError);
  now += 120_000;
  assert.equal(breaker.getState(), 'OPEN');
  assert.equal(breaker.getSnapshot().stickyOpen, true);
});
