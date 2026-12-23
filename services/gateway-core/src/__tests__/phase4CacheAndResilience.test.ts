import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

// Isolate cwd & dependency env BEFORE importing any app modules.
const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p4-unit-'));
process.chdir(isolatedDir);

process.env.JWT_SECRET = `phase4_synthetic_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.REDIS_HOST = '127.0.0.1';
process.env.REDIS_PORT = '1';
process.env.PREAUTH_DATA_RATE_LIMIT = '500';
process.env.DATA_PLANE_RATE_LIMIT = '500';
process.env.UPSTREAM_TIMEOUT_MS = '350';
process.env.UPSTREAM_CONNECT_TIMEOUT_MS = '200';
process.env.BREAKER_FAILURE_THRESHOLD = '3';
process.env.BREAKER_COOLDOWN_MS = '500';
process.env.MAX_INFLIGHT_PER_UPSTREAM = '100';
process.env.MAX_INFLIGHT_GLOBAL = '200';
delete process.env.REDIS_URL;
delete process.env.MONGO_URI;
delete process.env.RABBITMQ_URL;

const mongoose = (await import('mongoose')).default;
const {
  generateCacheRevision,
  validatePublicCacheRoutes
} = await import('../utils/cachePolicy.js');
const {
  evaluateCacheRequestEligibility,
  evaluateResponseCacheability,
  getCacheRuntimeCounters,
  resetCacheRuntimeForTest
} = await import('../middleware/responseCache.js');
const {
  acquireBreakerPermit,
  getCircuitBreakerState,
  getGlobalInFlightCount,
  recordTicketOutcome,
  recordUpstreamFailure,
  recordUpstreamSuccess,
  releaseBreakerPermit,
  resetAllCircuitBreakers
} = await import('../middleware/circuitBreaker.js');
const { buildUpstreamPath } = await import('../middleware/upstreamProxy.js');
const { createSsrfSafeHttpAgent, createSsrfSafeLookup, validateTargetUrl } = await import('../utils/ssrf.js');
const { generateApiKey, negativeKeyCache } = await import('../utils/apiKeys.js');
const { ProjectModel } = await import('../models/project.js');
const { redisClient } = await import('../config/redis.js');
const { createApp } = await import('../index.js');

(redisClient as any).disconnect();
const redisStore = new Map<string, string>();
let simulateRedisFailure = false;
let simulateJailed = false;
let simulateRateLimited = false;
let setexInterceptor: ((k: string, ttl: number, v: string) => Promise<string>) | null = null;
(redisClient as any).rateLimitIncr = async (_k: string, _e: number, _m: number) =>
  simulateRateLimited ? [0, 999, 30] : [1, 1, 60];
(redisClient as any).exists = async () => (simulateJailed ? 1 : 0);
(redisClient as any).get = async (k: string) => {
  if (simulateRedisFailure) throw new Error('Redis down');
  return redisStore.get(k) ?? null;
};
(redisClient as any).setex = async (k: string, ttl: number, v: string) => {
  if (simulateRedisFailure) throw new Error('Redis down');
  if (setexInterceptor) return setexInterceptor(k, ttl, v);
  redisStore.set(k, v);
  return 'OK';
};

const ownerId = new mongoose.Types.ObjectId();
const keyObj = generateApiKey();
let fixturePort = 0;
let dnsAllowPublic = true;
const projectsList: any[] = [];

(ProjectModel as any).findOne = (filter: any) => {
  const match = filter.apiKeyHash
    ? projectsList.find((p) => p.apiKeyHash === filter.apiKeyHash && p.apiKeyStatus === 'active') || null
    : null;
  const q: any = {
    select: () => q,
    maxTimeMS: () => q,
    lean: async () => match,
    then: (res: any, rej: any) => Promise.resolve(match).then(res, rej)
  };
  return q;
};

let passed = 0;
let failed = 0;
async function test(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (err: any) {
    console.error(`  FAIL: ${name}`);
    console.error(`    ${err?.message || err}`);
    failed++;
  }
}

const servers: http.Server[] = [];
const agents: http.Agent[] = [];

try {
  console.log('Running Phase 4 Cache, Single-Flight & Upstream Resilience Tests...\n');

  const hitCounts = new Map<string, number>();
  const bump = (p: string) => hitCounts.set(p, (hitCounts.get(p) ?? 0) + 1);

  const fixtureServer = http.createServer((req, res) => {
    const u = req.url || '/';
    bump(u);

    if (u.startsWith('/public-data')) {
      setTimeout(() => {
        const body = Buffer.from(JSON.stringify({ path: u, ok: true, icon: '🛡️' }), 'utf8');
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'public, max-age=30',
          'Content-Length': String(body.length)
        });
        res.end(body);
      }, 60);
      return;
    }
    if (u.startsWith('/binary-public')) {
      const body = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x42, 0x7f]);
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'public, s-maxage=20',
        'Content-Length': String(body.length)
      });
      res.end(body);
      return;
    }
    if (u.startsWith('/private-res')) {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'private, max-age=30',
        'Set-Cookie': 'sid=abc'
      });
      res.end('{"private":true}');
      return;
    }
    if (u.startsWith('/slow-headers')) {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200);
          res.end('too-late');
        }
      }, 800);
      return;
    }
    if (u.startsWith('/trickle')) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.write('start');
      const iv = setInterval(() => {
        if (!res.writableEnded && !res.destroyed) {
          res.write('.');
        } else {
          clearInterval(iv);
        }
      }, 50);
      res.on('close', () => clearInterval(iv));
      return;
    }
    if (u.startsWith('/err-500')) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end('{"err":true}');
      return;
    }
    if (u.startsWith('/client-404')) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{"missing":true}');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"default":true}');
  });
  await new Promise<void>((r) => fixtureServer.listen(0, '127.0.0.1', r));
  servers.push(fixtureServer);
  fixturePort = (fixtureServer.address() as { port: number }).port;

  projectsList.push({
    _id: new mongoose.Types.ObjectId(),
    projectName: 'Phase 4 Public App',
    developerId: ownerId,
    apiKeyHash: keyObj.keyHash,
    apiKeyPrefix: keyObj.keyPrefix,
    apiKeyLast4: keyObj.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://p4-fixture.test:${fixturePort}`,
    cacheRevision: generateCacheRevision(),
    publicCacheRoutes: [
      { path: '/public-data', ttlSec: 30, allowedQueryParams: ['a', 'b'] },
      { path: '/binary-public', ttlSec: 20, allowedQueryParams: [] },
      { path: '/private-res', ttlSec: 30, allowedQueryParams: [] }
    ],
    dryRun: false,
    enableLLMAudit: false,
    slackWebhookUrl: '',
    discordWebhookUrl: ''
  });

  const testDnsOptions = {
    resolver: async () =>
      dnsAllowPublic
        ? [{ address: '127.0.0.1', family: 4 as const }]
        : [{ address: '169.254.169.254', family: 4 as const }],
    isAllowedAddress: (addr: string, host: string) =>
      dnsAllowPublic && addr === '127.0.0.1' && host === 'p4-fixture.test'
  };

  const testLookup = createSsrfSafeLookup(testDnsOptions);
  const testHttpAgent = createSsrfSafeHttpAgent({ lookup: testLookup, keepAlive: true, maxSockets: 10 });
  agents.push(testHttpAgent);

  const app = createApp({
    testHttpAgent,
    testDnsOptions,
    testValidateTarget: (rawUrl) => {
      const p = new URL(rawUrl);
      if (p.hostname === 'p4-fixture.test' && Number(p.port) === fixturePort) {
        return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
      }
      return validateTargetUrl(rawUrl);
    }
  });
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  await test('validatePublicCacheRoutes enforces exact path, TTL, query allowlist, duplicates, and targetUrl requirement', () => {
    assert.equal(validatePublicCacheRoutes([], '').valid, true);
    assert.equal(validatePublicCacheRoutes([{ path: '/ok', ttlSec: 30, allowedQueryParams: ['p'] }], '').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/api/v1/admin/jail', ttlSec: 10, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a/*', ttlSec: 10, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a?x=1', ttlSec: 10, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a//b', ttlSec: 10, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a', ttlSec: 61, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a', ttlSec: 0, allowedQueryParams: [] }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/a', ttlSec: 10, allowedQueryParams: [], extra: true }], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([
      { path: '/a', ttlSec: 10, allowedQueryParams: [] },
      { path: '/a', ttlSec: 20, allowedQueryParams: [] }
    ], 'https://a.example').valid, false);
    assert.equal(validatePublicCacheRoutes([{ path: '/', ttlSec: 60, allowedQueryParams: ['q'] }], 'https://a.example').valid, true);
  });

  await test('buildUpstreamPath preserves target base path & query without replacing target authority', () => {
    assert.equal(buildUpstreamPath(new URL('https://api.example.com/v2/base'), '/items?x=1&y=2'), '/v2/base/items?x=1&y=2');
    assert.equal(buildUpstreamPath(new URL('https://api.example.com/v2/?k=1'), '/items?x=2'), '/v2/items?k=1&x=2');
  });

  await test('RFC 9111 evaluateResponseCacheability rejects private/no-store/Set-Cookie/compressed/bad Vary/custom headers', () => {
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'content-length': '2' }, 60, 2).cacheable, true);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30, no-store' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'private, max-age=30' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'max-age=30' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'set-cookie': 'a=1' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'content-encoding': 'gzip' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'vary': '*' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'vary': 'cookie' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', 'x-custom': '1' }, 60, 2).cacheable, false);
    assert.equal(evaluateResponseCacheability(302, { 'cache-control': 'public, max-age=30' }, 60, 0).cacheable, false);

    // Caps TTL to min(remainingFreshness, routeTtlSec, 60)
    const capCheck = evaluateResponseCacheability(200, { 'cache-control': 'public, s-maxage=120', 'age': '110' }, 45, 5);
    assert.equal(capCheck.cacheable, true);
    if (capCheck.cacheable) assert.equal(capCheck.ttlSec, 10);
  });

  await test('MISS -> HIT exact bytes, downstream Cache-Control: private, no-store, distinct raw query order, and binary bytes', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    // Exact query order /public-data?a=1&b=2 vs /public-data?b=2&a=1
    const r1 = await fetch(`${baseUrl}/public-data?a=1&b=2`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('x-aegis-cache'), 'MISS');
    assert.equal(r1.headers.get('cache-control'), 'private, no-store');
    const b1 = Buffer.from(await r1.arrayBuffer());

    const r2 = await fetch(`${baseUrl}/public-data?a=1&b=2`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get('x-aegis-cache'), 'HIT');
    assert.equal(r2.headers.get('cache-control'), 'private, no-store');
    const b2 = Buffer.from(await r2.arrayBuffer());
    assert.equal(b1.equals(b2), true);
    assert.equal(hitCounts.get('/public-data?a=1&b=2'), 1);

    // Different query order MUST miss
    const r3 = await fetch(`${baseUrl}/public-data?b=2&a=1`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(r3.headers.get('x-aegis-cache'), 'MISS');
    assert.equal(hitCounts.get('/public-data?b=2&a=1'), 1);

    // Binary exact bytes preserved on HIT
    const bin1 = await fetch(`${baseUrl}/binary-public`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    const binBuf1 = Buffer.from(await bin1.arrayBuffer());
    const bin2 = await fetch(`${baseUrl}/binary-public`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(bin2.headers.get('x-aegis-cache'), 'HIT');
    assert.equal(binBuf1.equals(Buffer.from(await bin2.arrayBuffer())), true);

    // Private response + Set-Cookie NOT cached & preserved on MISS
    const priv1 = await fetch(`${baseUrl}/private-res`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(priv1.status, 200);
    assert.equal(priv1.headers.get('set-cookie'), 'sid=abc');
    const priv2 = await fetch(`${baseUrl}/private-res`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(priv2.headers.get('x-aegis-cache'), 'MISS');
    assert.equal(hitCounts.get('/private-res'), 2);
  });

  await test('N=50 parallel identical eligible cold requests coalesce to ONE upstream request with byte-exact results', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    const results = await Promise.all(
      Array.from({ length: 50 }, () =>
        fetch(`${baseUrl}/public-data?a=coalesce`, { headers: { 'x-aegis-api-key': keyObj.rawKey } })
          .then(async (r) => ({ status: r.status, body: await r.text(), cc: r.headers.get('cache-control') }))
      )
    );
    assert.equal(hitCounts.get('/public-data?a=coalesce'), 1, 'Expected exactly 1 upstream hit for 50 parallel requests');
    const expected = results[0]!.body;
    for (const r of results) {
      assert.equal(r.status, 200);
      assert.equal(r.body, expected);
      assert.equal(r.cc, 'private, no-store');
    }
    const counters = getCacheRuntimeCounters();
    assert.equal(counters.activeFlights, 0);
    assert.equal(counters.activeTotalWaiters, 0);
    assert.equal(counters.activeCaptureBytes, 0);
  });

  await test('DNS rebinding against warmed cache is denied (BYPASS) and Redis outage fails open', async () => {
    resetAllCircuitBreakers();
    dnsAllowPublic = false;
    try {
      const rebRes = await fetch(`${baseUrl}/public-data?a=1&b=2`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(rebRes.headers.get('x-aegis-cache'), 'BYPASS');
      assert.equal(rebRes.status, 503);
    } finally {
      dnsAllowPublic = true;
    }

    simulateRedisFailure = true;
    try {
      const failOpen = await fetch(`${baseUrl}/public-data?a=1&b=2`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(failOpen.status, 200);
      assert.equal(failOpen.headers.get('x-aegis-cache'), 'BYPASS');
    } finally {
      simulateRedisFailure = false;
    }
  });

  await test('breaker generation guard, 4xx neutral, 5xx single count, absolute timeout 504, and zero leaked permits', async () => {
    resetAllCircuitBreakers();
    const origin = `http://p4-fixture.test:${fixturePort}`;

    // 4xx does NOT trip breaker
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${baseUrl}/client-404`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(r.status, 404);
    }
    assert.equal(getCircuitBreakerState(origin)?.state, 'CLOSED');

    // Delayed headers -> 504 upstream_timeout (absolute deadline)
    const slowRes = await fetch(`${baseUrl}/slow-headers`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(slowRes.status, 504);

    // Trickled body exceeds absolute deadline and closes cleanly without appending error JSON
    const trickleRes = await fetch(`${baseUrl}/trickle`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(trickleRes.status, 200);
    const trickleText = await trickleRes.text().catch(() => '');
    assert.equal(trickleText.includes('upstream_timeout'), false);

    // One more genuine 500 reaches threshold=3 and trips OPEN
    const errRes = await fetch(`${baseUrl}/err-500`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(errRes.status, 500);
    const st = getCircuitBreakerState(origin)!;
    assert.equal(st.state, 'OPEN');

    // Stale generation success cannot close an OPEN breaker
    const oldGen = st.generation - 1;
    recordUpstreamSuccess(origin, oldGen);
    assert.equal(st.state, 'OPEN');

    // Permit counters return to zero
    assert.equal(getGlobalInFlightCount(), 0);
  });

  await test('breaker permit API enforces synchronous accounting and neutral outcomes do not trip', () => {
    resetAllCircuitBreakers();
    const o = 'https://unit.example.test';
    const adm = acquireBreakerPermit(o);
    assert.equal(adm.allowed, true);
    if (adm.allowed) {
      assert.equal(getGlobalInFlightCount(), 1);
      recordTicketOutcome(adm.ticket, 'neutral');
      releaseBreakerPermit(adm.ticket);
      releaseBreakerPermit(adm.ticket); // idempotent
    }
    assert.equal(getGlobalInFlightCount(), 0);
    assert.equal(getCircuitBreakerState(o)?.consecutiveFailures, 0);

    for (let i = 0; i < 3; i++) recordUpstreamFailure(o);
    assert.equal(getCircuitBreakerState(o)?.state, 'OPEN');
    assert.equal(acquireBreakerPermit(o).allowed, false);
  });

  // Touch evaluateCacheRequestEligibility directly to confirm strict header bypasses
  await test('evaluateCacheRequestEligibility rejects Origin, Range, If-None-Match, X-Request-Id, and unknown headers', () => {
    const mk = (headers: Record<string, string>) => ({
      method: 'GET',
      originalUrl: '/public-data',
      url: '/public-data',
      headers,
      rawHeaders: Object.entries(headers).flatMap(([k, v]) => [k, v]),
      protocol: 'https',
      clientIpFull: '203.0.113.5',
      projectId: 'p1',
      apiKeyVersion: 1,
      cacheRevision: 'b'.repeat(32),
      targetUrl: 'https://api.example.com',
      publicCacheRoutes: [{ path: '/public-data', ttlSec: 30, allowedQueryParams: [] }]
    });
    for (const h of [
      { origin: 'https://app.example.com' },
      { range: 'bytes=0-10' },
      { 'if-none-match': '"etag"' },
      { 'x-request-id': 'caller-id' },
      { 'x-custom-app': 'foo' },
      { 'content-type': 'application/json' },
      { 'content-encoding': 'gzip' },
      { connection: 'accept' },
      { connection: 'host' }
    ]) {
      assert.equal(evaluateCacheRequestEligibility(mk(h) as any).eligible, false);
    }
    assert.equal(evaluateCacheRequestEligibility(mk({ accept: 'application/json' }) as any).eligible, true);
  });

  await test('R28: rejects trailers, malformed Age/Date, computes conservative initialAgeSec, and never rounds freshness upward', () => {
    // Trailers rejected
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', trailer: 'X-Checksum' }, 30, 0).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30' }, 30, 0, Date.now(), Date.now(), true).cacheable, false);

    // Malformed Age / Date rejected
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', age: 'not-a-num' }, 30, 0).cacheable, false);
    assert.equal(evaluateResponseCacheability(200, { 'cache-control': 'public, max-age=30', date: 'invalid-date' }, 30, 0).cacheable, false);

    // Response delay adds to upstream Age conservatively (ceil age -> floor remaining freshness)
    const nowMs = 1_700_000_005_500;
    const reqStartMs = 1_700_000_004_000; // 1.5s delay -> ceil 2s
    const ageCheck = evaluateResponseCacheability(
      200,
      { 'cache-control': 'public, max-age=10', age: '3' },
      60,
      0,
      nowMs,
      reqStartMs,
      false
    );
    assert.equal(ageCheck.cacheable, true);
    if (ageCheck.cacheable) {
      assert.equal(ageCheck.initialAgeSec, 5); // 3 + ceil(1.5) = 5
      assert.equal(ageCheck.ttlSec, 5);        // 10 - 5 = 5
    }
  });

  await test('R28/R29: malformed & colliding Redis slot entries safely MISS; delayed write settles cleanly to zero counters', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    // Corrupt Base64 entry in slot -> safely MISS
    const elig = evaluateCacheRequestEligibility({
      method: 'GET',
      originalUrl: '/public-data?a=corrupt',
      url: '/public-data?a=corrupt',
      headers: {},
      rawHeaders: [],
      protocol: 'http',
      clientIpFull: '127.0.0.1',
      projectId: String(projectsList[0]._id),
      apiKeyVersion: 1,
      cacheRevision: projectsList[0].cacheRevision,
      targetUrl: `http://p4-fixture.test:${fixturePort}`,
      publicCacheRoutes: projectsList[0].publicCacheRoutes
    } as any);
    assert.equal(elig.eligible, true);
    if (elig.eligible) {
      redisStore.set(elig.slotKey, JSON.stringify({
        v: 4,
        digest: elig.digest,
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        bodyBase64: '!!!NOT_BASE64!!!',
        initialAgeSec: 0,
        storedAtMs: Date.now(),
        expiresAtMs: Date.now() + 30_000
      }));
    }
    const afterCorrupt = await fetch(`${baseUrl}/public-data?a=corrupt`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(afterCorrupt.status, 200);
    assert.equal(afterCorrupt.headers.get('x-aegis-cache'), 'MISS');

    // Downstream private, no-store on local errors (e.g. 401/503)
    const errLocal = await fetch(`${baseUrl}/public-data?a=corrupt`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(errLocal.headers.get('cache-control'), 'private, no-store');

    await new Promise((r) => setTimeout(r, 30));
    const c = getCacheRuntimeCounters();
    assert.equal(c.activeCacheAttempts, 0);
    assert.equal(c.activeFlights, 0);
    assert.equal(c.activeTotalWaiters, 0);
    assert.equal(c.activePendingWrites, 0);
    assert.equal(c.activeCaptureBytes, 0);
  });

  await test('R35: delayed Redis SETEX prevents duplicate upstream fetch while write is pending and settles cleanly', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    let resolveWrite!: (v: string) => void;
    let writeStarted!: () => void;
    const writeStartedPromise = new Promise<void>((r) => { writeStarted = r; });
    const delayedWritePromise = new Promise<string>((r) => { resolveWrite = r; });

    setexInterceptor = async (k, _ttl, v) => {
      writeStarted();
      const res = await delayedWritePromise;
      redisStore.set(k, v);
      return res;
    };

    try {
      const r1 = await fetch(`${baseUrl}/public-data?a=delayed`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(r1.status, 200);
      assert.equal(r1.headers.get('x-aegis-cache'), 'MISS');
      await writeStartedPromise;

      // While SETEX is still unresolved, a second identical request must NOT hit upstream.
      assert.equal(getCacheRuntimeCounters().activePendingWrites, 1);
      const r2 = await fetch(`${baseUrl}/public-data?a=delayed`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(r2.status, 200);
      assert.equal(r2.headers.get('x-aegis-cache'), 'HIT');
      assert.equal(hitCounts.get('/public-data?a=delayed'), 1);

      resolveWrite('OK');
      await new Promise((r) => setTimeout(r, 30));
      const c = getCacheRuntimeCounters();
      assert.equal(c.activePendingWrites, 0);
      assert.equal(c.activeFlights, 0);
      assert.equal(c.activeCacheAttempts, 0);
    } finally {
      setexInterceptor = null;
    }
  });

  await test('R35: disconnected follower joins flight with identical headers, is removed while leader pending, and leaks zero waiters', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    let releaseLeader!: () => void;
    let leaderStarted!: () => void;
    const leaderStartedPromise = new Promise<void>((r) => { leaderStarted = r; });
    const deferredSrv = http.createServer((_req, res) => {
      leaderStarted();
      const gate = new Promise<void>((r) => { releaseLeader = r; });
      void gate.then(() => {
        if (!res.writableEnded && !res.destroyed) {
          const b = JSON.stringify({ ok: true });
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Cache-Control': 'public, max-age=30',
            'Content-Length': String(Buffer.byteLength(b))
          });
          res.end(b);
        }
      });
    });
    await new Promise<void>((r) => deferredSrv.listen(0, '127.0.0.1', r));
    const dPort = (deferredSrv.address() as { port: number }).port;
    const prevTarget = projectsList[0].targetUrl;
    projectsList[0].targetUrl = `http://p4-fixture.test:${dPort}`;

    const dDns = {
      resolver: async () => [{ address: '127.0.0.1', family: 4 as const }],
      isAllowedAddress: (addr: string, host: string) => addr === '127.0.0.1' && host === 'p4-fixture.test'
    };
    const dAgent = createSsrfSafeHttpAgent({ lookup: createSsrfSafeLookup(dDns), keepAlive: true, maxSockets: 4 });
    const dApp = createApp({
      testHttpAgent: dAgent,
      testDnsOptions: dDns,
      testValidateTarget: (rawUrl) => {
        const p = new URL(rawUrl);
        if (p.hostname === 'p4-fixture.test' && Number(p.port) === dPort) {
          return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
        }
        return validateTargetUrl(rawUrl);
      }
    });
    const dAppSrv = http.createServer(dApp);
    await new Promise<void>((r) => dAppSrv.listen(0, '127.0.0.1', r));
    const dAppPort = (dAppSrv.address() as { port: number }).port;

    try {
      const commonHeaders = { 'x-aegis-api-key': keyObj.rawKey, accept: 'application/json' };
      const leaderReq = http.request({
        hostname: '127.0.0.1', port: dAppPort, path: '/public-data?a=sync', method: 'GET', headers: commonHeaders
      });
      const leaderDone = new Promise<number>((resolve, reject) => {
        leaderReq.on('response', (res) => { res.resume(); res.on('end', () => resolve(res.statusCode || 0)); });
        leaderReq.on('error', reject);
      });
      leaderReq.end();
      await leaderStartedPromise;

      const followerReq = http.request({
        hostname: '127.0.0.1', port: dAppPort, path: '/public-data?a=sync', method: 'GET', headers: commonHeaders
      });
      followerReq.on('error', () => { /* expected abort */ });
      followerReq.end();

      // Wait deterministically until follower joins the single-flight subscription set.
      const deadline = Date.now() + 1000;
      while (getCacheRuntimeCounters().activeTotalWaiters < 1 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      assert.equal(getCacheRuntimeCounters().activeTotalWaiters, 1, 'Follower must actually join flight');

      // Abort follower while leader is STILL pending -> subscription removed immediately.
      followerReq.destroy();
      const removeDeadline = Date.now() + 1000;
      while (getCacheRuntimeCounters().activeTotalWaiters > 0 && Date.now() < removeDeadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      assert.equal(getCacheRuntimeCounters().activeTotalWaiters, 0, 'Disconnected follower must be detached while leader is pending');

      releaseLeader();
      assert.equal(await leaderDone, 200);
      await new Promise((r) => setTimeout(r, 30));
      const c = getCacheRuntimeCounters();
      assert.equal(c.activeTotalWaiters, 0);
      assert.equal(c.activeFlights, 0);
      assert.equal(c.activeCacheAttempts, 0);
    } finally {
      projectsList[0].targetUrl = prevTarget;
      dAgent.destroy();
      await new Promise<void>((r) => dAppSrv.close(() => r()));
      await new Promise<void>((r) => deferredSrv.close(() => r()));
    }
  });

  await test('R34/R35: corrupted warmed Redis entries (future timestamp, over-TTL, CRLF header, private CC) produce genuine MISS', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    const targetPath = '/public-data?a=corrupt-variants';
    const warm = await fetch(`${baseUrl}${targetPath}`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(warm.headers.get('x-aegis-cache'), 'MISS');
    await new Promise((r) => setTimeout(r, 25));

    const slotKey = [...redisStore.keys()][0]!;
    const validEntry = JSON.parse(redisStore.get(slotKey)!);

    const mutations = [
      { ...validEntry, storedAtMs: Date.now() + 60_000, expiresAtMs: Date.now() + 80_000 }, // future storedAtMs
      { ...validEntry, expiresAtMs: validEntry.storedAtMs + 90_000 }, // exceeds global/route TTL
      { ...validEntry, headers: { ...validEntry.headers, 'content-type': 'text/plain\r\nX-Injected: 1' } }, // CRLF
      { ...validEntry, headers: { ...validEntry.headers, 'content-type': 'application/json; note=\u2603' } }, // non-Latin-1
      { ...validEntry, headers: { ...validEntry.headers, 'cache-control': 'private, max-age=30' } } // non-public CC
    ];

    let expectedHits = 1;
    for (const bad of mutations) {
      redisStore.set(slotKey, JSON.stringify(bad));
      const res = await fetch(`${baseUrl}${targetPath}`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      expectedHits += 1;
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-aegis-cache'), 'MISS');
      assert.equal(hitCounts.get(targetPath), expectedHits);
      await new Promise((r) => setTimeout(r, 20));
    }
  });

  await test('R35: warmed cache HIT cannot bypass revoked key (401), IP jail (403), or rate limit (429)', async () => {
    redisStore.clear();
    hitCounts.clear();
    resetCacheRuntimeForTest();
    resetAllCircuitBreakers();

    const warm1 = await fetch(`${baseUrl}/public-data?a=authcheck`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(warm1.status, 200);
    assert.equal(warm1.headers.get('x-aegis-cache'), 'MISS');
    await new Promise((r) => setTimeout(r, 20));

    const warm2 = await fetch(`${baseUrl}/public-data?a=authcheck`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
    assert.equal(warm2.status, 200);
    assert.equal(warm2.headers.get('x-aegis-cache'), 'HIT');
    assert.equal(hitCounts.get('/public-data?a=authcheck'), 1);

    // 1. Revoked key -> 401
    projectsList[0].apiKeyStatus = 'revoked';
    try {
      const revoked = await fetch(`${baseUrl}/public-data?a=authcheck`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(revoked.status, 401);
    } finally {
      projectsList[0].apiKeyStatus = 'active';
      negativeKeyCache.delete(keyObj.keyHash);
    }

    // 2. Jailed client -> 403
    simulateJailed = true;
    try {
      const jailed = await fetch(`${baseUrl}/public-data?a=authcheck`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(jailed.status, 403);
    } finally {
      simulateJailed = false;
    }

    // 3. Rate-limited client -> 429
    simulateRateLimited = true;
    try {
      const limited = await fetch(`${baseUrl}/public-data?a=authcheck`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      assert.equal(limited.status, 429);
    } finally {
      simulateRateLimited = false;
    }

    assert.equal(hitCounts.get('/public-data?a=authcheck'), 1, 'Rejected auth/jail/rate requests must not hit upstream');
  });

  await test('R35: queued upstream request cancelled before socket assignment prevents second hit and returns permits to zero', async () => {
    resetAllCircuitBreakers();
    let releaseFirst!: () => void;
    let firstEntered!: () => void;
    const firstEnteredPromise = new Promise<void>((r) => { firstEntered = r; });
    const qHits = new Map<string, number>();

    const qSrv = http.createServer((req, res) => {
      const u = req.url || '/';
      qHits.set(u, (qHits.get(u) ?? 0) + 1);
      if (u === '/hold-first') {
        firstEntered();
        new Promise<void>((r) => { releaseFirst = r; }).then(() => {
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'close' });
            res.end('first-done');
          }
        });
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('second-should-not-run');
    });
    await new Promise<void>((r) => qSrv.listen(0, '127.0.0.1', r));
    const qPort = (qSrv.address() as { port: number }).port;
    const prevTarget = projectsList[0].targetUrl;
    projectsList[0].targetUrl = `http://p4-fixture.test:${qPort}`;

    const qDns = {
      resolver: async () => [{ address: '127.0.0.1', family: 4 as const }],
      isAllowedAddress: (addr: string, host: string) => addr === '127.0.0.1' && host === 'p4-fixture.test'
    };
    const singleAgent = createSsrfSafeHttpAgent({
      lookup: createSsrfSafeLookup(qDns),
      keepAlive: true,
      maxSockets: 1
    });
    const singleApp = createApp({
      testHttpAgent: singleAgent,
      testDnsOptions: qDns,
      testValidateTarget: (rawUrl) => {
        const p = new URL(rawUrl);
        if (p.hostname === 'p4-fixture.test' && Number(p.port) === qPort) {
          return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
        }
        return validateTargetUrl(rawUrl);
      }
    });
    const singleSrv = http.createServer(singleApp);
    await new Promise<void>((r) => singleSrv.listen(0, '127.0.0.1', r));
    const singlePort = (singleSrv.address() as { port: number }).port;

    try {
      const firstPromise = fetch(`http://127.0.0.1:${singlePort}/hold-first`, {
        headers: { 'x-aegis-api-key': keyObj.rawKey }
      });
      await firstEnteredPromise;

      const req2 = http.request({
        hostname: '127.0.0.1',
        port: singlePort,
        path: '/uncached-queued',
        method: 'GET',
        headers: { 'x-aegis-api-key': keyObj.rawKey }
      });
      req2.on('error', () => { /* expected abort */ });
      req2.end();

      // Wait until the second request actually enters the agent socket queue!
      const qDeadline = Date.now() + 1000;
      while (Object.values(singleAgent.requests).every((arr) => !arr || arr.length === 0) && Date.now() < qDeadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      assert.ok(
        Object.values(singleAgent.requests).some((arr) => arr && arr.length > 0),
        'Second request must enter agent socket queue before cancellation'
      );

      // Cancel queued second request, then release first request immediately.
      req2.destroy();
      await new Promise((r) => setTimeout(r, 15));
      if (releaseFirst) releaseFirst();
      const firstRes = await firstPromise;
      assert.ok(firstRes.status === 200 || firstRes.status === 504);
      await new Promise((r) => setTimeout(r, 40));

      assert.equal(qHits.get('/uncached-queued') ?? 0, 0);
      assert.equal(getGlobalInFlightCount(), 0);
    } finally {
      if (releaseFirst) releaseFirst();
      projectsList[0].targetUrl = prevTarget;
      singleAgent.destroy();
      (singleSrv as any).closeAllConnections?.();
      (qSrv as any).closeAllConnections?.();
      await new Promise<void>((r) => singleSrv.close(() => r()));
      await new Promise<void>((r) => qSrv.close(() => r()));
    }
  });

  console.log(`\n==================================================`);
  console.log(`Phase 4 Unit/Fixture Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  for (const a of agents) a.destroy();
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
