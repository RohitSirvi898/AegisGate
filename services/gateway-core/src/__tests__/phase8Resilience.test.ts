import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

// Isolate cwd and set small test-only caps BEFORE dynamically importing gateway modules.
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p8-resilience-'));
process.chdir(isolatedCwd);

process.env.JWT_SECRET = `p8_res_jwt_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.NODE_ENV = 'test';
process.env.REDIS_URL = 'redis://127.0.0.1:1';
process.env.MONGO_URI = 'mongodb://127.0.0.1:1/aegis_p8_unused';
process.env.RABBITMQ_URL = 'amqp://127.0.0.1:1';
process.env.PREAUTH_DATA_RATE_LIMIT = '500';
process.env.DATA_PLANE_RATE_LIMIT = '500';
process.env.MAX_INFLIGHT_PER_UPSTREAM = '2';
process.env.MAX_INFLIGHT_GLOBAL = '3';
process.env.MAX_TRACKED_ORIGINS = '3';
process.env.BREAKER_FAILURE_THRESHOLD = '2';
process.env.BREAKER_COOLDOWN_MS = '150';
process.env.ORIGIN_IDLE_RETENTION_MS = '100';
process.env.UPSTREAM_TIMEOUT_MS = '2000';
process.env.CACHE_MAX_ATTEMPTS = '3';

function closeServer(srv: http.Server | null): Promise<void> {
  if (!srv || !srv.listening) return Promise.resolve();
  return new Promise((resolve, reject) => srv.close((err) => (err ? reject(err) : resolve())));
}

let redisClientRef: any = null;
let gatewayServer: http.Server | null = null;
let upstreamServer: http.Server | null = null;

try {
  const { redisClient } = await import('../config/redis.js');
  redisClientRef = redisClient;
  redisClient.on('error', () => {});

  const { createApp } = await import('../index.js');
  const { ProjectModel } = await import('../models/project.js');
  const {
    getCacheRuntimeCounters,
    resetCacheRuntimeForTest
  } = await import('../middleware/responseCache.js');
  const {
    acquireBreakerPermit,
    getGlobalInFlightCount,
    getOrCreateCircuitBreaker,
    recordUpstreamSuccess,
    recordUpstreamFailure,
    releaseBreakerPermit,
    getAllCircuitBreakers
  } = await import('../middleware/circuitBreaker.js');

  // Stub Redis in-memory (no external connection)
  const memStore = new Map<string, string>();
  // Also stub redisClient.status = 'ready' so cache middleware enables Redis lookup!
  Object.defineProperty(redisClient, 'status', { value: 'ready', configurable: true });
  (redisClient as any).get = async (k: string) => memStore.get(k) ?? null;
  (redisClient as any).set = async (k: string, v: string) => { memStore.set(k, v); return 'OK'; };
  (redisClient as any).setex = async (k: string, _ttl: number, v: string) => { memStore.set(k, v); return 'OK'; };
  (redisClient as any).exists = async () => 0;
  (redisClient as any).rateLimitIncr = async () => [1, 1, 60];
  (redisClient as any).eval = async () => [1, 60];
  (redisClient as any).del = async (k: string) => (memStore.delete(k) ? 1 : 0);

  console.log('🧪 Starting Phase 8 Task B — Resilience Stress Scenarios (B1, B2, B3)...\n');

  // Shared local upstream fixture
  let upstreamMode: 'cache_slow' | 'chunked_slow' | 'hold_open' | 'ok' = 'ok';
  let upstreamHits = 0;
  let releaseUpstream!: () => void;
  let upstreamArrived!: () => void;
  const heldResponses: http.ServerResponse[] = [];

  upstreamServer = http.createServer((req, res) => {
    upstreamHits += 1;
    if (upstreamMode === 'cache_slow') {
      upstreamArrived?.();
      new Promise<void>((resolve) => { releaseUpstream = resolve; }).then(() => {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Cache-Control': 'public, max-age=30'
        });
        res.end(JSON.stringify({ ok: true, hit: upstreamHits }));
      });
      return;
    }
    if (upstreamMode === 'hold_open') {
      heldResponses.push(res);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
      res.write(Buffer.alloc(16 * 1024, 0x41));
      req.once('close', () => { if (!res.writableEnded) res.destroy(); });
      return;
    }
    if (upstreamMode === 'chunked_slow') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
      const chunk = Buffer.alloc(64 * 1024, 0x58); // 64 KiB
      let sent = 0;
      const sendMore = () => {
        if (res.destroyed || res.writableEnded) return;
        while (sent < 32) {
          sent += 1;
          const ok = res.write(chunk);
          if (!ok) {
            res.once('drain', sendMore);
            return;
          }
        }
        res.end();
      };
      sendMore();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true, path: req.url, hit: upstreamHits }));
  });
  await new Promise<void>((resolve) => upstreamServer!.listen(0, '127.0.0.1', resolve));
  const upPort = (upstreamServer.address() as AddressInfo).port;
  const upUrl = `http://p8-fixture.test:${upPort}`;

  const apiKey = `ag_live_${'b'.repeat(48)}`;
  const projId = '66f800000000000000000001';
  const cacheRev = crypto.randomBytes(16).toString('hex');
  (ProjectModel as any).findOne = () => ({
    select() { return this; },
    lean: async () => ({
      _id: projId,
      developerId: '66f800000000000000000099',
      projectName: 'P8 Resilience',
      apiKeyStatus: 'active',
      apiKeyVersion: 1,
      cacheRevision: cacheRev,
      targetUrl: upUrl,
      publicCacheRoutes: [{ path: '/public-item', ttlSec: 30, allowedQueryParams: [] }]
    })
  });

  // ---------------------------------------------------------------------------
  // B1: Slow follower DNS revalidation admission + rebound denial + zero leak
  // ---------------------------------------------------------------------------
  let dnsMode: 'allow' | 'delay_once' | 'deny_private' = 'allow';
  let releaseDelayedDns!: () => void;
  let delayedDnsEntered = false;
  let maxObservedAttempts = 0;

  const {
    createSsrfSafeHttpAgent,
    createSsrfSafeLookup
  } = await import('../utils/ssrf.js');
  const testDnsOptions = {
    resolver: async () => {
      if (dnsMode === 'deny_private') {
        return [{ address: '169.254.169.254', family: 4 as const }];
      }
      if (dnsMode === 'delay_once') {
        dnsMode = 'allow';
        delayedDnsEntered = true;
        await new Promise<void>((resolve) => { releaseDelayedDns = resolve; });
      }
      return [{ address: '127.0.0.1', family: 4 as const }];
    },
    isAllowedAddress: (addr: string, host: string) =>
      addr === '127.0.0.1' && (host === '127.0.0.1' || host === 'p8-fixture.test')
  };
  const testHttpAgent = createSsrfSafeHttpAgent({ lookup: createSsrfSafeLookup(testDnsOptions), keepAlive: false });

  const app = createApp({
    testValidateTarget: (url: string) => {
      const u = new URL(url);
      return { valid: true, canonicalUrl: url, protocol: u.protocol, hostname: u.hostname, port: Number(u.port || 80) };
    },
    testHttpAgent,
    testDnsOptions
  });
  gatewayServer = http.createServer(app);
  await new Promise<void>((resolve) => gatewayServer!.listen(0, '127.0.0.1', resolve));
  const gwPort = (gatewayServer.address() as AddressInfo).port;
  const gwBase = `http://127.0.0.1:${gwPort}`;

  resetCacheRuntimeForTest();
  upstreamHits = 0;
  upstreamMode = 'cache_slow';

  // Use node:http (not fetch) so Node doesn't inject sec-fetch-mode/accept-encoding headers
  // that evaluateCacheRequestEligibility rightly bypasses.
  const rawGet = (reqPath: string, signal?: AbortSignal): Promise<{ status: number; cacheStatus: string; body: string }> =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: gwPort, path: reqPath, method: 'GET', headers: { 'x-aegis-api-key': apiKey } }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({
          status: res.statusCode || 0,
          cacheStatus: String(res.headers['x-aegis-cache'] || ''),
          body: Buffer.concat(chunks).toString('utf8')
        }));
      });
      req.on('error', reject);
      if (signal) {
        signal.addEventListener('abort', () => req.destroy(new Error('aborted')), { once: true });
      }
      req.end();
    });

  const arrivedPromise = new Promise<void>((resolve) => { upstreamArrived = resolve; });
  const leaderP = rawGet('/public-item');
  await arrivedPromise;

  // Follower joins while leader is in flight; delay follower DNS AFTER leader completes
  const abortCtrl = new AbortController();
  const followerP = rawGet('/public-item');
  const abortedFollowerP = rawGet('/public-item', abortCtrl.signal).catch(() => null);

  await new Promise((r) => setTimeout(r, 30));
  const midCounters = getCacheRuntimeCounters();
  maxObservedAttempts = Math.max(maxObservedAttempts, midCounters.activeCacheAttempts);
  console.log('    B1 mid-flight counters:', JSON.stringify(midCounters));
  assert.ok(maxObservedAttempts >= 2, `Expected >=2 activeCacheAttempts while coalesced, got ${JSON.stringify(midCounters)}`);

  abortCtrl.abort();
  await abortedFollowerP;

  dnsMode = 'delay_once';
  releaseUpstream();
  const leaderRes = await leaderP;
  assert.equal(leaderRes.status, 200);

  // Wait explicitly for follower DNS delay entry if triggered
  if (delayedDnsEntered) {
    assert.ok(getCacheRuntimeCounters().activeCacheAttempts >= 1, 'Admission must remain held during slow follower DNS');
    releaseDelayedDns();
  }
  const followerRes = await followerP;
  assert.equal(followerRes.status, 200);
  assert.equal(upstreamHits, 1, `Coalesced leader + followers must trigger exactly 1 upstream hit (got ${upstreamHits})`);

  // Explicitly test DNS delay barrier on a fresh cache request (R61 B1 mandatory barrier)
  memStore.clear();
  delayedDnsEntered = false;
  dnsMode = 'delay_once';
  const delayBarrierP = rawGet('/public-item');
  for (let i = 0; i < 40 && !delayedDnsEntered; i++) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(delayedDnsEntered, true, 'Slow DNS delay barrier MUST be entered');
  assert.ok(getCacheRuntimeCounters().activeCacheAttempts >= 1, 'activeCacheAttempts must stay >=1 while DNS is delayed');
  releaseDelayedDns();
  // Also release the upstream response from the fresh miss
  await new Promise((r) => setTimeout(r, 30));
  if (releaseUpstream) releaseUpstream();
  const delayBarrierRes = await delayBarrierP;
  assert.equal(delayBarrierRes.status, 200);
  upstreamHits = 1; // reset for rebound check below

  // Rebound / denied DNS on warmed cache entry -> 503 and ZERO additional upstream hits
  dnsMode = 'deny_private';
  const reboundRes = await rawGet('/public-item');
  assert.equal(reboundRes.status, 503, `Rebound private DNS on warmed cache must return 503 (got ${reboundRes.status})`);
  assert.equal(upstreamHits, 1, 'Denied rebound DNS must not hit upstream fixture');
  dnsMode = 'allow';

  // Wait briefly for any pending async Redis write to settle
  for (let i = 0; i < 30; i++) {
    const c = getCacheRuntimeCounters();
    if (c.activeCacheAttempts === 0 && c.activeFlights === 0 && c.activeTotalWaiters === 0 && c.activePendingWrites === 0 && c.activeCaptureBytes === 0) break;
    await new Promise((r) => setTimeout(r, 20));
  }
  const endCacheCounters = getCacheRuntimeCounters();
  assert.equal(endCacheCounters.activeCacheAttempts, 0, `activeCacheAttempts leaked: ${JSON.stringify(endCacheCounters)}`);
  assert.equal(endCacheCounters.activeFlights, 0, `activeFlights leaked: ${JSON.stringify(endCacheCounters)}`);
  assert.equal(endCacheCounters.activeTotalWaiters, 0, `activeTotalWaiters leaked: ${JSON.stringify(endCacheCounters)}`);
  assert.equal(endCacheCounters.activePendingWrites, 0, `activePendingWrites leaked: ${JSON.stringify(endCacheCounters)}`);
  assert.equal(endCacheCounters.activeCaptureBytes, 0, `activeCaptureBytes leaked: ${JSON.stringify(endCacheCounters)}`);
  console.log(`  PASS B1: slow follower DNS, abort detach, rebound check, maxAttempts=${maxObservedAttempts}, hits=${upstreamHits}, zero residual counters`);

  // ---------------------------------------------------------------------------
  // B2: Slow downstream response consumption & premature client disconnect
  //     (POSITIVELY asserts observedInFlight >= 1 while downstream is paused!)
  // ---------------------------------------------------------------------------
  upstreamMode = 'hold_open';
  let maxGlobalInflightB2 = 0;
  await new Promise<void>((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port: gwPort }, () => {
      sock.write(`GET /stream-test HTTP/1.1\r\nHost: 127.0.0.1\r\nx-aegis-api-key: ${apiKey}\r\n\r\n`);
      // Pause reads immediately so downstream remains genuinely unsettled
      sock.pause();
      const poll = () => {
        const cur = getGlobalInFlightCount();
        maxGlobalInflightB2 = Math.max(maxGlobalInflightB2, cur);
        if (cur >= 1) {
          sock.destroy();
          resolve();
          return;
        }
        setTimeout(poll, 10);
      };
      setTimeout(poll, 15);
    });
    sock.on('error', reject);
  });
  assert.ok(maxGlobalInflightB2 >= 1, `B2 MUST positively observe >=1 in-flight permit while downstream is paused (got ${maxGlobalInflightB2})`);

  // Allow disconnect cleanup to settle and close any held upstream response
  while (heldResponses.length > 0) {
    const r = heldResponses.pop()!;
    if (!r.writableEnded) r.destroy();
  }
  for (let i = 0; i < 40 && getGlobalInFlightCount() > 0; i++) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(getGlobalInFlightCount(), 0, 'Global in-flight permits must return to 0 after downstream abort');

  // Verify fresh normal traffic succeeds afterward
  upstreamMode = 'ok';
  const postB2 = await fetch(`${gwBase}/after-stream`, { headers: { 'x-aegis-api-key': apiKey } });
  assert.equal(postB2.status, 200);
  console.log(`  PASS B2: slow downstream backpressure/abort (observedInFlight=${maxGlobalInflightB2}), permits->0, recovery=200`);

  // ---------------------------------------------------------------------------
  // B3: Mounted HTTP per-origin bulkhead saturation + unit half-open/retirement
  // ---------------------------------------------------------------------------
  upstreamMode = 'hold_open';
  const hitsBeforeB3Http = upstreamHits;
  const b3Ctrl1 = new AbortController();
  const b3Ctrl2 = new AbortController();
  const b3Req1 = fetch(`${gwBase}/b3-hold-1`, { headers: { 'x-aegis-api-key': apiKey }, signal: b3Ctrl1.signal }).catch(() => null);
  const b3Req2 = fetch(`${gwBase}/b3-hold-2`, { headers: { 'x-aegis-api-key': apiKey }, signal: b3Ctrl2.signal }).catch(() => null);
  for (let i = 0; i < 40 && getGlobalInFlightCount() < 2; i++) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(getGlobalInFlightCount(), 2, 'Two held HTTP requests must occupy per-origin cap=2');
  const b3Overflow = await fetch(`${gwBase}/b3-overflow`, { headers: { 'x-aegis-api-key': apiKey } });
  assert.equal(b3Overflow.status, 503, `3rd mounted HTTP request must return 503 when per-origin cap=2 (got ${b3Overflow.status})`);
  assert.equal(upstreamHits, hitsBeforeB3Http + 2, 'Rejected 3rd HTTP request must cause ZERO additional upstream hits');
  b3Ctrl1.abort();
  b3Ctrl2.abort();
  await Promise.all([b3Req1, b3Req2]);
  while (heldResponses.length > 0) {
    const r = heldResponses.pop()!;
    if (!r.writableEnded) r.destroy();
  }
  for (let i = 0; i < 40 && getGlobalInFlightCount() > 0; i++) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(getGlobalInFlightCount(), 0);
  upstreamMode = 'ok';
  const originA = 'https://origin-a.example.test';
  const originB = 'https://origin-b.example.test';
  const originC = 'https://origin-c.example.test';
  const originD = 'https://origin-d.example.test';

  const a1 = acquireBreakerPermit(originA);
  const a2 = acquireBreakerPermit(originA);
  const a3 = acquireBreakerPermit(originA);
  assert.equal(a1.allowed, true);
  assert.equal(a2.allowed, true);
  assert.equal(a3.allowed, false, 'Origin A 3rd request must hit per-origin cap=2');

  // Origin B still succeeds (global cap=3)
  const b1 = acquireBreakerPermit(originB);
  assert.equal(b1.allowed, true, 'Origin B must not be blocked by Origin A saturation');

  // Origin C hits global cap=3
  const c1 = acquireBreakerPermit(originC);
  assert.equal(c1.allowed, false, 'Origin C must hit global cap=3');
  assert.equal(getGlobalInFlightCount(), 3);

  releaseBreakerPermit(a1.ticket!);
  releaseBreakerPermit(a2.ticket!);
  releaseBreakerPermit(b1.ticket!);
  assert.equal(getGlobalInFlightCount(), 0);

  // Trip Origin A to OPEN (threshold=2)
  const staleGen = getOrCreateCircuitBreaker(originA).generation;
  recordUpstreamFailure(originA);
  recordUpstreamFailure(originA);
  assert.equal(getOrCreateCircuitBreaker(originA).state, 'OPEN');

  // Wait past cooldown (150ms) -> acquiring permit transitions OPEN -> HALF_OPEN and launches
  // exactly ONE synthetic probe (competing requests must NOT exceed the single half-open slot).
  await new Promise((r) => setTimeout(r, 180));
  const ho1 = acquireBreakerPermit(originA);
  const ho2 = acquireBreakerPermit(originA);
  assert.equal(getOrCreateCircuitBreaker(originA).state, 'HALF_OPEN', 'Breaker must transition to HALF_OPEN after cooldown');
  assert.equal(ho1.allowed, false, 'Competing request rejected while single synthetic probe occupies HALF_OPEN slot');
  assert.equal(ho2.allowed, false, 'Second competing request rejected while HALF_OPEN probe is active');

  // Stale generation completion must NOT corrupt the active HALF_OPEN generation
  recordUpstreamFailure(originA, staleGen);
  assert.equal(getOrCreateCircuitBreaker(originA).state, 'HALF_OPEN');

  // Record success on active generation -> closes breaker back to CLOSED
  const activeHoGen = getOrCreateCircuitBreaker(originA).generation;
  recordUpstreamSuccess(originA, activeHoGen);
  assert.equal(getOrCreateCircuitBreaker(originA).state, 'CLOSED');
  // Wait briefly for the synthetic probe's ENOTFOUND to settle cleanly under the obsolete generation
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(getGlobalInFlightCount(), 0);

  // Idle origin retirement: MAX_TRACKED_ORIGINS=3, ORIGIN_IDLE_RETENTION_MS=100
  await new Promise((r) => setTimeout(r, 130));
  getOrCreateCircuitBreaker(originD); // forces retirement of an idle tracked origin
  assert.ok(getAllCircuitBreakers().length <= 3, `Tracked origins must stay bounded <=3 (got ${getAllCircuitBreakers().length})`);
  console.log(`  PASS B3: mounted HTTP bulkhead (cap=2, overflow=503, 0 extra hits) + unit global=3, half-open probe, stale gen guard, idle retirement (tracked=${getAllCircuitBreakers().length}), permits=0`);

  // ---------------------------------------------------------------------------
  // B4 (R59): Keep-alive socket listener leak regression (zero warnings)
  // ---------------------------------------------------------------------------
  {
    const warnings: string[] = [];
    const onWarning = (w: Error) => {
      warnings.push(`${w.name}: ${w.message}`);
    };
    process.on('warning', onWarning);
    const keepAliveAgent = createSsrfSafeHttpAgent({
      keepAlive: true,
      maxSockets: 2,
      lookup: createSsrfSafeLookup(testDnsOptions)
    });
    const kaApp = createApp({
      testValidateTarget: (url: string) => {
        const u = new URL(url);
        return { valid: true, canonicalUrl: url, protocol: u.protocol, hostname: u.hostname, port: Number(u.port || 80) };
      },
      testHttpAgent: keepAliveAgent,
      testDnsOptions
    });
    const kaServer = http.createServer(kaApp);
    await new Promise<void>((resolve) => kaServer.listen(0, '127.0.0.1', resolve));
    const kaPort = (kaServer.address() as AddressInfo).port;
    try {
      for (let i = 0; i < 30; i++) {
        const res = await fetch(`http://127.0.0.1:${kaPort}/ka-test/${i}`, {
          headers: { 'x-aegis-api-key': apiKey }
        });
        assert.equal(res.status, 200, `Keep-alive request #${i} must return 200`);
        const body = await res.json() as { ok?: boolean };
        assert.equal(body.ok, true);
      }
      // Inspect reused sockets on the agent: connect listener count must NOT grow
      const socketGroups = Object.values((keepAliveAgent as any).freeSockets || {}) as net.Socket[][];
      let inspectedSockets = 0;
      for (const group of socketGroups) {
        for (const sock of group) {
          inspectedSockets += 1;
          const connectListeners = sock.listenerCount('connect');
          assert.ok(connectListeners <= 1, `connect listener leak detected on reused socket: count=${connectListeners}`);
        }
      }
      assert.ok(inspectedSockets >= 1, 'Expected at least 1 reused keep-alive socket in agent freeSockets');
      const maxListenerWarnings = warnings.filter((w) => w.includes('MaxListenersExceededWarning'));
      assert.equal(maxListenerWarnings.length, 0, `Unexpected MaxListenersExceededWarning: ${maxListenerWarnings.join('; ')}`);
      assert.equal(getGlobalInFlightCount(), 0);
      console.log(`  PASS B4 (R59): 30 sequential keep-alive requests, inspectedSockets=${inspectedSockets}, maxListenersWarnings=0, permits=0`);
    } finally {
      process.off('warning', onWarning);
      keepAliveAgent.destroy();
      await closeServer(kaServer).catch(() => {});
    }
  }

  console.log('\n🎉 Phase 8 Task B Resilience Stress Suite: PASSED (4/4)');
} catch (err) {
  console.error('❌ Phase 8 Task B Resilience Stress Suite FAILED:', err);
  process.exitCode = 1;
} finally {
  await closeServer(gatewayServer).catch(() => {});
  await closeServer(upstreamServer).catch(() => {});
  try { redisClientRef?.disconnect(false); } catch { /* ignore */ }
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedCwd, { recursive: true, force: true }); } catch { /* ignore */ }
}
