/**
 * Phase 8 Task E — Reproducible Local Load & Resource Benchmark Harness.
 * Uses Node.js built-ins only against isolated local HTTP fixture + gateway process.
 * Usage: node scripts/benchmark-phase8.mjs
 *
 * Scenarios:
 *   1. direct_fixture: baseline latency direct to local fixture
 *   2. gateway_uncached: gateway proxy without caching (no-cache)
 *   3. gateway_cached_warm: warm Redis-stub cache HIT path
 *   4. gateway_cold_coalesce: concurrent cold misses hitting single-flight coalescing
 *   5. gateway_mixed_overload: multi-tenant mix + 429 rate limit rejections
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const repoRoot = path.resolve(path.dirname(__filename), '..');
const gwDir = path.join(repoRoot, 'services', 'gateway-core');
const require = createRequire(import.meta.url);

// Change into isolated empty dir before importing gateway modules
const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p8-bench-'));
process.chdir(isolatedDir);
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = crypto.randomBytes(32).toString('hex');
process.env.MONGO_URI = 'mongodb://127.0.0.1:1/unused_bench';
process.env.REDIS_URL = 'redis://127.0.0.1:1';
process.env.RABBITMQ_URL = 'amqp://unused:unused@127.0.0.1:1';
process.env.PREAUTH_DATA_RATE_LIMIT = '100000';
process.env.DATA_PLANE_RATE_LIMIT = '100000';

const { createApp } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'index.js').replace(/\\/g, '/')}`).href);
const { ProjectModel } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'models', 'project.js').replace(/\\/g, '/')}`).href);
const { redisClient } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'config', 'redis.js').replace(/\\/g, '/')}`).href);
const { generateApiKey } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'utils', 'apiKeys.js').replace(/\\/g, '/')}`).href);
const { getCacheRuntimeCounters } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'middleware', 'responseCache.js').replace(/\\/g, '/')}`).href);
const { createSsrfSafeHttpAgent, createSsrfSafeLookup } = await import(new URL(`file:///${path.join(gwDir, 'dist', 'utils', 'ssrf.js').replace(/\\/g, '/')}`).href);

// Stub Redis in-memory (no external connection)
const memStore = new Map();
const rlCounts = new Map();
Object.defineProperty(redisClient, 'status', { value: 'ready', configurable: true });
redisClient.get = async (k) => memStore.get(k) ?? null;
redisClient.set = async (k, v) => { memStore.set(k, v); return 'OK'; };
redisClient.setex = async (k, _ttl, v) => { memStore.set(k, v); return 'OK'; };
redisClient.del = async (k) => (memStore.delete(k) ? 1 : 0);
redisClient.exists = async () => 0;
redisClient.rateLimitIncr = async (key, _windowSec, limit) => {
  const next = (rlCounts.get(key) ?? 0) + 1;
  rlCounts.set(key, next);
  const cap = key.includes('507f1f77bcf86cd799439021') ? 5 : Number(limit || 100000);
  return [next <= cap ? 1 : 0, next, 60];
};
redisClient.eval = async () => [1, 60];

let upstreamHits = 0;
let slowColdMs = 0;
const upstreamServer = http.createServer((req, res) => {
  upstreamHits += 1;
  const finish = () => {
    const isCacheable = (req.url || '').includes('/cache');
    res.writeHead(200, {
      'Content-Type': 'application/json',
      ...(isCacheable ? { 'Cache-Control': 'public, max-age=60' } : { 'Cache-Control': 'no-store' })
    });
    res.end(JSON.stringify({ ok: true, hit: upstreamHits }));
  };
  if (slowColdMs > 0) setTimeout(finish, slowColdMs);
  else finish();
});
await new Promise((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
const upstreamPort = upstreamServer.address().port;

const keyA = generateApiKey();
const keyLimited = generateApiKey();
const projects = new Map([
  [keyA.keyHash, {
    _id: '507f1f77bcf86cd799439011',
    projectName: 'Bench Tenant A',
    developerId: '507f1f77bcf86cd799439012',
    apiKeyHash: keyA.keyHash,
    apiKeyPrefix: keyA.keyPrefix,
    apiKeyLast4: keyA.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://p8-bench.test:${upstreamPort}`,
    rateLimitPerMin: 100_000,
    cacheEnabled: true,
    cacheTtlSeconds: 60,
    cacheRevision: crypto.randomBytes(16).toString('hex'),
    publicCacheRoutes: [
      { path: '/cache/item', ttlSec: 60, allowedQueryParams: ['v'] },
      { path: '/cache/cold', ttlSec: 60, allowedQueryParams: [] }
    ]
  }],
  [keyLimited.keyHash, {
    _id: '507f1f77bcf86cd799439021',
    projectName: 'Bench Tenant Limited',
    developerId: '507f1f77bcf86cd799439022',
    apiKeyHash: keyLimited.keyHash,
    apiKeyPrefix: keyLimited.keyPrefix,
    apiKeyLast4: keyLimited.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://p8-bench.test:${upstreamPort}`,
    rateLimitPerMin: 5,
    cacheEnabled: false
  }]
]);

ProjectModel.findOne = (query) => {
  const hash = query?.apiKeyHash;
  const doc = hash ? projects.get(hash) ?? null : null;
  return {
    select: () => ({ lean: () => ({ maxTimeMS: () => Promise.resolve(doc), then: (r, j) => Promise.resolve(doc).then(r, j) }) }),
    lean: () => ({ maxTimeMS: () => Promise.resolve(doc), then: (r, j) => Promise.resolve(doc).then(r, j) }),
    maxTimeMS: () => Promise.resolve(doc),
    then: (r, j) => Promise.resolve(doc).then(r, j)
  };
};

const testDnsOptions = {
  resolver: async () => [{ address: '127.0.0.1', family: 4 }],
  isAllowedAddress: (addr, host) => addr === '127.0.0.1' && (host === '127.0.0.1' || host === 'p8-bench.test')
};
const app = createApp({
  testValidateTarget: (url) => {
    const u = new URL(url);
    return { valid: true, canonicalUrl: url, protocol: u.protocol, hostname: u.hostname, port: Number(u.port || 80) };
  },
  testHttpAgent: createSsrfSafeHttpAgent({
    keepAlive: true,
    maxSockets: 128,
    lookup: createSsrfSafeLookup(testDnsOptions)
  }),
  testDnsOptions
});
const gatewayServer = http.createServer(app);
await new Promise((resolve) => gatewayServer.listen(0, '127.0.0.1', resolve));
const gwPort = gatewayServer.address().port;

function rawRequest(port, reqPath, headers = {}) {
  return new Promise((resolve) => {
    const start = performance.now();
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: reqPath,
      method: 'GET',
      headers,
      agent: false,
      timeout: 5_000
    }, (res) => {
      res.resume();
      res.on('end', () => {
        resolve({
          status: res.statusCode ?? 0,
          ms: performance.now() - start,
          cache: res.headers['x-aegis-cache'] ?? ''
        });
      });
    });
    req.on('timeout', () => { req.destroy(new Error('timeout')); });
    req.on('error', () => resolve({ status: 0, ms: performance.now() - start, cache: '' }));
    req.end();
  });
}

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

async function runScenario(name, concurrency, totalReqs, fn) {
  upstreamHits = 0;
  const statusCounts = {};
  const cacheCounts = {};
  const latencies = [];
  const t0 = performance.now();
  let issued = 0;

  async function worker() {
    while (true) {
      const i = issued++;
      if (i >= totalReqs) return;
      const r = await fn(i);
      latencies.push(r.ms);
      statusCounts[r.status] = (statusCounts[r.status] ?? 0) + 1;
      if (r.cache) cacheCounts[r.cache] = (cacheCounts[r.cache] ?? 0) + 1;
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const elapsedSec = (performance.now() - t0) / 1000;
  latencies.sort((a, b) => a - b);
  const mem = process.memoryUsage();
  const successCount = statusCounts[200] ?? 0;
  return {
    name,
    concurrency,
    totalReqs,
    elapsedSec: Number(elapsedSec.toFixed(3)),
    attemptedRps: Number((totalReqs / elapsedSec).toFixed(1)),
    successRps: Number((successCount / elapsedSec).toFixed(1)),
    p50Ms: pct(latencies, 50),
    p95Ms: pct(latencies, 95),
    p99Ms: pct(latencies, 99),
    upstreamHits,
    statusCounts,
    cacheCounts,
    sampledHeapUsedMB: Number((mem.heapUsed / 1024 / 1024).toFixed(1)),
    sampledRssMB: Number((mem.rss / 1024 / 1024).toFixed(1)),
    cacheCounters: getCacheRuntimeCounters()
  };
}

const warnings = [];
process.on('warning', (w) => warnings.push(`${w.name}: ${w.message}`));

try {
  // Warm up JIT & prime cache
  await rawRequest(gwPort, '/uncached', { 'X-Aegis-Api-Key': keyA.rawKey });
  const prime = await rawRequest(gwPort, '/cache/item?v=1', { 'X-Aegis-Api-Key': keyA.rawKey });
  const warmCheck = await rawRequest(gwPort, '/cache/item?v=1', { 'X-Aegis-Api-Key': keyA.rawKey });
  if (prime.status !== 200 || warmCheck.status !== 200 || warmCheck.cache !== 'HIT') {
    throw new Error(`Cache priming failed: prime=${JSON.stringify(prime)} warm=${JSON.stringify(warmCheck)}`);
  }

  const results = [];
  for (let rep = 1; rep <= 3; rep++) {
    for (const c of [1, 10, 50]) {
      const rDirect = await runScenario(`direct_fixture_c${c}_r${rep}`, c, 200, () => rawRequest(upstreamPort, '/uncached'));
      const rUncached = await runScenario(`gateway_uncached_c${c}_r${rep}`, c, 200, () => rawRequest(gwPort, '/uncached', { 'X-Aegis-Api-Key': keyA.rawKey }));
      const rCached = await runScenario(`gateway_cached_warm_c${c}_r${rep}`, c, 200, () => rawRequest(gwPort, '/cache/item?v=1', { 'X-Aegis-Api-Key': keyA.rawKey }));

      if (rDirect.statusCounts[200] !== 200) throw new Error(`${rDirect.name} failed status assertion`);
      if (rUncached.statusCounts[200] !== 200 || rUncached.upstreamHits !== 200) throw new Error(`${rUncached.name} failed assertion`);
      if (rCached.statusCounts[200] !== 200 || rCached.cacheCounts.HIT !== 200 || rCached.upstreamHits !== 0) throw new Error(`${rCached.name} failed HIT assertion`);

      results.push(rDirect, rUncached, rCached);
    }
  }

  // Concurrent cold miss coalescing (20 simultaneous misses to same key)
  memStore.clear();
  slowColdMs = 80;
  const rCoalesce = await runScenario('gateway_cold_coalesce_c20', 20, 20, () => rawRequest(gwPort, '/cache/cold', { 'X-Aegis-Api-Key': keyA.rawKey }));
  slowColdMs = 0;
  if (rCoalesce.statusCounts[200] !== 20 || rCoalesce.upstreamHits !== 1 || rCoalesce.cacheCounts.MISS !== 1 || rCoalesce.cacheCounts.HIT !== 19) {
    throw new Error(`Cold coalescing invariant failed: ${JSON.stringify(rCoalesce)}`);
  }
  results.push(rCoalesce);

  // Mixed multi-tenant + 429 overload (tenant limited to 5 reqs)
  rlCounts.clear();
  const rMixed = await runScenario('gateway_mixed_overload_c20', 20, 100, (i) => {
    const key = i % 2 === 0 ? keyA.rawKey : keyLimited.rawKey;
    return rawRequest(gwPort, '/uncached', { 'X-Aegis-Api-Key': key });
  });
  if (rMixed.statusCounts[200] !== 55 || rMixed.statusCounts[429] !== 45) {
    throw new Error(`Mixed overload invariant failed: ${JSON.stringify(rMixed.statusCounts)}`);
  }
  results.push(rMixed);

  const maxListenerWarnings = warnings.filter((w) => w.includes('MaxListenersExceededWarning'));
  if (maxListenerWarnings.length > 0) {
    throw new Error(`Detected MaxListenersExceededWarning: ${maxListenerWarnings.join('; ')}`);
  }
  for (const r of results) {
    const c = r.cacheCounters;
    if (c.activeCacheAttempts !== 0 || c.activeFlights !== 0 || c.activeTotalWaiters !== 0 || c.activeCaptureBytes !== 0 || c.activePendingWrites !== 0) {
      throw new Error(`Residual cache counters in ${r.name}: ${JSON.stringify(c)}`);
    }
  }

  console.log(JSON.stringify({
    mode: 'local_stubbed_redis_and_db_baseline',
    node: process.version,
    platform: process.platform,
    cpus: os.cpus().length,
    repetitions: 3,
    coldUpstreamDelayMs: 80,
    maxListenerWarnings: maxListenerWarnings.length,
    measuredAt: new Date().toISOString(),
    results
  }, null, 2));
} finally {
  gatewayServer.closeAllConnections?.();
  upstreamServer.closeAllConnections?.();
  await new Promise((r) => gatewayServer.close(() => r()));
  await new Promise((r) => upstreamServer.close(() => r()));
  try { redisClient.disconnect(false); } catch { /* ignore */ }
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
