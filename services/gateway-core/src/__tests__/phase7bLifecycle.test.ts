import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

// Isolate working directory and synthetic configuration BEFORE importing app modules.
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p7b-unit-'));
process.chdir(isolatedCwd);

const syntheticJwt = `p7b_unit_jwt_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_SECRET = syntheticJwt;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.NODE_ENV = 'test';
process.env.REDIS_URL = 'redis://127.0.0.1:1';
process.env.REDIS_HOST = '127.0.0.1';
process.env.REDIS_PORT = '1';
process.env.MONGO_URI = 'mongodb://127.0.0.1:1/aegis_p7b_unused';
process.env.RABBITMQ_URL = 'amqp://127.0.0.1:1';

function closeServer(srv: http.Server | null): Promise<void> {
  if (!srv || !srv.listening) return Promise.resolve();
  return new Promise((resolve, reject) => srv.close((err) => (err ? reject(err) : resolve())));
}

let redisClientRef: any = null;
let server: http.Server | null = null;
let upstream: http.Server | null = null;

try {
  const { redisClient } = await import('../config/redis.js');
  redisClientRef = redisClient;
  redisClient.on('error', () => { /* expected when disconnected in isolated test */ });
  redisClient.disconnect(false);

  const { validateRuntimeConfig } = await import('../config/env.js');
  const { createApp, createGatewayLifecycle, createGracefulShutdown } = await import('../index.js');
  const { latencyTracker } = await import('../utils/latencyTracker.js');

  console.log('🧪 Starting Phase 7B Gateway Lifecycle Tests...\n');

  // 1. Production config validation rejects missing/malformed/unsupported values without leaking secrets
  const validProdEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'production',
    PORT: '8080',
    JWT_SECRET: syntheticJwt,
    MONGO_URI: 'mongodb://user:supersecret@mongo-svc:27017/aegis',
    REDIS_URL: 'redis://:redispass@redis-svc:6379',
    RABBITMQ_URL: 'amqp://rmquser:rmqpass@rmq-svc:5672'
  };
  const parsedCfg = validateRuntimeConfig(validProdEnv);
  assert.equal(parsedCfg.isProduction, true);
  assert.equal(parsedCfg.port, 8080);

  for (const badKey of ['MONGO_URI', 'REDIS_URL', 'RABBITMQ_URL'] as const) {
    assert.throws(
      () => validateRuntimeConfig({ ...validProdEnv, [badKey]: '' }),
      new RegExp(`${badKey}`)
    );
    assert.throws(
      () => {
        try {
          validateRuntimeConfig({ ...validProdEnv, [badKey]: 'http://user:leak_me_secret@bad-host:1234' });
        } catch (err: any) {
          assert.equal(String(err.message).includes('leak_me_secret'), false, 'Error must never leak credentials');
          throw err;
        }
      },
      new RegExp(`${badKey}`)
    );
  }
  assert.throws(() => validateRuntimeConfig({ ...validProdEnv, PORT: '99999' }), /PORT/);
  assert.throws(() => validateRuntimeConfig({ ...validProdEnv, STARTUP_TIMEOUT_MS: '10' }), /STARTUP_TIMEOUT_MS/);
  assert.throws(() => validateRuntimeConfig({ ...validProdEnv, SHUTDOWN_TIMEOUT_MS: '10' }), /SHUTDOWN_TIMEOUT_MS/);
  console.log('  ✅ 1. Production config validation rejects missing/invalid/unsupported values safely');

  // 2. /livez vs /readyz during init, dependency outage, recovery, and path/method boundaries
  let mongoOk = true;
  let redisOk = true;
  let rabbitOk = true;
  let upstreamHits = 0;

  upstream = http.createServer((_req, res) => {
    upstreamHits += 1;
    res.writeHead(200);
    res.end('ok');
  });
  await new Promise<void>((resolve) => upstream!.listen(0, '127.0.0.1', resolve));

  const lifecycle = createGatewayLifecycle({
    initiallyInitialized: false,
    cacheTtlMs: 10,
    probes: {
      checkMongo: async () => mongoOk,
      checkRedis: async () => redisOk,
      checkRabbit: () => rabbitOk
    }
  });

  latencyTracker.reset();
  const app = createApp({ lifecycle });
  server = http.createServer(app);
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  // During initialization: /livez=200, /readyz=503, regular route=503
  const liveInit = await fetch(`${baseUrl}/livez`);
  assert.equal(liveInit.status, 200);
  assert.equal(liveInit.headers.get('cache-control'), 'no-store');

  const readyInit = await fetch(`${baseUrl}/readyz`);
  assert.equal(readyInit.status, 503);
  assert.equal(readyInit.headers.get('cache-control'), 'no-store');

  const regInit = await fetch(`${baseUrl}/some-tenant-route`);
  assert.equal(regInit.status, 503);
  assert.equal(regInit.headers.get('cache-control'), 'no-store');

  // Mark initialized -> all healthy -> /readyz=200
  lifecycle.markInitialized();
  const readyOk = await fetch(`${baseUrl}/readyz`);
  assert.equal(readyOk.status, 200);
  const readyJson = await readyOk.json();
  assert.deepEqual(readyJson, {
    status: 'ready',
    checks: { mongo: 'ok', redis: 'ok', rabbitmq: 'ok' }
  });

  // Each dependency outage flips /readyz to 503, and recovery restores 200
  for (const dep of ['mongo', 'redis', 'rabbitmq'] as const) {
    await new Promise((r) => setTimeout(r, 20));
    if (dep === 'mongo') mongoOk = false;
    if (dep === 'redis') redisOk = false;
    if (dep === 'rabbitmq') rabbitOk = false;

    const downRes = await fetch(`${baseUrl}/readyz`);
    assert.equal(downRes.status, 503, `${dep} outage must return 503`);

    if (dep === 'mongo') mongoOk = true;
    if (dep === 'redis') redisOk = true;
    if (dep === 'rabbitmq') rabbitOk = true;

    await new Promise((r) => setTimeout(r, 20));
    const upRes = await fetch(`${baseUrl}/readyz`);
    assert.equal(upRes.status, 200, `${dep} recovery must restore 200`);
  }

  // Unsupported method & subpath variations never fall through to upstreams (including OPTIONS /livez -> 405)
  const postLive = await fetch(`${baseUrl}/livez`, { method: 'POST' });
  assert.equal(postLive.status, 405);
  const optionsLive = await fetch(`${baseUrl}/livez`, {
    method: 'OPTIONS',
    headers: { Origin: 'http://localhost:5173', 'Access-Control-Request-Method': 'GET' }
  });
  assert.equal(optionsLive.status, 405, 'CORS preflight must not bypass OPTIONS /livez -> 405');
  const subReady = await fetch(`${baseUrl}/readyz/details`);
  assert.equal(subReady.status, 404);

  // R49: Health requests with unexpected/oversized bodies are rejected without reading unbounded data
  const bodyLiveStatus = await new Promise<number>((resolve, reject) => {
    const req = http.request(`${baseUrl}/livez`, {
      method: 'GET',
      headers: { 'Content-Length': '128' },
      timeout: 3_000
    }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode || 0));
    });
    req.on('timeout', () => { req.destroy(new Error('timeout')); });
    req.on('error', reject);
    req.end(Buffer.alloc(128, 0x61));
  });
  assert.equal(bodyLiveStatus, 413, 'Unexpected Content-Length > 0 on health check must return 413');
  const chunkedHealthStatus = await new Promise<number>((resolve, reject) => {
    const req = http.request(`${baseUrl}/readyz`, {
      method: 'GET',
      headers: { 'Transfer-Encoding': 'chunked' },
      timeout: 3_000
    }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode || 0));
    });
    req.on('timeout', () => { req.destroy(new Error('timeout')); });
    req.on('error', reject);
    req.end();
  });
  assert.equal(chunkedHealthStatus, 400, 'Transfer-Encoding on health check must return 400');

  assert.equal(upstreamHits, 0, 'Health checks must never reach upstream fixtures');
  assert.equal(latencyTracker.getQuantiles().sampleCount, 0, 'Health checks must never increment latency samples');
  console.log('  ✅ 2. /livez, /readyz init/outage/recovery, OPTIONS 405, framing checks, and reserved boundaries verified');

  // 2b. R49: Single-flight underlying probe cap against stalled dependency
  let mongoProbeCalls = 0;
  let releaseMongoProbe!: (v: boolean) => void;
  const stalledLifecycle = createGatewayLifecycle({
    initiallyInitialized: true,
    cacheTtlMs: 1,
    probeTimeoutMs: 40,
    probes: {
      checkMongo: () => {
        mongoProbeCalls += 1;
        return new Promise<boolean>((resolve) => { releaseMongoProbe = resolve; });
      },
      checkRedis: async () => true,
      checkRabbit: () => true
    }
  });
  const r1 = await stalledLifecycle.getReadiness();
  const r2 = await stalledLifecycle.getReadiness();
  const r3 = await stalledLifecycle.getReadiness();
  assert.equal(r1.ready, false);
  assert.equal(r2.ready, false);
  assert.equal(r3.ready, false);
  assert.equal(mongoProbeCalls, 1, 'Timed-out dependency probe must not pile up concurrent probes');
  releaseMongoProbe(true);
  console.log('  ✅ 2b. R49 single-flight readiness probe cap verified (1 probe across 3 timed-out calls)');

  // R49: Raw socket sends oversized Content-Length WITHOUT supplying body bytes -> 413 + socket closes cleanly
  const port = (server.address() as AddressInfo).port;
  const rawSocketResult = await new Promise<{ head: string; closed: boolean }>((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      sock.write('GET /livez HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9999\r\nConnection: keep-alive\r\n\r\n');
    });
    let data = '';
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('Raw socket health rejection timed out'));
    }, 3_000);
    sock.on('data', (chunk) => { data += chunk.toString('utf8'); });
    sock.on('close', () => {
      clearTimeout(timer);
      resolve({ head: data, closed: true });
    });
    sock.on('error', (err) => {
      clearTimeout(timer);
      if (data.length > 0) resolve({ head: data, closed: true });
      else reject(err);
    });
  });
  assert.ok(rawSocketResult.head.startsWith('HTTP/1.1 413'), `Expected HTTP/1.1 413, got: ${rawSocketResult.head.slice(0, 40)}`);
  assert.equal(rawSocketResult.closed, true, 'Rejected health socket must close cleanly');
  console.log('  ✅ 2c. R49 raw socket oversized Content-Length without body returns 413 and closes cleanly');

  // 3. Idempotent graceful shutdown ordering & single-promise behavior
  const callOrder: string[] = [];
  const shutdown = createGracefulShutdown(server, lifecycle, 2_000, {
    shutdownQueueFn: async () => { callOrder.push('queue'); },
    destroyAgentsFn: () => { callOrder.push('agents'); },
    disconnectRedisFn: async () => { callOrder.push('redis'); },
    disconnectMongoFn: async () => { callOrder.push('mongo'); }
  });

  const p1 = shutdown();
  const p2 = shutdown();
  assert.strictEqual(p1, p2, 'Repeated shutdown calls must return the same idempotent promise');
  assert.equal(lifecycle.isShuttingDown(), true, 'Readiness must become unavailable immediately');
  const resShutdown = await p1;
  assert.equal(resShutdown.ok, true);
  assert.deepEqual(callOrder, ['queue', 'agents', 'redis', 'mongo']);
  console.log('  ✅ 3. Idempotent graceful shutdown ordering (queue -> agents -> redis -> mongo) verified');

  // 4. R48: Shared absolute shutdown deadline bounds stalled cleanup hooks
  const stalledSrv = http.createServer((_req, res) => { res.writeHead(200); res.end('ok'); });
  const stalledLc = createGatewayLifecycle({ initiallyInitialized: true });
  const stalledShutdown = createGracefulShutdown(stalledSrv, stalledLc, 300, {
    shutdownQueueFn: () => new Promise<void>(() => { /* never resolves */ }),
    destroyAgentsFn: () => {},
    disconnectRedisFn: () => new Promise<void>(() => { /* never resolves */ }),
    disconnectMongoFn: () => new Promise<void>(() => { /* never resolves */ })
  });
  const t0 = Date.now();
  const stalledRes = await stalledShutdown();
  const elapsed = Date.now() - t0;
  assert.equal(stalledRes.ok, false);
  assert.ok(stalledRes.errors.length >= 1);
  assert.ok(elapsed < 1_000, `Shared shutdown deadline must not allocate extra wait time (took ${elapsed}ms)`);
  console.log(`  ✅ 4. R48 shared absolute shutdown deadline verified (${elapsed}ms, errors=${stalledRes.errors.join(',')})`);

  // 5. Task A: Startup interruption before initialization completes never transitions to accepting
  {
    const { startServer } = await import('../index.js');
    const prevPort = process.env.PORT;
    process.env.PORT = String(20000 + Math.floor(Math.random() * 20000));
    const intLc = createGatewayLifecycle({ initiallyInitialized: false });
    let capturedShutdown: (() => Promise<{ ok: boolean; errors: string[] }>) | null = null;
    try {
      await assert.rejects(
        () => startServer({
          lifecycle: intLc,
          onShutdownReady: (fn) => {
            capturedShutdown = fn;
            intLc.markShuttingDown();
          }
        }),
        /shutdown initiated/i
      );
      assert.ok(capturedShutdown, 'Shutdown controller must be exposed before dependency init');
      assert.equal(intLc.isInitialized(), false, 'Interrupted startup must never become initialized');
      assert.equal(intLc.isShuttingDown(), true);
      console.log('  ✅ 5. Task A startup interruption closes cleanly and never transitions to accepting');
    } finally {
      if (prevPort === undefined) delete process.env.PORT;
      else process.env.PORT = prevPort;
    }
  }

  console.log('\n🎉 Phase 7B Gateway Lifecycle Tests: 7 passed, 0 failed');
} finally {
  const errors: string[] = [];
  for (const [label, srv] of [['server', server], ['upstream', upstream]] as const) {
    try { await closeServer(srv); } catch (e: any) { errors.push(`${label}: ${e?.message || e}`); }
  }
  try { redisClientRef?.disconnect(false); } catch (e: any) { errors.push(`redis: ${e?.message || e}`); }
  try { process.chdir(originalCwd); } catch (e: any) { errors.push(`chdir: ${e?.message || e}`); }
  try { fs.rmSync(isolatedCwd, { recursive: true, force: true }); } catch (e: any) { errors.push(`rmSync: ${e?.message || e}`); }
  if (errors.length > 0) {
    console.error('❌ Phase 7B cleanup errors:', errors.join('; '));
    process.exitCode = 1;
  }
}
