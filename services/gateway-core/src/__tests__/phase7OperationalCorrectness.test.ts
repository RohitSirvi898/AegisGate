import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

// Isolate working directory and synthetic configuration BEFORE importing any app modules
// so dotenv never reads repository .env files and nothing can reach real Redis/Mongo/RabbitMQ.
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p7-unit-'));
process.chdir(isolatedCwd);

process.env.JWT_SECRET = `p7_unit_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.NODE_ENV = 'test';
process.env.REDIS_URL = 'redis://127.0.0.1:1';
process.env.REDIS_HOST = '127.0.0.1';
process.env.REDIS_PORT = '1';
process.env.MONGO_URI = 'mongodb://127.0.0.1:1/aegis_p7_unit_unused';
process.env.RABBITMQ_URL = 'amqp://127.0.0.1:1';

function closeServer(srv: http.Server | null): Promise<void> {
  if (!srv || !srv.listening) return Promise.resolve();
  return new Promise((resolve, reject) => {
    srv.close((err) => (err ? reject(err) : resolve()));
  });
}

let redisClientRef: any = null;
let upstreamServer: http.Server | null = null;
let gatewayServer: http.Server | null = null;

try {
  const { redisClient } = await import('../config/redis.js');
  redisClientRef = redisClient;
  // Prevent background reconnect attempts to port 1 during pure unit/mounted tests.
  redisClient.on('error', () => { /* expected when disconnected in isolated test */ });
  redisClient.disconnect(false);

  const { createApp } = await import('../index.js');
  const { getJailedIpsStrict } = await import('../middleware/ipJail.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { ProjectModel: Project, toPublicProjectDto } = await import('../models/project.js');
  const { ThreatLogModel: ThreatLog } = await import('../models/threatLog.js');
  const { UserModel } = await import('../models/User.js');
  const { latencyTracker } = await import('../utils/latencyTracker.js');

  console.log('🧪 Starting Phase 7A Operational Correctness Tests...\n');

  // 1. LatencyTracker rejects non-finite / negative values and reports exact quantiles
  latencyTracker.reset();
  assert.deepEqual(latencyTracker.getQuantiles(), { p50: 0, p95: 0, p99: 0, sampleCount: 0 });
  latencyTracker.record(Number.NaN);
  latencyTracker.record(Number.POSITIVE_INFINITY);
  latencyTracker.record(Number.NEGATIVE_INFINITY);
  latencyTracker.record(-5);
  assert.equal(latencyTracker.getQuantiles().sampleCount, 0, 'Non-finite and negative durations must be ignored');
  latencyTracker.record(10);
  latencyTracker.record(20);
  latencyTracker.record(30);
  const q = latencyTracker.getQuantiles();
  assert.equal(q.sampleCount, 3);
  assert.equal(q.p50, 20);
  latencyTracker.reset();
  console.log('  ✅ 1. LatencyTracker rejects non-finite/negative values and tracks valid samples');

  // 2. toPublicProjectDto exposes effectiveSecurity regardless of legacy dryRun/enableLLMAudit flags
  const legacyDto = toPublicProjectDto({
    _id: '507f1f77bcf86cd799439011',
    projectName: 'Legacy Project',
    dryRun: true,
    enableLLMAudit: false,
    apiKeyPrefix: 'ag_live_1234',
    apiKeyLast4: 'abcd',
    apiKeyStatus: 'active',
    apiKeyVersion: 1
  });
  assert.equal(legacyDto.dryRun, true, 'Legacy dryRun preserved for backward compatibility');
  assert.equal(legacyDto.enableLLMAudit, false, 'Legacy enableLLMAudit preserved for backward compatibility');
  assert.deepEqual(legacyDto.effectiveSecurity, {
    mode: 'enforcing_coarse_tripwire',
    signatureTripwireEnabled: true,
    dryRunSupported: false,
    llmAuditEnabled: false
  });
  console.log('  ✅ 2. Project DTO exposes effectiveSecurity independent of deprecated flags');

  // 3. getJailedIpsStrict uses bounded Redis pipeline, excludes expired/missing, retains persistent (-1)
  const origScan = redisClient.scan;
  const origPipeline = redisClient.pipeline;
  try {
    (redisClient as any).scan = async () => ['0', ['jail:198.51.100.1', 'jail:198.51.100.2', 'jail:198.51.100.3', 'jail:198.51.100.4']];
    let pipelineCalled = false;
    (redisClient as any).pipeline = () => {
      pipelineCalled = true;
      const cmds: string[] = [];
      return {
        ttl(k: string) {
          cmds.push(k);
          return this;
        },
        async exec() {
          return [
            [null, 120],
            [null, -2], // missing
            [null, 0],  // near-zero
            [null, -1]  // active persistent ban
          ];
        }
      };
    };

    const page = await getJailedIpsStrict();
    assert.equal(pipelineCalled, true, 'getJailedIpsStrict must use Redis pipeline');
    assert.deepEqual(page.items, [
      { ip: '198.51.100.1', ttl: 120 },
      { ip: '198.51.100.3', ttl: 0 },
      { ip: '198.51.100.4', ttl: -1 }
    ], 'Only missing (-2) keys must be excluded; near-zero (0) and persistent (-1) retained');
    assert.equal(page.truncated, false);
    console.log('  ✅ 3. Pipelined jail listing excludes only -2 and retains near-zero (0) & persistent (-1) keys');

    // R47: null / incomplete / per-command / fractional / non-numeric / out-of-range TTL responses must reject
    (redisClient as any).pipeline = () => ({ ttl() { return this; }, async exec() { return null; } });
    await assert.rejects(() => getJailedIpsStrict(), /Incomplete or invalid Redis pipeline/);

    (redisClient as any).pipeline = () => ({ ttl() { return this; }, async exec() { return [[null, 10]]; } });
    await assert.rejects(() => getJailedIpsStrict(), /Incomplete or invalid Redis pipeline/);

    (redisClient as any).pipeline = () => ({
      ttl() { return this; },
      async exec() {
        return [[new Error('WRONGTYPE'), null], [null, 10], [null, 10], [null, 10]];
      }
    });
    await assert.rejects(() => getJailedIpsStrict(), /WRONGTYPE/);

    (redisClient as any).pipeline = () => ({
      ttl() { return this; },
      async exec() {
        return [[null, '120'], [null, 10], [null, 10], [null, 10]];
      }
    });
    await assert.rejects(() => getJailedIpsStrict(), /Invalid or out-of-range integer TTL/);

    (redisClient as any).pipeline = () => ({
      ttl() { return this; },
      async exec() {
        return [[null, 12.5], [null, 10], [null, 10], [null, 10]];
      }
    });
    await assert.rejects(() => getJailedIpsStrict(), /Invalid or out-of-range integer TTL/);

    (redisClient as any).pipeline = () => ({
      ttl() { return this; },
      async exec() {
        return [[null, -3], [null, 10], [null, 10], [null, 10]];
      }
    });
    await assert.rejects(() => getJailedIpsStrict(), /Invalid or out-of-range integer TTL/);
    console.log('  ✅ 3b. Null, incomplete, per-command error, string, fractional, and out-of-range TTLs reject cleanly');
  } finally {
    (redisClient as any).scan = origScan;
    (redisClient as any).pipeline = origPipeline;
  }

  // 4. getJailedIpsStrict propagates Redis failure (never pretends jail is empty)
  const origScanErr = redisClient.scan;
  try {
    (redisClient as any).scan = async () => {
      throw new Error('Redis unavailable');
    };
    await assert.rejects(() => getJailedIpsStrict(), /Redis unavailable/);
    console.log('  ✅ 4. Jail listing propagates Redis failure instead of returning empty');
  } finally {
    (redisClient as any).scan = origScanErr;
  }

  // 5. getJailedIpsStrict splits >100 keys into bounded pipeline batches (100 + 20)
  {
    const origScan5 = redisClient.scan;
    const origPipe5 = redisClient.pipeline;
    const keys = Array.from({ length: 120 }, (_, i) => `jail:198.51.100.${i + 1}`);
    const batchSizes: number[] = [];
    try {
      (redisClient as any).scan = async () => ['0', keys];
      (redisClient as any).pipeline = () => {
        const queued: string[] = [];
        return {
          ttl(k: string) {
            queued.push(k);
            return this;
          },
          async exec() {
            batchSizes.push(queued.length);
            return queued.map((_, idx) => [null, idx === 0 ? -2 : idx === 1 ? -1 : 60]);
          }
        };
      };
      const res = await getJailedIpsStrict();
      assert.deepEqual(batchSizes, [100, 20], 'Must batch TTL lookups in chunks of 100');
      assert.equal(res.items.length, 118, 'Two -2 missing keys (first of each batch) excluded');
      assert.equal(res.items[0]?.ttl, -1);
      console.log('  ✅ 5. Pipelined jail listing splits 120 keys into bounded batches [100, 20]');
    } finally {
      (redisClient as any).scan = origScan5;
      (redisClient as any).pipeline = origPipe5;
    }
  }

  // 6. Mounted gateway R42 (historical credential redaction) & R44 (monotonic total latency)
  {
    const syntheticKey = `ag_live_${'a'.repeat(48)}`;
    const ownerId = '66f000000000000000000010';
    const projectId = '66f000000000000000000020';
    const opToken = signControlPlaneToken(ownerId);

    // Local test upstream fixture
    upstreamServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => upstreamServer!.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (upstreamServer.address() as AddressInfo).port;
    const upstreamUrl = `http://127.0.0.1:${upstreamPort}`;

    const origRedisGet = redisClient.get;
    const origRedisSet = redisClient.set;
    const origRedisExists = redisClient.exists;
    const origRedisRateLimitIncr = redisClient.rateLimitIncr;
    const origRedisEval = redisClient.eval;
    const origRedisDel = redisClient.del;
    const origUserFindById = UserModel.findById;
    const origProjectFindOne = Project.findOne;
    const origThreatAgg = ThreatLog.aggregate;
    const origThreatFind = ThreatLog.find;

    latencyTracker.reset();

    const app = createApp({
      testValidateTarget: (url: string) => {
        const u = new URL(url);
        return {
          valid: true,
          canonicalUrl: url,
          protocol: u.protocol,
          hostname: u.hostname,
          port: Number(u.port || (u.protocol === 'https:' ? 443 : 80))
        };
      },
      testHttpAgent: new http.Agent({ keepAlive: false })
    });
    gatewayServer = http.createServer(app);
    await new Promise<void>((resolve) => gatewayServer!.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${(gatewayServer.address() as AddressInfo).port}`;

    try {
      (redisClient as any).get = async (key: string) => {
        if (key.startsWith('auth:tv:')) return '0';
        if (key.startsWith('jail:')) return null;
        return null;
      };
      (redisClient as any).set = async () => 'OK';
      (redisClient as any).exists = async () => 0;
      (redisClient as any).rateLimitIncr = async () => [1, 1, 60];
      (redisClient as any).eval = async () => [1, 60];
      (redisClient as any).del = async () => 1;

      (UserModel as any).findById = () => ({
        select() { return this; },
        lean: async () => ({ _id: ownerId, email: 'op@example.test', role: 'operator' })
      });
      (Project as any).findOne = (filter: any) => {
        const hasApiKeyDigest = Boolean(filter?.apiKeyHash);
        const doc = {
          _id: projectId,
          developerId: ownerId,
          projectName: 'P7 Mounted',
          apiKeyStatus: 'active',
          apiKeyVersion: 1,
          targetUrl: upstreamUrl,
          cacheEnabled: false
        };
        return {
          select() { return this; },
          lean: async () => {
            if (hasApiKeyDigest) {
              await new Promise((r) => setTimeout(r, 40));
            }
            return doc;
          }
        };
      };

      (ThreatLog as any).aggregate = async () => [
        { totalBlocks: 1, criticalCount: 1, highCount: 0, tripwireCount: 0 }
      ];
      (ThreatLog as any).find = () => ({
        sort() { return this; },
        limit() { return this; },
        maxTimeMS() { return this; },
        select() { return this; },
        lean: async () => [
          {
            _id: '66f000000000000000000099',
            projectId,
            clientIp: syntheticKey,
            method: 'INVALID_METHOD',
            endpoint: `/api/check?token=${syntheticKey}`,
            severity: 'weird',
            timestamp: 'not-a-date',
            summary: `leaked ${syntheticKey}`,
            attackVector: `SQLi ${syntheticKey}`,
            rawBody: JSON.stringify({ apiKey: syntheticKey, note: 'safe' }),
            schemaVersion: 1
          }
        ]
      });

      // R42: Historical credential redaction through mounted /api/v1/analytics/telemetry
      const telRes = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
        headers: { Authorization: `Bearer ${opToken}`, 'x-project-id': projectId }
      });
      assert.equal(telRes.status, 200);
      const telText = await telRes.text();
      assert.equal(telText.includes(syntheticKey), false, 'Synthetic API key must never leak in threat DTO');
      const telJson = JSON.parse(telText);
      assert.equal(telJson.logs[0].severity, 'UNKNOWN');
      assert.equal(telJson.logs[0].method, 'UNKNOWN');
      assert.equal(telJson.logs[0].timestamp ?? '', '');
      assert.equal(telJson.logs[0].classificationVerified, false);

      // R44: Excluded routes (/health, /api/v1/analytics/telemetry) do not increment sampleCount
      await fetch(`${baseUrl}/health`);
      const m0Res = await fetch(`${baseUrl}/api/v1/admin/metrics`, {
        headers: { Authorization: `Bearer ${opToken}` }
      });
      assert.equal(m0Res.status, 200);
      const m0 = await m0Res.json();
      assert.equal(m0.latency.sampleCount, 0);
      assert.equal(m0.latency.p50, null);

      // R44: Authenticated data-plane request with injected 40ms API-key resolution delay
      const dpRes = await fetch(`${baseUrl}/proxy-check`, {
        headers: { 'x-aegis-api-key': syntheticKey }
      });
      assert.equal(dpRes.status, 200);
      const m1Res = await fetch(`${baseUrl}/api/v1/admin/metrics`, {
        headers: { Authorization: `Bearer ${opToken}` }
      });
      const m1 = await m1Res.json();
      assert.equal(m1.latency.sampleCount, 1, 'Data-plane request must record exactly 1 sample');
      assert.ok(m1.latency.p50 >= 30, `Recorded latency (${m1.latency.p50}ms) must include 40ms API-key lookup delay`);
      console.log(`  ✅ 6. Mounted gateway R42 redaction & R44 monotonic latency verified (p50=${m1.latency.p50.toFixed(1)}ms)`);
    } finally {
      (redisClient as any).get = origRedisGet;
      (redisClient as any).set = origRedisSet;
      (redisClient as any).exists = origRedisExists;
      (redisClient as any).rateLimitIncr = origRedisRateLimitIncr;
      (redisClient as any).eval = origRedisEval;
      (redisClient as any).del = origRedisDel;
      (UserModel as any).findById = origUserFindById;
      (Project as any).findOne = origProjectFindOne;
      (ThreatLog as any).aggregate = origThreatAgg;
      (ThreatLog as any).find = origThreatFind;
      latencyTracker.reset();
    }
  }

  console.log('\n🎉 Phase 7A Operational Correctness Tests: 6 passed, 0 failed');
} finally {
  const cleanupErrors: string[] = [];
  for (const [label, srv] of [['gatewayServer', gatewayServer], ['upstreamServer', upstreamServer]] as const) {
    try {
      await closeServer(srv);
    } catch (err: any) {
      cleanupErrors.push(`${label}: ${err?.message || err}`);
    }
  }
  try {
    redisClientRef?.disconnect(false);
  } catch (err: any) {
    cleanupErrors.push(`redisClient: ${err?.message || err}`);
  }
  try {
    process.chdir(originalCwd);
  } catch (err: any) {
    cleanupErrors.push(`chdir: ${err?.message || err}`);
  }
  try {
    fs.rmSync(isolatedCwd, { recursive: true, force: true });
  } catch (err: any) {
    cleanupErrors.push(`rmSync(${isolatedCwd}): ${err?.message || err}`);
  }
  if (cleanupErrors.length > 0) {
    console.error('❌ Phase 7A test cleanup errors:', cleanupErrors.join('; '));
    process.exitCode = 1;
  }
}
