import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';

function runDocker(args: string[]): string {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30_000
  }).trim();
}

function getMappedHostPort(containerId: string, internalPort: string): number {
  const output = runDocker(['port', containerId, internalPort]);
  const line = output.split(/\r?\n/)[0]?.trim() || '';
  const match = line.match(/:(\d+)$/);
  if (!match || !match[1]) {
    throw new Error(`Unable to determine dynamic host port for ${containerId}:${internalPort}`);
  }
  return Number(match[1]);
}

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainerName = `aegis-p4-mongo-${runId}`;
const redisContainerName = `aegis-p4-redis-${runId}`;
const mongoUser = `p4_user_${runId}`;
const mongoPass = crypto.randomBytes(16).toString('hex');
const mongoDbName = `aegis_p4_${runId}`;

let mongoContainerId = '';
let redisContainerId = '';
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p4-it-'));

const cleanup = (): boolean => {
  let ok = true;
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedCwd, { recursive: true, force: true }); } catch { ok = false; }
  for (const id of [mongoContainerId, redisContainerId]) {
    if (id) {
      try { runDocker(['rm', '-f', id]); } catch { ok = false; }
    }
  }
  return ok;
};

process.on('SIGINT', () => { cleanup(); process.exit(130); });
process.on('SIGTERM', () => { cleanup(); process.exit(143); });

try {
  runDocker(['info', '--format', '{{.ServerVersion}}']);

  mongoContainerId = runDocker([
    'run', '-d', '--rm', '--name', mongoContainerName,
    '-p', '127.0.0.1::27017',
    '-e', `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    '-e', `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    'mongo:7.0'
  ]);
  redisContainerId = runDocker([
    'run', '-d', '--rm', '--name', redisContainerName,
    '-p', '127.0.0.1::6379',
    'redis:7.2-alpine'
  ]);

  const mongoPort = getMappedHostPort(mongoContainerId, '27017/tcp');
  const redisPort = getMappedHostPort(redisContainerId, '6379/tcp');
  const testMongoUri = `mongodb://${mongoUser}:${mongoPass}@127.0.0.1:${mongoPort}/${mongoDbName}?authSource=admin`;
  const testRedisUrl = `redis://127.0.0.1:${redisPort}`;

  process.chdir(isolatedCwd);
  process.env.JWT_SECRET = `p4_it_synthetic_${crypto.randomBytes(24).toString('hex')}`;
  process.env.JWT_ISSUER = 'aegisgate-control-plane';
  process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
  process.env.MONGO_URI = testMongoUri;
  process.env.REDIS_URL = testRedisUrl;
  process.env.PREAUTH_DATA_RATE_LIMIT = '200';
  process.env.DATA_PLANE_RATE_LIMIT = '200';
  process.env.CONTROL_PLANE_RATE_LIMIT = '200';

  const { redisClient } = await import('../config/redis.js');
  const { UserModel } = await import('../models/User.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { generateCacheRevision } = await import('../utils/cachePolicy.js');
  const { createSsrfSafeHttpAgent, createSsrfSafeLookup, validateTargetUrl } = await import('../utils/ssrf.js');
  const { createApp } = await import('../index.js');

  let mongoReady = false;
  for (let i = 0; i < 30; i++) {
    try {
      await mongoose.connect(testMongoUri, { serverSelectionTimeoutMS: 2000 });
      mongoReady = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  if (!mongoReady) throw new Error('Disposable MongoDB not ready in 30s');

  if (redisClient.status === 'wait') {
    await redisClient.connect();
  }
  if (redisClient.status !== 'ready') {
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Disposable Redis timeout')), 15_000);
      redisClient.once('ready', () => { clearTimeout(t); resolve(); });
      redisClient.once('error', (err) => { clearTimeout(t); reject(err); });
    });
  }

  let hitsA = 0;
  let hitsB = 0;
  const fixtureA = http.createServer((_req, res) => {
    hitsA++;
    const body = JSON.stringify({ tenant: 'A', hit: hitsA });
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=30',
      'Content-Length': String(Buffer.byteLength(body))
    });
    res.end(body);
  });
  const fixtureB = http.createServer((_req, res) => {
    hitsB++;
    const body = JSON.stringify({ tenant: 'B', hit: hitsB });
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=30',
      'Content-Length': String(Buffer.byteLength(body))
    });
    res.end(body);
  });
  await new Promise<void>((r) => fixtureA.listen(0, '127.0.0.1', r));
  await new Promise<void>((r) => fixtureB.listen(0, '127.0.0.1', r));
  const portA = (fixtureA.address() as { port: number }).port;
  const portB = (fixtureB.address() as { port: number }).port;

  const testDnsOptions = {
    resolver: async () => [{ address: '127.0.0.1', family: 4 as const }],
    isAllowedAddress: (addr: string, host: string) =>
      addr === '127.0.0.1' && (host === 'p4-a.test' || host === 'p4-b.test')
  };
  const testHttpAgent = createSsrfSafeHttpAgent({ lookup: createSsrfSafeLookup(testDnsOptions) });

  const app = createApp({
    testHttpAgent,
    testDnsOptions,
    testValidateTarget: (rawUrl) => {
      const p = new URL(rawUrl);
      if ((p.hostname === 'p4-a.test' && Number(p.port) === portA) ||
          (p.hostname === 'p4-b.test' && Number(p.port) === portB)) {
        return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
      }
      return validateTargetUrl(rawUrl);
    }
  });
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  let passed = 0;
  let failed = 0;
  async function test(name: string, fn: () => Promise<void>) {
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

  try {
    console.log(`Running Phase 4 Disposable Container Integration Tests (runId=${runId})...\n`);

    await test('live MongoDB + Redis: two-tenant public cache isolation, MISS->HIT, slot bound, unrelated state keys preserved', async () => {
      await redisClient.setex('jail:198.51.100.250', 300, 'banned');

      const tA = await UserModel.create({ email: `p4-a-${runId}@example.test`, password: await bcrypt.hash('PassA!123456', 4), role: 'tenant' });
      const tB = await UserModel.create({ email: `p4-b-${runId}@example.test`, password: await bcrypt.hash('PassB!123456', 4), role: 'tenant' });
      const tokA = signControlPlaneToken(String(tA._id));
      const tokB = signControlPlaneToken(String(tB._id));

      const pA = (await (await fetch(`${baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokA}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'P4 A', targetUrl: '' })
      })).json()) as any;
      const pB = (await (await fetch(`${baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokB}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'P4 B', targetUrl: '' })
      })).json()) as any;

      const col = mongoose.connection.db!.collection('projects');
      await col.updateOne(
        { _id: new mongoose.Types.ObjectId(pA.project._id) },
        {
          $set: {
            targetUrl: `http://p4-a.test:${portA}`,
            publicCacheRoutes: [{ path: '/catalog', ttlSec: 30, allowedQueryParams: [] }],
            cacheRevision: generateCacheRevision()
          }
        }
      );
      await col.updateOne(
        { _id: new mongoose.Types.ObjectId(pB.project._id) },
        {
          $set: {
            targetUrl: `http://p4-b.test:${portB}`,
            publicCacheRoutes: [{ path: '/catalog', ttlSec: 30, allowedQueryParams: [] }],
            cacheRevision: generateCacheRevision()
          }
        }
      );

      // Tenant A MISS -> HIT
      const a1 = await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': pA.apiKey } });
      assert.equal(a1.status, 200);
      assert.equal(a1.headers.get('x-aegis-cache'), 'MISS');
      assert.equal(a1.headers.get('cache-control'), 'private, no-store');
      assert.equal(((await a1.json()) as any).tenant, 'A');

      const a2 = await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': pA.apiKey } });
      assert.equal(a2.headers.get('x-aegis-cache'), 'HIT');
      assert.equal(((await a2.json()) as any).tenant, 'A');
      assert.equal(hitsA, 1);

      // Tenant B MUST miss and receive B's own response
      const b1 = await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': pB.apiKey } });
      assert.equal(b1.headers.get('x-aegis-cache'), 'MISS');
      assert.equal(((await b1.json()) as any).tenant, 'B');
      assert.equal(hitsB, 1);

      // Rotating A's key blocks old key before cache AND new key MISSes (new cacheRevision)
      const rotA = (await (await fetch(`${baseUrl}/api/v1/projects/${pA.project._id}/rotate-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokA}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ expectedVersion: 1 })
      })).json()) as any;
      assert.equal((await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': pA.apiKey } })).status, 401);

      const aNew = await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': rotA.apiKey } });
      assert.equal(aNew.status, 200);
      assert.equal(aNew.headers.get('x-aegis-cache'), 'MISS');
      assert.equal(hitsA, 2);

      // Verify Redis contains ONLY versioned slot keys and NO raw API keys
      const cacheKeys = await redisClient.keys('cache:v4:slot:*');
      assert.ok(cacheKeys.length >= 1 && cacheKeys.length <= 128);
      for (const ck of cacheKeys) {
        const val = (await redisClient.get(ck)) || '';
        assert.equal(val.includes(pA.apiKey), false);
        assert.equal(val.includes(rotA.apiKey), false);
        assert.equal(val.includes(pB.apiKey), false);
      }

      // Unrelated security state key remains untouched
      assert.equal(await redisClient.exists('jail:198.51.100.250'), 1);

      // Unrelated PUT preserves publicCacheRoutes
      const putUnrelated = await fetch(`${baseUrl}/api/v1/projects/${pA.project._id}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${tokA}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'P4 A Renamed' })
      });
      assert.equal(putUnrelated.status, 200);
      const renamedDto = (await putUnrelated.json()) as any;
      assert.equal(renamedDto.publicCacheRoutes.length, 1);
      assert.equal(renamedDto.cacheRevision, undefined, 'cacheRevision must not be exposed in DTO');
    });

    await test('R27: legacy project without cacheRevision initializes atomically, blocks unauthorized PUT, and clears policy on target change', async () => {
      const legacyOwner = await UserModel.create({
        email: `p4-legacy-${runId}@example.test`,
        password: await bcrypt.hash('PassLegacy!123', 4),
        role: 'tenant'
      });
      const intruder = await UserModel.create({
        email: `p4-intruder-${runId}@example.test`,
        password: await bcrypt.hash('PassIntruder!123', 4),
        role: 'tenant'
      });
      const ownerToken = signControlPlaneToken(String(legacyOwner._id));
      const intruderToken = signControlPlaneToken(String(intruder._id));

      const col = mongoose.connection.db!.collection('projects');
      const { generateApiKey } = await import('../utils/apiKeys.js');
      const legacyKey = generateApiKey();
      const insertRes = await col.insertOne({
        projectName: 'Legacy No Revision',
        developerId: legacyOwner._id,
        apiKeyHash: legacyKey.keyHash,
        apiKeyPrefix: legacyKey.keyPrefix,
        apiKeyLast4: legacyKey.keyLast4,
        apiKeyStatus: 'active',
        apiKeyVersion: 1,
        targetUrl: 'https://example.com',
        dryRun: true,
        enableLLMAudit: false
        // Intentionally NO cacheRevision and NO publicCacheRoutes fields!
      });
      const legacyId = String(insertRes.insertedId);

      // Unauthorized cross-tenant PUT fails with 404
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/projects/${legacyId}`, {
          method: 'PUT',
          headers: { Authorization: `Bearer ${intruderToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ publicCacheRoutes: [{ path: '/pub', ttlSec: 20, allowedQueryParams: [] }] })
        })).status,
        404
      );

      // Owner configures cache policy -> atomically initializes opaque cacheRevision
      const enableRes = await fetch(`${baseUrl}/api/v1/projects/${legacyId}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ publicCacheRoutes: [{ path: '/pub', ttlSec: 20, allowedQueryParams: ['q'] }] })
      });
      assert.equal(enableRes.status, 200);
      const afterEnable = await col.findOne({ _id: insertRes.insertedId });
      assert.match(String(afterEnable?.cacheRevision || ''), /^[0-9a-f]{32}$/);
      assert.equal(afterEnable?.publicCacheRoutes.length, 1);

      // Unrelated PUT preserves both policy AND cacheRevision
      const unrelatedRes = await fetch(`${baseUrl}/api/v1/projects/${legacyId}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'Legacy Renamed' })
      });
      assert.equal(unrelatedRes.status, 200);
      const afterUnrelated = await col.findOne({ _id: insertRes.insertedId });
      assert.equal(afterUnrelated?.cacheRevision, afterEnable?.cacheRevision);
      assert.equal(afterUnrelated?.publicCacheRoutes.length, 1);

      // Target A -> B -> A clears policy and rotates revision
      await col.updateOne({ _id: insertRes.insertedId }, { $set: { targetUrl: `http://p4-a.test:${portA}` } });
      await fetch(`${baseUrl}/api/v1/projects/${legacyId}`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetUrl: '' })
      });
      const afterClear = await col.findOne({ _id: insertRes.insertedId });
      assert.equal(afterClear?.publicCacheRoutes.length, 0);
      assert.notEqual(afterClear?.cacheRevision, afterEnable?.cacheRevision);

      // Re-verify warmed cache cannot bypass IP jail
      await redisClient.setex('jail:127.0.0.1', 30, 'banned');
      try {
        const jailedRes = await fetch(`${baseUrl}/catalog`, { headers: { 'x-aegis-api-key': legacyKey.rawKey } });
        assert.equal(jailedRes.status, 403);
      } finally {
        await redisClient.del('jail:127.0.0.1');
      }
    });
  } finally {
    testHttpAgent.destroy();
    await Promise.all([
      new Promise<void>((r) => server.close(() => r())),
      new Promise<void>((r) => fixtureA.close(() => r())),
      new Promise<void>((r) => fixtureB.close(() => r()))
    ]);
    await mongoose.disconnect().catch(() => {});
    redisClient.disconnect();
  }

  console.log(`\n==================================================`);
  console.log(`Phase 4 Integration Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  if (!cleanup()) process.exitCode = 1;
}
