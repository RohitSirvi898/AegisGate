import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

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
    throw new Error(`Unable to determine dynamic host port for ${containerId}:${internalPort} (got "${line}")`);
  }
  return Number(match[1]);
}

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainerName = `aegis-p3-mongo-${runId}`;
const redisContainerName = `aegis-p3-redis-${runId}`;
const mongoUser = `p3_user_${runId}`;
const mongoPass = crypto.randomBytes(16).toString('hex');
const mongoDbName = `aegis_p3_${runId}`;

let mongoContainerId = '';
let redisContainerId = '';
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p3-it-'));

const cleanup = (): boolean => {
  let cleanOk = true;
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedCwd, { recursive: true, force: true }); } catch (err) {
    console.error('Cleanup error removing temp dir:', (err as Error)?.message || err);
    cleanOk = false;
  }
  for (const id of [mongoContainerId, redisContainerId]) {
    if (id) {
      try { runDocker(['rm', '-f', id]); } catch (err) {
        console.error(`Cleanup error removing container ${id}:`, (err as Error)?.message || err);
        cleanOk = false;
      }
    }
  }
  return cleanOk;
};

process.on('SIGINT', () => { cleanup(); process.exit(130); });
process.on('SIGTERM', () => { cleanup(); process.exit(143); });

try {
  runDocker(['info', '--format', '{{.ServerVersion}}']);

  mongoContainerId = runDocker([
    'run', '-d', '--rm',
    '--name', mongoContainerName,
    '-p', '127.0.0.1::27017',
    '-e', `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    '-e', `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    'mongo:7.0'
  ]);
  redisContainerId = runDocker([
    'run', '-d', '--rm',
    '--name', redisContainerName,
    '-p', '127.0.0.1::6379',
    'redis:7.2-alpine'
  ]);

  const mongoPort = getMappedHostPort(mongoContainerId, '27017/tcp');
  const redisPort = getMappedHostPort(redisContainerId, '6379/tcp');
  const testMongoUri = `mongodb://${mongoUser}:${mongoPass}@127.0.0.1:${mongoPort}/${mongoDbName}?authSource=admin`;
  const testRedisUrl = `redis://127.0.0.1:${redisPort}`;

  process.chdir(isolatedCwd);
  process.env.JWT_SECRET = `p3_it_synthetic_${crypto.randomBytes(24).toString('hex')}`;
  process.env.JWT_ISSUER = 'aegisgate-control-plane';
  process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
  process.env.MONGO_URI = testMongoUri;
  process.env.REDIS_URL = testRedisUrl;
  process.env.PREAUTH_DATA_RATE_LIMIT = '100';
  process.env.DATA_PLANE_RATE_LIMIT = '3';
  process.env.TELEMETRY_INGEST_RATE_LIMIT = '20';
  process.env.CONTROL_PLANE_RATE_LIMIT = '100';
  process.env.CONTROL_AUTH_RATE_LIMIT = '20';

  const { redisClient } = await import('../config/redis.js');
  const { UserModel } = await import('../models/User.js');
  const { ProjectModel } = await import('../models/project.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { hashApiKey } = await import('../utils/apiKeys.js');
  const { getJailedIpsStrict, unbanIpStrict } = await import('../middleware/ipJail.js');
  const { createSsrfSafeHttpAgent, createSsrfSafeLookup, validateTargetUrl } = await import('../utils/ssrf.js');
  const { createApp } = await import('../index.js');

  const migrateScriptUrl = pathToFileURL(
    path.resolve(originalCwd, '..', '..', 'scripts', 'migrate-api-keys.mjs')
  ).href;
  const { migrateApiKeys } = await import(migrateScriptUrl);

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

  // Two isolated local upstream fixtures (test-only agent & target-validation injection; production SSRF unchanged).
  const fixtureA = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ tenant: 'A' }));
  });
  const fixtureB = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ tenant: 'B' }));
  });
  await new Promise<void>((r) => fixtureA.listen(0, '127.0.0.1', r));
  await new Promise<void>((r) => fixtureB.listen(0, '127.0.0.1', r));
  const fixtureAPort = (fixtureA.address() as { port: number }).port;
  const fixtureBPort = (fixtureB.address() as { port: number }).port;

  const testLookup = createSsrfSafeLookup({
    resolver: async () => [{ address: '127.0.0.1', family: 4 }],
    isAllowedAddress: (addr, host) => addr === '127.0.0.1' && (host === 'tenant-a.test' || host === 'tenant-b.test')
  });
  const testHttpAgent = createSsrfSafeHttpAgent({ lookup: testLookup });

  const app = createApp({
    testHttpAgent,
    testValidateTarget: (rawUrl) => {
      const p = new URL(rawUrl);
      if ((p.hostname === 'tenant-a.test' && Number(p.port) === fixtureAPort) ||
          (p.hostname === 'tenant-b.test' && Number(p.port) === fixtureBPort)) {
        return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
      }
      return validateTargetUrl(rawUrl);
    }
  });
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    console.log(`Running Phase 3 Disposable Container Integration Tests (runId=${runId})...\n`);

    await test('R16: migration handles non-sparse unique apiKey index, dry-run default, conflicts, interrupted resume, and idempotency', async () => {
      const col = mongoose.connection.db!.collection('projects');
      const uniqueKey1 = `ag_live_${'c'.repeat(48)}`;
      const uniqueKey2 = `ag_live_${'e'.repeat(48)}`;
      const dupKey = `ag_live_${'b'.repeat(48)}`;

      // Exact original non-sparse unique index on apiKey (NO sparse option!)
      await col.createIndex({ apiKey: 1 }, { unique: true });
      await col.insertMany([
        { projectName: 'Valid Legacy 1', developerId: new mongoose.Types.ObjectId(), apiKey: uniqueKey1, dryRun: true, enableLLMAudit: true },
        { projectName: 'Valid Legacy 2', developerId: new mongoose.Types.ObjectId(), apiKey: uniqueKey2, dryRun: true, enableLLMAudit: true },
        { projectName: 'Malformed', developerId: new mongoose.Types.ObjectId(), apiKey: 'bad_key', dryRun: true, enableLLMAudit: true }
      ]);

      // 1. Default dry-run must NOT mutate the database
      const drySummary = await migrateApiKeys(testMongoUri);
      assert.equal(drySummary.dryRun, true);
      assert.equal(drySummary.migrated, 2);
      assert.equal(drySummary.disabledMalformed, 1);
      assert.equal((await col.findOne({ projectName: 'Valid Legacy 1' }))?.apiKey, uniqueKey1);

      // 2. Simulate interrupted migration after Phase A, then resume cleanly
      await migrateApiKeys(testMongoUri, { apply: true, stopAfterPhase: 'A' });
      const midDoc = await col.findOne({ projectName: 'Valid Legacy 1' });
      assert.equal(midDoc?.apiKeyHash, hashApiKey(uniqueKey1));
      assert.equal(midDoc?.apiKey, uniqueKey1, 'Phase A retains legacy apiKey until non-sparse index is dropped');

      // Resume full migration
      const resumed = await migrateApiKeys(testMongoUri, { apply: true });
      assert.equal(resumed.legacyIndexDropped, true);
      assert.equal(resumed.partialIndexEnsured, true);

      // Idempotent repeat run
      const repeat = await migrateApiKeys(testMongoUri, { apply: true });
      assert.equal(repeat.migrated, 0);
      assert.equal(repeat.disabledMalformed, 0);
      assert.equal(repeat.alreadyMigrated, 3);

      const remainingPlaintext = await col.countDocuments({ apiKey: { $exists: true } });
      assert.equal(remainingPlaintext, 0);
      const malformedDoc = await col.findOne({ projectName: 'Malformed' });
      assert.equal(malformedDoc?.apiKeyPrefix, 'none');
      assert.equal(malformedDoc?.apiKeyLast4, '****');

      // 3. Duplicate credential conflict disables ALL conflicting docs (no arbitrary winner)
      await col.insertMany([
        { projectName: 'Dup A', developerId: new mongoose.Types.ObjectId(), apiKey: dupKey, dryRun: true, enableLLMAudit: true },
        { projectName: 'Dup B', developerId: new mongoose.Types.ObjectId(), apiKey: dupKey, dryRun: true, enableLLMAudit: true }
      ]);
      await assert.rejects(
        () => migrateApiKeys(testMongoUri, { apply: true, failOnConflict: true }),
        /conflicting duplicate/i
      );
      const conflictRun = await migrateApiKeys(testMongoUri, { apply: true });
      assert.equal(conflictRun.disabledDuplicate, 2);
      assert.equal((await col.findOne({ projectName: 'Dup A' }))?.apiKeyStatus, 'disabled');
      assert.equal((await col.findOne({ projectName: 'Dup B' }))?.apiKeyStatus, 'disabled');
    });

    await test('create / list / rotate (CAS + no-store) / revoke lifecycle with zero raw keys in MongoDB or GET', async () => {
      const tenant = await UserModel.create({
        email: `p3-tenant-${runId}@example.test`,
        password: await bcrypt.hash('StrongPass!1234', 4),
        role: 'tenant'
      });
      const token = signControlPlaneToken(String(tenant._id));

      const createRes = await fetch(`${baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'Lifecycle App', targetUrl: '' })
      });
      assert.equal(createRes.status, 201);
      assert.equal(createRes.headers.get('cache-control'), 'no-store');
      const created = (await createRes.json()) as any;
      assert.ok(created.apiKey.startsWith('ag_live_'));
      assert.equal(created.project.apiKey, undefined);
      assert.equal(created.project.apiKeyHash, undefined);

      const listRes = await fetch(`${baseUrl}/api/v1/projects`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      assert.equal(listRes.status, 200);
      const list = (await listRes.json()) as any[];
      assert.equal(list.length, 1);
      assert.equal(list[0].apiKey, undefined);
      assert.equal(list[0].apiKeyHash, undefined);

      // Verify raw key does NOT appear anywhere in Redis cache
      const redisProjectKeys = await redisClient.keys('project:*');
      assert.equal(redisProjectKeys.length, 0);

      // Rotate key with stale expectedVersion -> 409 conflict
      const staleRot = await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/rotate-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ expectedVersion: 99 })
      });
      assert.equal(staleRot.status, 409);

      // Rotate key with current expectedVersion -> 200
      const rotRes = await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/rotate-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ expectedVersion: 1 })
      });
      assert.equal(rotRes.status, 200);
      assert.equal(rotRes.headers.get('cache-control'), 'no-store');
      const rotated = (await rotRes.json()) as any;
      assert.notEqual(rotated.apiKey, created.apiKey);
      assert.equal(rotated.project.apiKeyVersion, 2);

      // Stale Redis mapping must NEVER override MongoDB revocation/rotation
      await redisClient.setex(`project:${created.apiKey}`, 300, JSON.stringify({ projectId: created.project._id }));
      const oldKeyUse = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
        method: 'POST',
        headers: { 'x-aegis-api-key': created.apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ endpoint: '/old' })
      });
      assert.equal(oldKeyUse.status, 401);

      // R25: Two simultaneous rotations with same expectedVersion -> exactly one 200 and one 409
      const [simRot1, simRot2] = await Promise.all([
        fetch(`${baseUrl}/api/v1/projects/${created.project._id}/rotate-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ expectedVersion: 2 })
        }),
        fetch(`${baseUrl}/api/v1/projects/${created.project._id}/rotate-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ expectedVersion: 2 })
        })
      ]);
      assert.deepEqual([simRot1.status, simRot2.status].sort(), [200, 409]);

      // R25: Cross-tenant rotation & revocation denied with 404
      const otherTenant = await UserModel.create({
        email: `p3-other-${runId}@example.test`,
        password: await bcrypt.hash('StrongPass!5678', 4),
        role: 'tenant'
      });
      const otherToken = signControlPlaneToken(String(otherTenant._id));
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/rotate-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${otherToken}` }
        })).status,
        404
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/revoke-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${otherToken}` }
        })).status,
        404
      );

      // Revoke key (and verify idempotency)
      const rev1 = await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/revoke-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      });
      assert.equal(rev1.status, 200);
      assert.equal(((await rev1.json()) as any).project.apiKeyStatus, 'revoked');

      const rev2 = await fetch(`${baseUrl}/api/v1/projects/${created.project._id}/revoke-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      });
      assert.equal(rev2.status, 200);
    });

    await test('Phase 3 Acceptance: two-tenant live proxy routing, rotation/revocation 401s, concurrent rotate+revoke CAS, and zero plaintext in DB', async () => {
      const tA = await UserModel.create({
        email: `p3-acc-a-${runId}@example.test`,
        password: await bcrypt.hash('StrongPassA!123', 4),
        role: 'tenant'
      });
      const tB = await UserModel.create({
        email: `p3-acc-b-${runId}@example.test`,
        password: await bcrypt.hash('StrongPassB!123', 4),
        role: 'tenant'
      });
      const tokA = signControlPlaneToken(String(tA._id));
      const tokB = signControlPlaneToken(String(tB._id));

      const createA = (await (await fetch(`${baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokA}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'Proxy Tenant A', targetUrl: '' })
      })).json()) as any;
      const createB = (await (await fetch(`${baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokB}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectName: 'Proxy Tenant B', targetUrl: '' })
      })).json()) as any;

      // Inject test fixture origins directly in MongoDB (production PUT SSRF policy untouched!)
      const col = mongoose.connection.db!.collection('projects');
      await col.updateOne({ _id: new mongoose.Types.ObjectId(createA.project._id) }, { $set: { targetUrl: `http://tenant-a.test:${fixtureAPort}` } });
      await col.updateOne({ _id: new mongoose.Types.ObjectId(createB.project._id) }, { $set: { targetUrl: `http://tenant-b.test:${fixtureBPort}` } });

      // Active keys route to their separate fixtures
      const proxyA = await fetch(`${baseUrl}/hello`, { headers: { 'x-aegis-api-key': createA.apiKey } });
      assert.equal(proxyA.status, 200);
      assert.deepEqual(await proxyA.json(), { tenant: 'A' });

      const proxyB = await fetch(`${baseUrl}/hello`, { headers: { 'x-aegis-api-key': createB.apiKey } });
      assert.equal(proxyB.status, 200);
      assert.deepEqual(await proxyB.json(), { tenant: 'B' });

      // Rotate A: old key -> 401, new key -> 200 to fixture A
      const rotA = (await (await fetch(`${baseUrl}/api/v1/projects/${createA.project._id}/rotate-key`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokA}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ expectedVersion: 1 })
      })).json()) as any;
      assert.equal((await fetch(`${baseUrl}/hello`, { headers: { 'x-aegis-api-key': createA.apiKey } })).status, 401);
      const proxyANew = await fetch(`${baseUrl}/hello`, { headers: { 'x-aegis-api-key': rotA.apiKey } });
      assert.equal(proxyANew.status, 200);
      assert.deepEqual(await proxyANew.json(), { tenant: 'A' });

      // Simultaneous rotation AND revocation on B with same expectedVersion=1 -> exactly one 200 and one 409
      const [rrRot, rrRev] = await Promise.all([
        fetch(`${baseUrl}/api/v1/projects/${createB.project._id}/rotate-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${tokB}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ expectedVersion: 1 })
        }),
        fetch(`${baseUrl}/api/v1/projects/${createB.project._id}/revoke-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${tokB}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ expectedVersion: 1 })
        })
      ]);
      assert.deepEqual([rrRot.status, rrRev.status].sort(), [200, 409]);

      // Concurrent revocations on A without expectedVersion -> both succeed (200) idempotently
      const [revA1, revA2] = await Promise.all([
        fetch(`${baseUrl}/api/v1/projects/${createA.project._id}/revoke-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${tokA}` }
        }),
        fetch(`${baseUrl}/api/v1/projects/${createA.project._id}/revoke-key`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${tokA}` }
        })
      ]);
      assert.deepEqual([revA1.status, revA2.status], [200, 200]);

      // Revoked key returns 401 on BOTH proxy and telemetry ingestion
      assert.equal((await fetch(`${baseUrl}/hello`, { headers: { 'x-aegis-api-key': rotA.apiKey } })).status, 401);
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
          method: 'POST',
          headers: { 'x-aegis-api-key': rotA.apiKey, 'Content-Type': 'application/json' },
          body: JSON.stringify({ endpoint: '/after-revoke' })
        })).status,
        401
      );

      // Zero plaintext API keys remain in ANY persisted project document
      assert.equal(await col.countDocuments({ apiKey: { $exists: true } }), 0);
    });

    await test('live Redis atomic unbanJailAtomic and bounded SCAN listing', async () => {
      await redisClient.setex('jail:198.51.100.55', 120, 'banned');
      await redisClient.setex('abuse:198.51.100.55', 60, '3');

      const page = await getJailedIpsStrict();
      assert.ok(page.items.some((i) => i.ip === '198.51.100.55'));
      assert.equal(page.truncated, false);

      assert.equal(await unbanIpStrict('198.51.100.55'), true);
      assert.equal(await redisClient.exists('jail:198.51.100.55'), 0);
      assert.equal(await redisClient.exists('abuse:198.51.100.55'), 0);
      assert.equal(await unbanIpStrict('198.51.100.55'), false);
    });

    await test('live Redis rateLimitIncr returns [allowed, count, ttl] tuple', async () => {
      const k = `rate_limit:p3_tuple_${runId}`;
      const r1 = await redisClient.rateLimitIncr(k, 60, 2);
      const r2 = await redisClient.rateLimitIncr(k, 60, 2);
      const r3 = await redisClient.rateLimitIncr(k, 60, 2);
      assert.deepEqual([r1[0], r1[1]], [1, 1]);
      assert.deepEqual([r2[0], r2[1]], [1, 2]);
      assert.deepEqual([r3[0], r3[1]], [0, 3]);
      assert.ok(r3[2] > 0 && r3[2] <= 60);
    });

    await test('MongoDB unique partial index blocks duplicate active apiKeyHash', async () => {
      const sharedHash = hashApiKey(`ag_live_${'d'.repeat(64)}`);
      await ProjectModel.syncIndexes();
      await ProjectModel.create({
        projectName: 'Active 1',
        developerId: new mongoose.Types.ObjectId(),
        apiKeyHash: sharedHash,
        apiKeyPrefix: 'ag_live_dddd',
        apiKeyLast4: 'dddd',
        apiKeyStatus: 'active',
        apiKeyVersion: 1
      });
      await assert.rejects(() =>
        ProjectModel.create({
          projectName: 'Active 2',
          developerId: new mongoose.Types.ObjectId(),
          apiKeyHash: sharedHash,
          apiKeyPrefix: 'ag_live_dddd',
          apiKeyLast4: 'dddd',
          apiKeyStatus: 'active',
          apiKeyVersion: 1
        })
      );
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
  console.log(`Phase 3 Integration Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  if (!cleanup()) {
    process.exitCode = 1;
  }
}
