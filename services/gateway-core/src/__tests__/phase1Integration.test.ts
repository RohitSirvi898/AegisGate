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

function assertDockerAvailable(): void {
  try {
    runDocker(['info', '--format', '{{.ServerVersion}}']);
  } catch (err: any) {
    const stderr = err?.stderr ? String(err.stderr).trim() : '';
    const detail = stderr || err?.message || 'Docker daemon is not reachable.';
    console.error(`Refusing to run disposable integration suite: Docker unavailable.\n${detail}`);
    process.exit(1);
  }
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

async function waitForFixedWindowHeadroom(minRemainingSeconds = 8): Promise<void> {
  const remaining = 60 - ((Date.now() / 1000) % 60);
  if (remaining < minRemainingSeconds) {
    const waitMs = Math.ceil((remaining + 0.5) * 1000);
    await new Promise((resolve) => setTimeout(resolve, waitMs));
  }
}

assertDockerAvailable();

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainerName = `aegis-it-mongo-${runId}`;
const redisContainerName = `aegis-it-redis-${runId}`;
const mongoUser = `it_user_${runId}`;
const mongoPass = crypto.randomBytes(16).toString('hex');
const mongoDbName = `aegis_it_${runId}`;

let mongoContainerId = '';
let redisContainerId = '';
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-it-'));

const cleanupContainers = () => {
  try {
    process.chdir(originalCwd);
  } catch {
    // ignore
  }
  try {
    fs.rmSync(isolatedCwd, { recursive: true, force: true });
  } catch {
    // ignore
  }
  for (const id of [mongoContainerId, redisContainerId]) {
    if (id) {
      try {
        runDocker(['rm', '-f', id]);
      } catch {
        // Container may already be removed (--rm)
      }
    }
  }
};

process.on('SIGINT', () => { cleanupContainers(); process.exit(130); });
process.on('SIGTERM', () => { cleanupContainers(); process.exit(143); });

try {
  // Dedicated ephemeral containers with dynamic 127.0.0.1 ports and zero shared volumes/credentials.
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

  // Switch to an empty temp directory before importing app modules so dotenv never reads repo .env
  process.chdir(isolatedCwd);

  const testSecret = `integration_synthetic_${crypto.randomBytes(24).toString('hex')}`;
  process.env.JWT_SECRET = testSecret;
  process.env.JWT_ISSUER = 'aegisgate-control-plane';
  process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
  process.env.MONGO_URI = testMongoUri;
  process.env.REDIS_URL = testRedisUrl;
  process.env.CONTROL_AUTH_RATE_LIMIT = '4';
  process.env.TELEMETRY_INGEST_RATE_LIMIT = '4';
  process.env.CONTROL_PLANE_RATE_LIMIT = '50';

  const { redisClient } = await import('../config/redis.js');
  const { UserModel } = await import('../models/User.js');
  const { ProjectModel } = await import('../models/project.js');
  const { DeadLetterModel } = await import('../models/deadLetter.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { generateApiKey } = await import('../utils/apiKeys.js');
  const { createApp } = await import('../index.js');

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

  console.log(`Running Phase 1 Disposable Container Integration Tests (runId=${runId})...\n`);

  // Wait for MongoDB readiness with bounded retries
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
  if (!mongoReady) {
    throw new Error('Disposable MongoDB container did not become ready within 30s.');
  }

  if (redisClient.status === 'wait') {
    await redisClient.connect();
  }
  if (redisClient.status !== 'ready') {
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Disposable Redis container connection timeout')), 15_000);
      redisClient.once('ready', () => { clearTimeout(t); resolve(); });
      redisClient.once('error', (err) => { clearTimeout(t); reject(err); });
    });
  }

  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const tenantA = await UserModel.create({
      email: `int-tenant-a-${runId}@example.test`,
      password: await bcrypt.hash('TestPassA!123', 4),
      role: 'tenant'
    });
    const tenantB = await UserModel.create({
      email: `int-tenant-b-${runId}@example.test`,
      password: await bcrypt.hash('TestPassB!123', 4),
      role: 'tenant'
    });
    const operator = await UserModel.create({
      email: `int-operator-${runId}@example.test`,
      password: await bcrypt.hash('TestPassOp!123', 4),
      role: 'operator'
    });

    const tokenA = signControlPlaneToken(String(tenantA._id));
    const tokenOp = signControlPlaneToken(String(operator._id));

    const keyA = generateApiKey();
    const keyB = generateApiKey();
    const projectA = await ProjectModel.create({
      projectName: `Integration A ${runId}`,
      developerId: tenantA._id,
      apiKeyHash: keyA.keyHash,
      apiKeyPrefix: keyA.keyPrefix,
      apiKeyLast4: keyA.keyLast4,
      apiKeyStatus: 'active',
      apiKeyVersion: 1
    });
    const projectB = await ProjectModel.create({
      projectName: `Integration B ${runId}`,
      developerId: tenantB._id,
      apiKeyHash: keyB.keyHash,
      apiKeyPrefix: keyB.keyPrefix,
      apiKeyLast4: keyB.keyLast4,
      apiKeyStatus: 'active',
      apiKeyVersion: 1
    });

    const dlqA = await DeadLetterModel.create({
      projectId: String(projectA._id),
      clientIp: '198.51.100.10',
      endpoint: '/a',
      method: 'POST',
      rawBody: '{"a":1}'
    });
    const dlqB = await DeadLetterModel.create({
      projectId: String(projectB._id),
      clientIp: '198.51.100.20',
      endpoint: '/b',
      method: 'POST',
      rawBody: '{"b":2}'
    });

    await test('anonymous / tenant / operator authorization matrix against disposable MongoDB', async () => {
      assert.equal((await fetch(`${baseUrl}/api/v1/admin/jail`)).status, 401);
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/admin/jail`, { headers: { Authorization: `Bearer ${tokenA}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/v1/admin/jail`, { headers: { Authorization: `Bearer ${tokenOp}` } })).status,
        200
      );
    });

    await test('two-tenant DLQ isolation and non-destructive 503 retry with disposable MongoDB', async () => {
      const listA = await fetch(`${baseUrl}/api/v1/analytics/dlq`, {
        headers: { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': String(projectA._id) }
      });
      assert.equal(listA.status, 200);
      const listJson = (await listA.json()) as any[];
      assert.equal(listJson.length, 1);
      assert.equal(listJson[0]._id, String(dlqA._id));

      const crossDelete = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqB._id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': String(projectA._id) }
      });
      assert.equal(crossDelete.status, 404);
      assert.ok(await DeadLetterModel.findById(dlqB._id));

      const retryA = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqA._id}/retry`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': String(projectA._id) }
      });
      assert.equal(retryA.status, 503);
      assert.ok(await DeadLetterModel.findById(dlqA._id), 'DLQ row must remain intact when retry returns 503');
    });

    await test('real Redis fixed-window TTL, shared bucket across route variations, and 429 on limit exceeded', async () => {
      await waitForFixedWindowHeadroom(8);

      const paths = [
        '/api/v1/analytics/telemetry',
        '/API/V1/ANALYTICS/TELEMETRY/',
        '/Api/V1/Analytics/Telemetry',
        '/api/v1/analytics/telemetry/',
        '/api/v1/analytics/telemetry'
      ];
      const statuses: number[] = [];
      let retryAfter: string | null = null;
      for (const p of paths) {
        const res = await fetch(`${baseUrl}${p}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({})
        });
        statuses.push(res.status);
        if (res.status === 429) retryAfter = res.headers.get('retry-after');
      }
      assert.equal(statuses[4], 429, `expected 5th request to be 429, got ${JSON.stringify(statuses)}`);
      assert.ok(retryAfter && Number(retryAfter) > 0);

      const keys = await redisClient.keys('rate_limit:telemetry_ingest:*');
      assert.equal(keys.length, 1, 'equivalent variants must share a single Redis bucket');
      const ttl = await redisClient.ttl(keys[0]!);
      assert.ok(ttl > 0 && ttl <= 60, `expected TTL in (0,60], got ${ttl}`);
    });

    await test('concurrent real Redis rateLimitIncr enforces exact limit', async () => {
      const key = `rate_limit:conc_${runId}`;
      const results = await Promise.all(
        Array.from({ length: 10 }, () => redisClient.rateLimitIncr(key, 60, 4))
      );
      const allowed = results.filter((r) => Number(r[0]) === 1).length;
      const denied = results.filter((r) => Number(r[0]) === 0).length;
      assert.equal(allowed, 4);
      assert.equal(denied, 6);
    });

    await test('HTTP 503 for auth and telemetry ingestion when Redis becomes unavailable', async () => {
      redisClient.disconnect();
      const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: `int-tenant-a-${runId}@example.test`, password: 'wrong' })
      });
      assert.equal(loginRes.status, 503);

      const ingestRes = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      assert.equal(ingestRes.status, 503);
    });
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await mongoose.disconnect().catch(() => {});
    redisClient.disconnect();
  }

  console.log(`\n==================================================`);
  console.log(`Integration Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  cleanupContainers();
}
