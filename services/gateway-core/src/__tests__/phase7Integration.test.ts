import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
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
    console.error(`Refusing to run disposable Phase 7A integration suite: Docker unavailable.\n${detail}`);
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

function closeServer(srv: http.Server | null): Promise<void> {
  if (!srv || !srv.listening) return Promise.resolve();
  return new Promise((resolve, reject) => {
    srv.close((err) => (err ? reject(err) : resolve()));
  });
}

assertDockerAvailable();

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainerName = `aegis-p7-mongo-${runId}`;
const mongoUser = `p7_user_${runId}`;
const mongoPass = crypto.randomBytes(16).toString('hex');
const mongoDbName = `aegis_p7_${runId}`;

let mongoContainerId = '';
let server: http.Server | null = null;
let redisClientRef: any = null;
let cleanedUp = false;
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p7-it-'));

async function cleanup(): Promise<void> {
  if (cleanedUp) return;
  cleanedUp = true;

  const errors: string[] = [];

  try {
    await closeServer(server);
  } catch (err: any) {
    errors.push(`httpServer.close: ${err?.message || err}`);
  }

  try {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect();
    }
  } catch (err: any) {
    errors.push(`mongoose.disconnect: ${err?.message || err}`);
  }

  try {
    if (redisClientRef) {
      if (redisClientRef.status === 'ready' || redisClientRef.status === 'connect') {
        await redisClientRef.quit();
      } else {
        redisClientRef.disconnect(false);
      }
    }
  } catch (err: any) {
    errors.push(`redisClient.disconnect: ${err?.message || err}`);
  }

  try {
    process.chdir(originalCwd);
  } catch (err: any) {
    errors.push(`process.chdir: ${err?.message || err}`);
  }

  try {
    fs.rmSync(isolatedCwd, { recursive: true, force: true });
  } catch (err: any) {
    errors.push(`rmSync(${isolatedCwd}): ${err?.message || err}`);
  }

  if (mongoContainerId) {
    try {
      runDocker(['rm', '-f', mongoContainerId]);
    } catch (err: any) {
      const msg = String(err?.stderr || err?.message || err);
      if (!msg.includes('No such container')) {
        errors.push(`docker rm -f ${mongoContainerName}: ${msg.trim()}`);
      }
    }
  }

  // Verify no container belonging to this disposable run remains.
  try {
    const remaining = runDocker(['ps', '-a', '--filter', `name=^${mongoContainerName}$`, '--format', '{{.Names}}']);
    if (remaining.trim().length > 0) {
      errors.push(`Disposable container still present after cleanup: ${remaining.trim()}`);
    }
  } catch (err: any) {
    errors.push(`docker ps verification: ${err?.message || err}`);
  }

  if (errors.length > 0) {
    console.error(`❌ Phase 7A integration cleanup failed (${runId}):\n  - ${errors.join('\n  - ')}`);
    process.exitCode = 1;
  } else {
    console.log(`🧹 Cleaned up disposable Phase 7A resources (runId=${runId}, container=${mongoContainerName}, remaining=0)`);
  }
}

process.on('SIGINT', () => { void cleanup().finally(() => process.exit(130)); });
process.on('SIGTERM', () => { void cleanup().finally(() => process.exit(143)); });

try {
  mongoContainerId = runDocker([
    'run', '-d', '--rm',
    '--name', mongoContainerName,
    '-p', '127.0.0.1::27017',
    '-e', `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    '-e', `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    'mongo:7.0'
  ]);

  const mongoPort = getMappedHostPort(mongoContainerId, '27017/tcp');
  const testMongoUri = `mongodb://${mongoUser}:${mongoPass}@127.0.0.1:${mongoPort}/${mongoDbName}?authSource=admin`;

  process.chdir(isolatedCwd);

  const testSecret = `p7_it_secret_${crypto.randomBytes(24).toString('hex')}`;
  process.env.JWT_SECRET = testSecret;
  process.env.JWT_ISSUER = 'aegisgate-control-plane';
  process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
  process.env.MONGO_URI = testMongoUri;
  process.env.REDIS_URL = 'redis://127.0.0.1:1'; // unused; disconnected & stubbed below
  process.env.REDIS_HOST = '127.0.0.1';
  process.env.REDIS_PORT = '1';
  process.env.RABBITMQ_URL = 'amqp://127.0.0.1:1';
  process.env.NODE_ENV = 'test';

  // Wait for disposable MongoDB readiness
  let connected = false;
  for (let i = 0; i < 40; i++) {
    try {
      await mongoose.connect(testMongoUri, { serverSelectionTimeoutMS: 1000 });
      connected = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  if (!connected) {
    throw new Error('Disposable MongoDB did not become ready in time.');
  }

  const { redisClient } = await import('../config/redis.js');
  redisClientRef = redisClient;
  redisClient.on('error', () => { /* expected when disconnected in isolated Mongo-only test */ });
  redisClient.disconnect(false);

  const { UserModel: User } = await import('../models/User.js');
  const { ProjectModel: Project } = await import('../models/project.js');
  const { ThreatLogModel: ThreatLog } = await import('../models/threatLog.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { createApp } = await import('../index.js');

  // Stub Redis so this test stays isolated to the disposable MongoDB container
  (redisClient as any).get = async () => null;
  (redisClient as any).set = async () => 'OK';
  (redisClient as any).exists = async () => 0;
  (redisClient as any).rateLimitIncr = async () => [1, 1, 60];
  (redisClient as any).eval = async () => [1, 60];
  (redisClient as any).del = async () => 1;

  const pwHash = await bcrypt.hash('SynthPass!123', 4);
  const tenantA = await User.create({ email: `tenanta-${runId}@example.test`, password: pwHash, role: 'tenant' });
  const tenantB = await User.create({ email: `tenantb-${runId}@example.test`, password: pwHash, role: 'tenant' });

  const projA = await Project.create({
    developerId: tenantA._id,
    projectName: 'Tenant A P7',
    apiKeyHash: crypto.createHash('sha256').update(`ag_live_a_${runId}`).digest('hex'),
    apiKeyPrefix: 'ag_live_a',
    apiKeyLast4: '0001',
    apiKeyStatus: 'active',
    apiKeyVersion: 1
  });
  const projB = await Project.create({
    developerId: tenantB._id,
    projectName: 'Tenant B P7',
    apiKeyHash: crypto.createHash('sha256').update(`ag_live_b_${runId}`).digest('hex'),
    apiKeyPrefix: 'ag_live_b',
    apiKeyLast4: '0002',
    apiKeyStatus: 'active',
    apiKeyVersion: 1
  });

  const projAId = String(projA._id);
  const projBId = String(projB._id);
  const syntheticSecret = `ag_live_${'f'.repeat(48)}`;
  const now = Date.now();
  const docsA: Record<string, any>[] = [];

  // 3 canonical v2 tripwire records (CRITICAL)
  for (let i = 0; i < 3; i++) {
    docsA.push({
      projectId: projAId,
      clientIp: '198.51.100.10',
      method: 'POST',
      endpoint: '/api/login',
      severity: 'CRITICAL',
      attackVector: 'SQL Injection OR 1=1',
      action: 'block',
      summary: 'canonical tripwire block',
      schemaVersion: 2,
      timestamp: new Date(now - i * 1000),
      createdAt: new Date(now - i * 1000)
    });
  }
  // 7 uppercase CRITICAL non-tripwire + 2 lowercase critical
  for (let i = 0; i < 9; i++) {
    docsA.push({
      projectId: projAId,
      clientIp: i === 0 ? syntheticSecret : '198.51.100.11',
      method: 'GET',
      endpoint: i === 0 ? `/api/data?key=${syntheticSecret}` : '/api/data',
      severity: i < 7 ? 'CRITICAL' : 'critical',
      attackVector: i < 5 ? 'SQL Injection OR 1=1' : 'other', // legacy v1 must NOT count as verified tripwire
      action: 'block',
      summary: i === 0 ? `leak ${syntheticSecret}` : 'legacy critical',
      rawBody: i === 0 ? JSON.stringify({ apiKey: syntheticSecret }) : '',
      schemaVersion: 1,
      timestamp: new Date(now - (10 + i) * 1000),
      createdAt: new Date(now - (10 + i) * 1000)
    });
  }
  // 18 HIGH (mix uppercase/lowercase)
  for (let i = 0; i < 18; i++) {
    docsA.push({
      projectId: projAId,
      clientIp: '198.51.100.12',
      method: 'POST',
      endpoint: '/api/search',
      severity: i < 15 ? 'HIGH' : 'high',
      attackVector: i === 0 ? { nested: true } : 'XSS Pattern', // malformed non-string attackVector must not crash $group
      action: 'block',
      summary: 'high event',
      schemaVersion: 1,
      timestamp: new Date(now - (30 + i) * 1000),
      createdAt: new Date(now - (30 + i) * 1000)
    });
  }
  // 30 MEDIUM / LOW
  for (let i = 0; i < 30; i++) {
    docsA.push({
      projectId: projAId,
      clientIp: '198.51.100.13',
      method: 'GET',
      endpoint: '/api/item',
      severity: i % 2 === 0 ? 'MEDIUM' : 'LOW',
      attackVector: 'anomaly',
      action: 'block',
      summary: 'medium/low event',
      schemaVersion: 1,
      timestamp: new Date(now - (60 + i) * 1000),
      createdAt: new Date(now - (60 + i) * 1000)
    });
  }

  // Use raw collection insertMany to include legacy/malformed shapes faithfully
  await ThreatLog.collection.insertMany(docsA);

  const docsB = Array.from({ length: 10 }, (_, i) => ({
    projectId: projBId,
    clientIp: '203.0.113.5',
    method: 'GET',
    endpoint: '/b/secret',
    severity: 'CRITICAL',
    attackVector: 'tenant-b-only',
    action: 'block',
    summary: 'tenant b',
    schemaVersion: 1,
    timestamp: new Date(now - i * 1000),
    createdAt: new Date(now - i * 1000)
  }));
  await ThreatLog.collection.insertMany(docsB);

  const app = createApp();
  server = http.createServer(app);
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const tokenA = signControlPlaneToken(String(tenantA._id));
  const tokenB = signControlPlaneToken(String(tenantB._id));

  // Tenant A aggregation check (>50 docs, independent CRITICAL/HIGH, canonical v2 tripwire only, zero leak)
  const resA = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
    headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projAId }
  });
  assert.equal(resA.status, 200);
  const bodyAText = await resA.text();
  assert.equal(bodyAText.includes(syntheticSecret), false, 'Synthetic credential must not appear in MongoDB telemetry DTO');
  assert.equal(bodyAText.includes('tenant-b-only'), false, 'Tenant B records must never leak to Tenant A');
  const bodyA = JSON.parse(bodyAText);
  assert.equal(bodyA.totalBlocks, 60, `Expected 60 totalBlocks for Tenant A, got ${bodyA.totalBlocks}`);
  assert.equal(bodyA.criticalCount, 12, `Expected 12 criticalCount for Tenant A, got ${bodyA.criticalCount}`);
  assert.equal(bodyA.highCount, 18, `Expected 18 highCount for Tenant A, got ${bodyA.highCount}`);
  assert.equal(bodyA.tripwireCount, 3, `Expected 3 verified tripwireCount for Tenant A, got ${bodyA.tripwireCount}`);
  assert.equal(bodyA.logs.length, 50, 'Latest-50 cap must still apply to returned log list');
  const verifiedLogs = bodyA.logs.filter((l: any) => l.classificationVerified === true);
  assert.equal(verifiedLogs.length, 3, 'Only canonical v2 tripwire records must have classificationVerified=true');

  // Tenant B isolation check
  const resB = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
    headers: { Authorization: `Bearer ${tokenB}`, 'x-project-id': projBId }
  });
  assert.equal(resB.status, 200);
  const bodyB = await resB.json();
  assert.equal(bodyB.totalBlocks, 10);
  assert.equal(bodyB.criticalCount, 10);
  assert.equal(bodyB.highCount, 0);
  assert.equal(bodyB.tripwireCount, 0);
  assert.equal(bodyB.logs.length, 10);

  // Cross-tenant ownership denial check
  const resCross = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
    headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projBId }
  });
  assert.ok(resCross.status === 403 || resCross.status === 404, `Cross-tenant telemetry must be denied, got ${resCross.status}`);

  console.log('🎉 Phase 7A Live Disposable MongoDB Aggregation Suite: PASSED');
} catch (err) {
  console.error('❌ Phase 7A Live Disposable MongoDB Aggregation Suite FAILED:', err);
  process.exitCode = 1;
} finally {
  await cleanup();
}
