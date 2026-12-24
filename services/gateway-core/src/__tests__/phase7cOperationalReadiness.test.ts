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

function getMappedHostPort(containerId: string, internalPort: string): number {
  const output = runDocker(['port', containerId, internalPort]);
  const line = output.split(/\r?\n/)[0]?.trim() || '';
  const match = line.match(/:(\d+)$/);
  if (!match || !match[1]) throw new Error(`No dynamic port for ${containerId}:${internalPort}`);
  return Number(match[1]);
}

function closeServer(srv: http.Server | null): Promise<void> {
  if (!srv || !srv.listening) return Promise.resolve();
  return new Promise((resolve, reject) => srv.close((err) => (err ? reject(err) : resolve())));
}

try {
  runDocker(['info', '--format', '{{.ServerVersion}}']);
} catch (err: any) {
  console.error('Docker unavailable:', err?.message || err);
  process.exit(1);
}

const runId = crypto.randomBytes(6).toString('hex');
const containerName = `aegis-p7c-mongo-${runId}`;
const mongoUser = `p7c_${runId}`;
const mongoPass = crypto.randomBytes(16).toString('hex');
const mongoDb = `aegis_p7c_${runId}`;
const repoRoot = path.resolve(process.cwd(), '..', '..');
const originalCwd = process.cwd();
const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p7c-it-'));

let containerId = '';
let server: http.Server | null = null;
let redisClientRef: any = null;

try {
  containerId = runDocker([
    'run', '-d', '--rm',
    '--name', containerName,
    '-p', '127.0.0.1::27017',
    '-e', `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    '-e', `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    'mongo:7.0'
  ]);
  const mongoPort = getMappedHostPort(containerId, '27017/tcp');
  const testMongoUri = `mongodb://${mongoUser}:${mongoPass}@127.0.0.1:${mongoPort}/${mongoDb}?authSource=admin`;

  process.chdir(isolatedCwd);
  process.env.JWT_SECRET = `p7c_secret_${crypto.randomBytes(24).toString('hex')}`;
  process.env.JWT_ISSUER = 'aegisgate-control-plane';
  process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
  process.env.MONGO_URI = testMongoUri;
  process.env.REDIS_URL = 'redis://127.0.0.1:1';
  process.env.RABBITMQ_URL = 'amqp://127.0.0.1:1';
  process.env.NODE_ENV = 'test';
  process.env.CORS_ALLOWED_ORIGINS = 'https://console.example.com,http://localhost:5173,http://[::1]:5173';

  let ready = false;
  for (let i = 0; i < 40; i++) {
    try {
      await mongoose.connect(testMongoUri, { serverSelectionTimeoutMS: 1000 });
      ready = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  if (!ready) throw new Error('Disposable MongoDB did not become ready.');

  const { redisClient } = await import('../config/redis.js');
  redisClientRef = redisClient;
  redisClient.on('error', () => {});
  const { UserModel } = await import('../models/User.js');
  const { ProjectModel } = await import('../models/project.js');
  const { ThreatLogModel } = await import('../models/threatLog.js');
  const { DeadLetterModel } = await import('../models/deadLetter.js');
  const { signControlPlaneToken } = await import('../utils/jwt.js');
  const { parseAndValidateCorsOrigins } = await import('../config/env.js');
  const { createApp } = await import('../index.js');

  (redisClient as any).get = async () => null;
  (redisClient as any).set = async () => 'OK';
  (redisClient as any).exists = async () => 0;
  (redisClient as any).rateLimitIncr = async () => [1, 1, 60];
  (redisClient as any).eval = async () => [1, 60];
  (redisClient as any).del = async () => 1;

  await ThreatLogModel.createIndexes();
  await DeadLetterModel.createIndexes();

  // Task A: verify unique partial indexes preserved + new compound indexes created
  const threatIdx = await ThreatLogModel.collection.indexes();
  const dlqIdx = await DeadLetterModel.collection.indexes();
  assert.ok(threatIdx.some((i) => i.name === 'uniq_threat_project_event_v2' && i.unique), 'Threat unique index preserved');
  assert.ok(threatIdx.some((i) => i.name === 'idx_threat_project_created_id'), 'Threat compound index exists');
  assert.ok(dlqIdx.some((i) => i.name === 'uniq_dead_letter_id_v2' && i.unique), 'DLQ unique index preserved');
  assert.ok(dlqIdx.some((i) => i.name === 'idx_dlq_project_created_id'), 'DLQ compound index exists');

  const pwHash = await bcrypt.hash('SynthPass!123', 4);
  const tenantA = await UserModel.create({ email: `p7ca-${runId}@example.test`, password: pwHash, role: 'tenant' });
  const tenantB = await UserModel.create({ email: `p7cb-${runId}@example.test`, password: pwHash, role: 'tenant' });
  const projA = await ProjectModel.create({
    developerId: tenantA._id, projectName: 'P7C A',
    apiKeyHash: crypto.randomBytes(32).toString('hex'), apiKeyPrefix: 'ag_live_a', apiKeyLast4: '0001', apiKeyStatus: 'active', apiKeyVersion: 1
  });
  const projB = await ProjectModel.create({
    developerId: tenantB._id, projectName: 'P7C B',
    apiKeyHash: crypto.randomBytes(32).toString('hex'), apiKeyPrefix: 'ag_live_b', apiKeyLast4: '0002', apiKeyStatus: 'active', apiKeyVersion: 1
  });

  const projAId = String(projA._id);
  const projBId = String(projB._id);
  const sameTs = new Date('2026-12-20T12:00:00.000Z');
  const oldTs = new Date(Date.now() - 120 * 86_400_000); // >90 days

  // Insert 10 records with IDENTICAL createdAt for deterministic _id tie-breaking + 5 old records (>90d)
  const threatDocs = [
    ...Array.from({ length: 10 }, (_, i) => ({
      projectId: projAId, clientIp: '198.51.100.1', method: 'POST', endpoint: '/tie',
      severity: i < 3 ? 'CRITICAL' : 'HIGH', attackVector: 'v', summary: `tie-${i}`,
      timestamp: sameTs, createdAt: sameTs
    })),
    ...Array.from({ length: 5 }, (_, i) => ({
      projectId: projAId, clientIp: '198.51.100.2', method: 'GET', endpoint: '/old',
      severity: 'LOW', attackVector: 'old', summary: `old-${i}`,
      timestamp: oldTs, createdAt: oldTs
    })),
    {
      projectId: projBId, clientIp: '203.0.113.1', method: 'GET', endpoint: '/b',
      severity: 'CRITICAL', attackVector: 'b', summary: 'b',
      timestamp: sameTs, createdAt: sameTs
    }
  ];
  await ThreatLogModel.collection.insertMany(threatDocs);

  // Real MongoDB explain('executionStats') WITHOUT any forced index hint!
  const explainThreat: any = await ThreatLogModel.collection
    .find({ projectId: projAId })
    .sort({ createdAt: -1, _id: -1 })
    .limit(50)
    .explain('executionStats');
  const planStr = JSON.stringify(explainThreat.queryPlanner?.winningPlan || {});
  assert.ok(planStr.includes('idx_threat_project_created_id'), `Expected idx_threat_project_created_id in winning plan, got: ${planStr}`);
  assert.equal(planStr.includes('"stage":"SORT"'), false, 'Compound index must eliminate blocking in-memory SORT');
  console.log(`  PASS: Task A ThreatLog explain() uses idx_threat_project_created_id with zero blocking SORT (docsExamined=${explainThreat.executionStats?.totalDocsExamined}, keysExamined=${explainThreat.executionStats?.totalKeysExamined})`);

  // DLQ fixtures across all 6 statuses + identical createdAt
  await DeadLetterModel.collection.insertMany([
    { projectId: projAId, schemaVersion: 2, deadLetterId: `dlq-pend-${runId}`, status: 'pending', replayable: true, replayGeneration: 0, createdAt: sameTs, timestamp: sameTs },
    { projectId: projAId, schemaVersion: 2, deadLetterId: `dlq-retry-${runId}`, status: 'retrying', replayable: true, replayGeneration: 1, createdAt: sameTs, timestamp: sameTs },
    { projectId: projAId, schemaVersion: 2, deadLetterId: `dlq-rep-${runId}`, status: 'replayed', replayable: false, replayGeneration: 1, createdAt: sameTs, timestamp: sameTs },
    { projectId: projAId, schemaVersion: 2, deadLetterId: `dlq-prg-${runId}`, status: 'purged', replayable: false, replayGeneration: 0, createdAt: sameTs, timestamp: sameTs },
    { projectId: null, schemaVersion: 2, deadLetterId: `dlq-q-${runId}`, status: 'quarantined', replayable: false, replayGeneration: 0, createdAt: sameTs, timestamp: sameTs },
    { projectId: projAId, schemaVersion: 1, createdAt: sameTs, timestamp: sameTs } // legacy
  ]);

  // R56: Real MongoDB explain('executionStats') on ACTUAL DLQ listing filter, sort, limit (NO forced hint!)
  const explainDlq: any = await DeadLetterModel.collection
    .find({
      projectId: projAId,
      $or: [
        { status: { $in: ['pending', 'retrying'] } },
        { schemaVersion: { $ne: 2 } }
      ]
    })
    .sort({ createdAt: -1, _id: -1 })
    .limit(50)
    .explain('executionStats');
  const dlqPlanStr = JSON.stringify(explainDlq.queryPlanner?.winningPlan || {});
  assert.ok(dlqPlanStr.includes('idx_dlq_project_created_id'), `Expected idx_dlq_project_created_id in DLQ winning plan, got: ${dlqPlanStr}`);
  assert.equal(dlqPlanStr.includes('"stage":"SORT"'), false, 'DLQ compound index must eliminate blocking in-memory SORT');
  console.log(`  PASS: R56 DLQ explain() uses idx_dlq_project_created_id with zero blocking SORT (docsExamined=${explainDlq.executionStats?.totalDocsExamined}, keysExamined=${explainDlq.executionStats?.totalKeysExamined})`);

  // Task B / R55: Reject ambiguous URI without explicit database name (zero connection attempts)
  let badUriFailed = false;
  try {
    execFileSync(process.execPath, [path.join(repoRoot, 'scripts', 'audit-retention.mjs'), '--json'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, MONGO_URI: `mongodb://${mongoUser}:${mongoPass}@127.0.0.1:${mongoPort}/` },
      cwd: isolatedCwd
    });
  } catch (err: any) {
    badUriFailed = true;
    assert.match(String(err.stderr || ''), /explicitly specify a single database name/i);
  }
  assert.equal(badUriFailed, true, 'audit-retention.mjs must reject URI without explicit database name');

  // Task B: run read-only scripts/audit-retention.mjs and prove ZERO mutations / ZERO index changes
  const preThreatDocs = await ThreatLogModel.collection.find({}).sort({ _id: 1 }).toArray();
  const preDlqDocs = await DeadLetterModel.collection.find({}).sort({ _id: 1 }).toArray();
  const preThreatIndexes = await ThreatLogModel.collection.indexes();
  const preDlqIndexes = await DeadLetterModel.collection.indexes();
  const auditScript = path.join(repoRoot, 'scripts', 'audit-retention.mjs');
  const auditOut = execFileSync(process.execPath, [auditScript, '--threat-days=90', '--json'], {
    encoding: 'utf8',
    env: { ...process.env, MONGO_URI: testMongoUri },
    cwd: isolatedCwd
  });
  const auditReport = JSON.parse(auditOut);
  assert.equal(auditReport.mode, 'read_only_assessment');
  assert.equal(auditReport.consistency, 'sequential_non_transactional_assessment');
  assert.equal(auditReport.incomplete, false);
  assert.equal(auditReport.collections.threat_logs.ttlState, 'disabled');
  assert.equal(auditReport.collections.threat_logs.eligibleOlderThanProposedCutoff, 5);
  assert.equal(auditReport.collections.dead_letters.statusCounts.pending, 1);
  assert.equal(auditReport.collections.dead_letters.statusCounts.retrying, 1);
  assert.equal(auditReport.collections.dead_letters.statusCounts.replayed, 1);
  assert.equal(auditReport.collections.dead_letters.statusCounts.purged, 1);
  assert.equal(auditReport.collections.dead_letters.statusCounts.quarantined, 1);
  assert.equal(auditReport.collections.dead_letters.statusCounts.legacy, 1);
  assert.equal(auditReport.collections.dead_letters.tombstoneCountRetained, 2);
  assert.equal(auditReport.collections.dead_letters.automaticallyDeletablePendingOrRetrying, 0);
  assert.equal(auditOut.includes(projAId), false, 'Retention report must never expose tenant IDs');
  assert.equal(auditOut.includes(mongoPass), false, 'Retention report must never expose DB credentials');
  assert.deepEqual(await ThreatLogModel.collection.find({}).sort({ _id: 1 }).toArray(), preThreatDocs, 'Threat docs must be completely unchanged');
  assert.deepEqual(await DeadLetterModel.collection.find({}).sort({ _id: 1 }).toArray(), preDlqDocs, 'DLQ docs must be completely unchanged');
  assert.deepEqual(await ThreatLogModel.collection.indexes(), preThreatIndexes, 'Threat indexes must be completely unchanged');
  assert.deepEqual(await DeadLetterModel.collection.indexes(), preDlqIndexes, 'DLQ indexes must be completely unchanged');
  // R57: Confirm bounded filtered cursor inventory (never firstBatch-only)
  const auditScriptSrc = fs.readFileSync(auditScript, 'utf8');
  assert.equal(auditScriptSrc.includes('.cursor?.firstBatch'), false, 'audit-retention.mjs must not rely on firstBatch alone');
  assert.match(auditScriptSrc, /listCollections\(\s*\{\s*name:\s*\{\s*\$in:\s*TARGET_COLLECTIONS\s*\}\s*\}/);
  assert.match(auditScriptSrc, /\.maxTimeMS\(QUERY_TIMEOUT_MS\)\s*\.toArray\(\)/);
  assert.match(auditScriptSrc, /multi-host/i, 'Multi-host MongoDB URI limitation must be documented');

  // R57: Unreachable DB must exit nonzero without fabricating zero counts
  let unreachableFailed = false;
  try {
    execFileSync(process.execPath, [auditScript, '--json'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15_000,
      env: { ...process.env, MONGO_URI: 'mongodb://127.0.0.1:1/aegis_unreachable' },
      cwd: isolatedCwd
    });
  } catch (err: any) {
    unreachableFailed = true;
    const out = String(err.stdout || '');
    assert.equal(out.includes('"totalCount": 0'), false, 'Failed inventory must never fabricate zero counts');
  }
  assert.equal(unreachableFailed, true, 'Unreachable DB must exit nonzero');

  console.log('  PASS: Task B/R55/R57 read-only audit-retention.mjs verified (full doc & index equality, URI check, cursor inventory, TTL derived, zero leaks)');

  // Task A & C mounted gateway tests
  const app = createApp();
  server = http.createServer(app);
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const tokenA = signControlPlaneToken(String(tenantA._id));

  // Deterministic ordering with identical createdAt
  const telRes = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
    headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projAId }
  });
  assert.equal(telRes.status, 200);
  const telBody = await telRes.json();
  const tiedIds: string[] = telBody.logs
    .filter((l: any) => String(l.summary || '').startsWith('tie-'))
    .map((l: any) => l._id);
  assert.equal(tiedIds.length, 10);
  const sortedDesc = [...tiedIds].sort((a, b) => (a < b ? 1 : a > b ? -1 : 0));
  assert.deepEqual(tiedIds, sortedDesc, 'Telemetry logs with identical createdAt must sort deterministically by _id desc');
  assert.equal(telBody.totalBlocks, 15);
  assert.equal(telBody.criticalCount, 3);
  assert.equal(telBody.highCount, 7);

  // Task A simulated DB timeout returns explicit 503 analytics_timeout (never fabricated zeros)
  const origAgg = ThreatLogModel.aggregate;
  try {
    (ThreatLogModel as any).aggregate = async () => {
      const e: any = new Error('operation exceeded time limit');
      e.code = 50;
      e.codeName = 'MaxTimeMSExpired';
      throw e;
    };
    const tOutRes = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
      headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projAId }
    });
    assert.equal(tOutRes.status, 503);
    const tOutBody = await tOutRes.json();
    assert.equal(tOutBody.error, 'analytics_timeout');
  } finally {
    (ThreatLogModel as any).aggregate = origAgg;
  }
  console.log('  PASS: Task A deterministic ordering, KPI counts, and explicit 503 timeout verified');

  // R56: Deterministic DLQ ordering, terminal filtering (no replayed/purged), and cross-tenant denial
  const dlqResA = await fetch(`${baseUrl}/api/v1/analytics/dlq`, {
    headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projAId }
  });
  assert.equal(dlqResA.status, 200);
  const dlqRowsA = await dlqResA.json();
  const dlqStatuses = dlqRowsA.map((r: any) => r.status);
  assert.equal(dlqStatuses.includes('replayed'), false, 'Terminal replayed rows must be filtered');
  assert.equal(dlqStatuses.includes('purged'), false, 'Terminal purged rows must be filtered');
  assert.equal(dlqRowsA.length, 3, 'Expected pending + retrying + legacy for Tenant A');
  const dlqIds = dlqRowsA.map((r: any) => r._id);
  assert.deepEqual(dlqIds, [...dlqIds].sort((a, b) => (a < b ? 1 : a > b ? -1 : 0)), 'DLQ rows must sort deterministically by _id desc');

  const dlqCross = await fetch(`${baseUrl}/api/v1/analytics/dlq`, {
    headers: { Authorization: `Bearer ${tokenA}`, 'x-project-id': projBId }
  });
  assert.ok(dlqCross.status === 403 || dlqCross.status === 404, 'Cross-tenant DLQ list must be denied');

  // Task C / R54 strict raw syntax CORS validation & mounted preflight tests
  for (const badOrigin of [
    '*',
    'http://console.example.com',
    'https://u:p@console.example.com',
    'https://console.example.com/path',
    'https://console.example.com?x=1',
    'https://console.example.com/../',
    'https://console.example.com/?',
    'https://console.example.com/#',
    'https:console.example.com',
    'https://console.example.com\\'
  ]) {
    assert.throws(() => parseAndValidateCorsOrigins(badOrigin, true), `Expected rejection for ${badOrigin}`);
  }
  assert.equal(parseAndValidateCorsOrigins('http://[::1]:5173', true).has('http://[::1]:5173'), true);
  assert.equal(parseAndValidateCorsOrigins('https://console.example.com/', true).has('https://console.example.com'), true);

  const okPreflight = await fetch(`${baseUrl}/api/v1/projects`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://console.example.com', 'Access-Control-Request-Method': 'GET' }
  });
  assert.equal(okPreflight.headers.get('access-control-allow-origin'), 'https://console.example.com');
  assert.equal(okPreflight.headers.get('access-control-allow-credentials'), 'true');

  const badPreflight = await fetch(`${baseUrl}/api/v1/projects`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil.example.com', 'Access-Control-Request-Method': 'GET' }
  });
  assert.equal(badPreflight.headers.get('access-control-allow-origin'), null);

  // Auth still enforced independently of allowed CORS origin
  const unauthAllowedOrigin = await fetch(`${baseUrl}/api/v1/projects`, {
    headers: { Origin: 'https://console.example.com' }
  });
  assert.equal(unauthAllowedOrigin.status, 401);
  console.log('  PASS: Task C CORS validation, remote HTTPS preflight, evil origin rejection, and auth independence verified');

  console.log('\n🎉 Phase 7C Live Acceptance Suite: PASSED');
} catch (err) {
  console.error('❌ Phase 7C Live Acceptance Suite FAILED:', err);
  process.exitCode = 1;
} finally {
  await closeServer(server).catch(() => {});
  if (mongoose.connection.readyState !== 0) await mongoose.disconnect().catch(() => {});
  try { redisClientRef?.disconnect(false); } catch { /* ignore */ }
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedCwd, { recursive: true, force: true }); } catch { /* ignore */ }
  if (containerId) {
    try {
      runDocker(['rm', '-f', containerId]);
    } catch (err: any) {
      const msg = String(err?.stderr || err?.message || err);
      if (!msg.includes('No such container')) {
        console.error(`Cleanup error removing ${containerName}:`, msg);
        process.exitCode = 1;
      }
    }
  }
  try {
    const rem = runDocker(['ps', '-a', '--filter', `name=^${containerName}$`, '--format', '{{.Names}}']);
    if (rem.trim().length > 0) {
      console.error(`Cleanup failed: disposable container still exists: ${rem.trim()}`);
      process.exitCode = 1;
    } else {
      console.log(`🧹 Cleaned up Phase 7C disposable MongoDB (${containerName}, remaining=0)`);
    }
  } catch (err: any) {
    console.error(`Cleanup verification failed:`, err?.message || err);
    process.exitCode = 1;
  }
}
