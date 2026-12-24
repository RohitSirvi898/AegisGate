import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import amqplib from 'amqplib';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

import {
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  assertV2Topology,
  buildDeadLetterId,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2,
  EVENT_SCHEMA_VERSION,
  type DeadLetterEnvelopeV2
} from '../utils/eventContract.js';

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainer = `aegis-p5-mongo-${runId}`;
const redisContainer = `aegis-p5-redis-${runId}`;
const rabbitContainer = `aegis-p5-rabbit-${runId}`;
const mongoDbName = `aegis_p5_${runId}`;
const rabbitUser = `p5user_${runId}`;
const rabbitPass = crypto.randomBytes(12).toString('hex');
const redisPass = crypto.randomBytes(12).toString('hex');
const jwtSecret = crypto.randomBytes(32).toString('hex');

const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-p5-${runId}-`));

function docker(args: string[], allowFail = false): string {
  try {
    return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (err: any) {
    if (allowFail) return '';
    throw err;
  }
}

function getHostPort(container: string, containerPort: number): number {
  const out = docker(['port', container, `${containerPort}/tcp`]);
  const first = out.split(/\r?\n/)[0]?.trim() || '';
  const match = first.match(/:(\d+)$/);
  if (!match) throw new Error(`Could not resolve mapped port for ${container}:${containerPort} (${out})`);
  return Number(match[1]);
}

async function waitFor<T>(fn: () => Promise<T>, label: string, timeoutMs = 45_000, intervalMs = 400): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }
  throw new Error(`Timed out waiting for ${label}: ${(lastErr as any)?.message || lastErr}`);
}

async function httpJson(
  baseUrl: string,
  method: string,
  reqPath: string,
  headers: Record<string, string>,
  body?: unknown
): Promise<{ status: number; body: any }> {
  const payload = body !== undefined ? JSON.stringify(body) : undefined;
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers: {
      ...(payload !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    },
    ...(payload !== undefined ? { body: payload } : {})
  });
  const text = await res.text();
  let parsed: any = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // raw text
  }
  return { status: res.status, body: parsed };
}

let server: http.Server | null = null;
let workerProc: ChildProcess | null = null;
let gatewayQueueMod: any = null;
let redisMod: any = null;
let rabbitConn: amqplib.ChannelModel | null = null;

console.log(`🚀 Phase 5 Live Disposable Integration Suite (runId=${runId})\n`);

try {
  // Verify Docker daemon
  docker(['info', '--format', '{{.ServerVersion}}']);

  // Start isolated disposable containers on dynamic loopback ports
  docker(['run', '-d', '--name', mongoContainer, '-p', '127.0.0.1::27017', 'mongo:7.0']);
  docker(['run', '-d', '--name', redisContainer, '-p', '127.0.0.1::6379', 'redis:7.2-alpine', 'redis-server', '--requirepass', redisPass]);
  const rabbitImage = (process.env.PHASE5_RABBITMQ_IMAGE || 'rabbitmq:3.12-alpine').trim();
  docker([
    'run', '-d', '--name', rabbitContainer,
    '-p', '127.0.0.1::5672',
    '-e', `RABBITMQ_DEFAULT_USER=${rabbitUser}`,
    '-e', `RABBITMQ_DEFAULT_PASS=${rabbitPass}`,
    rabbitImage
  ]);

  const mongoPort = getHostPort(mongoContainer, 27017);
  const redisPort = getHostPort(redisContainer, 6379);
  const rabbitPort = getHostPort(rabbitContainer, 5672);

  const mongoUri = `mongodb://127.0.0.1:${mongoPort}/${mongoDbName}`;
  const rabbitUrl = `amqp://${rabbitUser}:${rabbitPass}@127.0.0.1:${rabbitPort}`;

  // Wait for MongoDB, Redis, RabbitMQ
  await waitFor(async () => {
    await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 2_000 });
    await mongoose.connection.db!.admin().ping();
  }, 'MongoDB readiness');

  await waitFor(async () => {
    const conn = await amqplib.connect(rabbitUrl);
    rabbitConn = conn;
  }, 'RabbitMQ readiness');

  // Switch to isolated empty temp dir before importing gateway modules (never loads repo .env)
  process.chdir(isolatedDir);
  process.env.NODE_ENV = 'test';
  process.env.JWT_SECRET = jwtSecret;
  process.env.MONGO_URI = mongoUri;
  process.env.REDIS_URL = `redis://:${redisPass}@127.0.0.1:${redisPort}`;
  delete process.env.REDIS_HOST;
  delete process.env.REDIS_PORT;
  delete process.env.REDIS_PASSWORD;
  process.env.RABBITMQ_URL = rabbitUrl;

  const { createApp } = await import('../index.js');
  gatewayQueueMod = await import('../config/queue.js');
  redisMod = await import('../config/redis.js');
  const { ProjectModel } = await import('../models/project.js');
  const { UserModel } = await import('../models/User.js');
  const { DeadLetterModel } = await import('../models/deadLetter.js');
  const { ThreatLogModel } = await import('../models/threatLog.js');
  const { generateApiKey } = await import('../utils/apiKeys.js');
  const { getJwtConfig } = await import('../config/env.js');

  await waitFor(async () => {
    if (redisMod.redisClient.status === 'wait') {
      await redisMod.redisClient.connect();
    }
    const pong = await redisMod.redisClient.ping();
    if (pong !== 'PONG') throw new Error(`Expected PONG got ${pong}`);
  }, 'Redis readiness');

  // Connect gateway unified confirm publisher to disposable RabbitMQ
  const connected = await gatewayQueueMod.connectRabbitMQ();
  assert.equal(connected, true, 'Gateway publisher must connect to disposable RabbitMQ');

  // Seed two tenants + projects
  const userA = await UserModel.create({
    email: `tenant-a-${runId}@example.test`,
    password: 'NotARealPasswordHash123!',
    role: 'tenant'
  });
  const userB = await UserModel.create({
    email: `tenant-b-${runId}@example.test`,
    password: 'NotARealPasswordHash123!',
    role: 'tenant'
  });
  const ownerA = userA._id;
  const ownerB = userB._id;
  const keyObjA = generateApiKey();
  const keyObjB = generateApiKey();
  const keyA = keyObjA.rawKey;
  const keyB = keyObjB.rawKey;

  const projA = await ProjectModel.create({
    projectName: 'Tenant A P5',
    developerId: ownerA,
    apiKeyHash: keyObjA.keyHash,
    apiKeyPrefix: keyObjA.keyPrefix,
    apiKeyLast4: keyObjA.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: ''
  });
  const projB = await ProjectModel.create({
    projectName: 'Tenant B P5',
    developerId: ownerB,
    apiKeyHash: keyObjB.keyHash,
    apiKeyPrefix: keyObjB.keyPrefix,
    apiKeyLast4: keyObjB.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: ''
  });

  const jwtCfg = getJwtConfig();
  const tokenA = jwt.sign(
    { userId: String(ownerA), role: 'tenant' },
    jwtCfg.secret,
    { algorithm: 'HS256', issuer: jwtCfg.issuer, audience: jwtCfg.audience, expiresIn: '1h' }
  );
  const tokenB = jwt.sign(
    { userId: String(ownerB), role: 'tenant' },
    jwtCfg.secret,
    { algorithm: 'HS256', issuer: jwtCfg.issuer, audience: jwtCfg.audience, expiresIn: '1h' }
  );

  const app = createApp();
  server = http.createServer(app);
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  const gwPort = (server.address() as any).port;
  const gwUrl = `http://127.0.0.1:${gwPort}`;

  let passed = 0;

  // 1. Topology parity & v2 isolation
  const testChan = await rabbitConn!.createConfirmChannel();
  await assertV2Topology(testChan);
  const qAudit = await testChan.checkQueue(AUDIT_QUEUE_V2);
  const qDlq = await testChan.checkQueue(DLX_QUEUE_V2);
  assert.ok(qAudit.queue === AUDIT_QUEUE_V2);
  assert.ok(qDlq.queue === DLX_QUEUE_V2);
  passed += 1;
  console.log('  ✅ 1. v2 topology parity verified on live RabbitMQ 3.12');

  // 2. Confirmed POST /api/v1/analytics/telemetry returns 202 and lands in aegis.audit.v2
  const ingestRes = await httpJson(
    gwUrl,
    'POST',
    '/api/v1/analytics/telemetry',
    { 'X-Aegis-Api-Key': keyA },
    { endpoint: '/orders?secret=1#frag', method: 'POST', rawBody: { ok: true } }
  );
  assert.equal(ingestRes.status, 202, `Expected 202 got ${ingestRes.status}: ${JSON.stringify(ingestRes.body)}`);
  assert.ok(ingestRes.body.eventId);

  const consumed = await waitFor(async () => {
    const m = await testChan.get(AUDIT_QUEUE_V2, { noAck: false });
    if (!m) throw new Error('message not yet in queue');
    return m;
  }, 'telemetry event in audit queue');
  const parsedEvt = JSON.parse(consumed.content.toString('utf8'));
  assert.equal(parsedEvt.schemaVersion, EVENT_SCHEMA_VERSION);
  assert.equal(parsedEvt.eventId, ingestRes.body.eventId);
  assert.equal(parsedEvt.projectId, String(projA._id));
  assert.equal(parsedEvt.path, '/orders');
  testChan.ack(consumed, false);
  passed += 1;
  console.log('  ✅ 2. Confirmed telemetry ingest delivers canonical v2 event (query/fragment stripped)');

  // 3. Unroutable mandatory return on real broker fails confirmation
  const badPub = await new Promise<boolean>((resolve) => {
    let returned = false;
    const pubId = crypto.randomUUID();
    const onRet = (m: any) => {
      if (m?.properties?.headers?.['x-aegis-pub-id'] === pubId) returned = true;
    };
    testChan.on('return', onRet);
    testChan.publish(
      AUDIT_EXCHANGE_V2,
      'unroutable.routing.key',
      Buffer.from('{}'),
      { persistent: true, mandatory: true, headers: { 'x-aegis-pub-id': pubId } },
      (err) => {
        testChan.off('return', onRet);
        resolve(!err && !returned);
      }
    );
  });
  assert.equal(badPub, false, 'Mandatory unroutable publish must NOT report confirmed success');
  passed += 1;
  console.log('  ✅ 3. Real RabbitMQ mandatory return prevents false confirm success');

  // 4. DLQ small queue overflow reject-publish (durable so it works on both RabbitMQ 3.12 and 4.4.2)
  const smallQueue = `aegis.p5.overflow.${runId}`;
  await testChan.assertQueue(smallQueue, {
    durable: true,
    autoDelete: false,
    arguments: { 'x-max-length': 1, 'x-overflow': 'reject-publish' }
  });
  const ok1 = await new Promise<boolean>((resolve) => {
    testChan.sendToQueue(smallQueue, Buffer.from('1'), { persistent: false }, (err) => resolve(!err));
  });
  const ok2 = await new Promise<boolean>((resolve) => {
    testChan.sendToQueue(smallQueue, Buffer.from('2'), { persistent: false }, (err) => resolve(!err));
  });
  assert.equal(ok1, true);
  assert.equal(ok2, false, 'x-overflow=reject-publish must NACK second message when max-length=1');
  passed += 1;
  console.log('  ✅ 4. Real RabbitMQ reject-publish overflow NACK verified');

  // 5. Owner-scoped DLQ list, concurrent replay CAS, replay confirmation, tombstone purge, cross-tenant denial
  await DeadLetterModel.createIndexes();
  await ThreatLogModel.createIndexes();

  const replayEventId = crypto.randomUUID();
  const dlqDocId = buildDeadLetterId(String(projA._id), replayEventId, 0);
  const canonicalEvt = {
    schemaVersion: 2 as const,
    eventId: replayEventId,
    kind: 'security_block' as const,
    requestId: 'req-replay-1',
    projectId: String(projA._id),
    timestamp: new Date().toISOString(),
    clientIp: '198.51.100.10',
    method: 'POST',
    path: '/login',
    statusCode: 403,
    replayGeneration: 0,
    rule: 'SQL Injection OR 1=1',
    attackVector: 'SQL Injection OR 1=1',
    severity: 'HIGH' as const,
    summary: 'Blocked SQLi'
  };
  const dlqDoc = await DeadLetterModel.create({
    schemaVersion: 2,
    deadLetterId: dlqDocId,
    eventId: replayEventId,
    projectId: String(projA._id),
    replayGeneration: 0,
    nextReplayGeneration: 1,
    status: 'pending',
    replayable: true,
    canonicalEvent: canonicalEvt,
    clientIp: canonicalEvt.clientIp,
    endpoint: canonicalEvt.path,
    method: canonicalEvt.method,
    timestamp: new Date(canonicalEvt.timestamp),
    rawBody: '',
    errorReason: 'db_write_failed',
    retryCount: 3
  });

  // Cross-tenant list/retry/purge denied
  const listB = await httpJson(gwUrl, 'GET', '/api/v1/analytics/dlq', {
    Authorization: `Bearer ${tokenB}`,
    'X-Project-Id': String(projB._id)
  });
  assert.equal(listB.status, 200);
  assert.equal(listB.body.length, 0);

  const retryCross = await httpJson(gwUrl, 'POST', `/api/v1/analytics/dlq/${dlqDoc._id}/retry`, {
    Authorization: `Bearer ${tokenB}`,
    'X-Project-Id': String(projB._id)
  });
  assert.equal(retryCross.status, 404);

  // Concurrent replay: exactly one wins 202, other gets 409
  const [r1, r2] = await Promise.all([
    httpJson(gwUrl, 'POST', `/api/v1/analytics/dlq/${dlqDoc._id}/retry`, {
      Authorization: `Bearer ${tokenA}`,
      'X-Project-Id': String(projA._id)
    }),
    httpJson(gwUrl, 'POST', `/api/v1/analytics/dlq/${dlqDoc._id}/retry`, {
      Authorization: `Bearer ${tokenA}`,
      'X-Project-Id': String(projA._id)
    })
  ]);
  const statuses = [r1.status, r2.status].sort();
  assert.deepEqual(statuses, [202, 409], `Expected [202, 409] got ${JSON.stringify(statuses)}`);

  // Drain replayed message and confirm same eventId + replayGeneration=1
  const replayedMsg = await waitFor(async () => {
    const m = await testChan.get(AUDIT_QUEUE_V2, { noAck: false });
    if (!m) throw new Error('replayed message not yet in queue');
    return m;
  }, 'replayed message in audit queue');
  const replayedEvt = JSON.parse(replayedMsg.content.toString('utf8'));
  assert.equal(replayedEvt.eventId, replayEventId);
  assert.equal(replayedEvt.replayGeneration, 1);
  testChan.ack(replayedMsg, false);

  // Verify replayed row is hidden from pending list and cannot be resurrected by upsert
  const listAAfter = await httpJson(gwUrl, 'GET', '/api/v1/analytics/dlq', {
    Authorization: `Bearer ${tokenA}`,
    'X-Project-Id': String(projA._id)
  });
  assert.equal(listAAfter.status, 200);
  assert.equal(listAAfter.body.length, 0);

  // Purge tombstone test
  const purgeEventId = crypto.randomUUID();
  const purgeDlqDoc = await DeadLetterModel.create({
    schemaVersion: 2,
    deadLetterId: buildDeadLetterId(String(projA._id), purgeEventId, 0),
    eventId: purgeEventId,
    projectId: String(projA._id),
    replayGeneration: 0,
    nextReplayGeneration: 1,
    status: 'pending',
    replayable: true,
    canonicalEvent: { ...canonicalEvt, eventId: purgeEventId },
    clientIp: canonicalEvt.clientIp,
    endpoint: '/purge',
    method: 'POST',
    timestamp: new Date(),
    rawBody: '',
    errorReason: 'db_write_failed',
    retryCount: 3
  });
  const purgeRes = await httpJson(gwUrl, 'DELETE', `/api/v1/analytics/dlq/${purgeDlqDoc._id}`, {
    Authorization: `Bearer ${tokenA}`,
    'X-Project-Id': String(projA._id)
  });
  assert.equal(purgeRes.status, 200);
  const tomb = await DeadLetterModel.findById(purgeDlqDoc._id).lean();
  assert.equal(tomb?.status, 'purged', 'v2 purge must retain tombstone');
  passed += 1;
  console.log('  ✅ 5. Owner-scoped DLQ list, concurrent CAS replay (202/409), cross-tenant denial, and purge tombstone verified');

  // 6. Legacy row remains non-retryable (503 retry_unavailable)
  const legacyDoc = await DeadLetterModel.create({
    projectId: String(projA._id),
    clientIp: '1.2.3.4',
    endpoint: '/legacy',
    method: 'POST',
    rawBody: 'legacy',
    errorReason: 'Legacy error',
    retryCount: 3
  });
  const legacyRetry = await httpJson(gwUrl, 'POST', `/api/v1/analytics/dlq/${legacyDoc._id}/retry`, {
    Authorization: `Bearer ${tokenA}`,
    'X-Project-Id': String(projA._id)
  });
  assert.equal(legacyRetry.status, 503);
  assert.equal(legacyRetry.body.error, 'retry_unavailable');
  passed += 1;
  console.log('  ✅ 6. Legacy DLQ row remains safely non-retryable (503 retry_unavailable)');

  // 7. R41: Start ACTUAL production async-audit-worker process against disposable RabbitMQ & MongoDB
  const workerEntry = path.resolve(originalCwd, '../async-audit-worker/dist/index.js');
  if (!fs.existsSync(workerEntry)) {
    throw new Error(`Worker build missing at ${workerEntry}. Run npm run build in services/async-audit-worker first.`);
  }
  workerProc = spawn(process.execPath, [workerEntry], {
    cwd: isolatedDir,
    env: {
      PATH: process.env.PATH || '',
      SystemRoot: process.env.SystemRoot || '',
      NODE_ENV: 'test',
      MONGO_URI: mongoUri,
      RABBITMQ_URL: rabbitUrl,
      WORKER_BATCH_FLUSH_MS: '100',
      WORKER_BATCH_SIZE: '5',
      WORKER_PREFETCH: '20'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let workerLogs = '';
  workerProc.stdout?.on('data', (chunk) => { workerLogs += chunk.toString('utf8'); });
  workerProc.stderr?.on('data', (chunk) => { workerLogs += chunk.toString('utf8'); });

  await waitFor(async () => {
    if (!/fully online/i.test(workerLogs)) {
      throw new Error(`Worker not online yet (logs=${workerLogs.slice(-200)})`);
    }
  }, 'production AuditWorkerRuntime startup');

  // Ensure gateway publisher is connected for live worker ingestion check
  const wIngestRes = await httpJson(
    gwUrl,
    'POST',
    '/api/v1/analytics/telemetry',
    { 'X-Aegis-Api-Key': keyA },
    { endpoint: '/live-worker?secret=abc#frag', method: 'POST', rawBody: { ok: true } }
  );
  assert.equal(wIngestRes.status, 202);
  const wEventId = wIngestRes.body.eventId;

  const auditColl = mongoose.connection.db!.collection('audit_logs');
  await waitFor(async () => {
    const found = await auditColl.findOne({ projectId: String(projA._id), eventId: wEventId });
    if (!found) throw new Error('audit log not yet persisted by worker');
    assert.equal(found.path, '/live-worker');
    return found;
  }, 'live worker audit persistence');

  // Exact original canonical event published twice directly to audit queue (not reconstructed from MongoDB)
  const exactEventId = crypto.randomUUID();
  const exactEvent = {
    schemaVersion: 2 as const,
    eventId: exactEventId,
    kind: 'telemetry_ingest' as const,
    requestId: 'req-exact-dup-1',
    projectId: String(projA._id),
    timestamp: new Date().toISOString(),
    clientIp: '198.51.100.55',
    method: 'POST',
    path: '/exact-dup',
    statusCode: 202,
    replayGeneration: 0,
    bodyPreview: '{"dup":true}'
  };
  const exactBuf = Buffer.from(JSON.stringify(exactEvent), 'utf8');
  testChan.publish(AUDIT_EXCHANGE_V2, AUDIT_ROUTING_KEY_V2, exactBuf, {
    persistent: true, mandatory: true, messageId: exactEventId, contentType: 'application/json'
  });
  await waitFor(async () => {
    const found = await auditColl.findOne({ projectId: String(projA._id), eventId: exactEventId });
    if (!found) throw new Error('first exact event not persisted yet');
    return found;
  }, 'first exact canonical event persistence');

  // Re-publish exact original bytes, then wait for a sentinel event to guarantee the duplicate was processed
  testChan.publish(AUDIT_EXCHANGE_V2, AUDIT_ROUTING_KEY_V2, exactBuf, {
    persistent: true, mandatory: true, messageId: exactEventId, contentType: 'application/json'
  });
  const sentinelEventId = crypto.randomUUID();
  testChan.publish(
    AUDIT_EXCHANGE_V2,
    AUDIT_ROUTING_KEY_V2,
    Buffer.from(JSON.stringify({ ...exactEvent, eventId: sentinelEventId, path: '/sentinel' }), 'utf8'),
    { persistent: true, mandatory: true, messageId: sentinelEventId, contentType: 'application/json' }
  );
  await waitFor(async () => {
    const found = await auditColl.findOne({ projectId: String(projA._id), eventId: sentinelEventId });
    if (!found) throw new Error('sentinel event not persisted yet');
    return found;
  }, 'sentinel barrier persistence after duplicate delivery');

  const auditCount = await auditColl.countDocuments({ projectId: String(projA._id), eventId: exactEventId });
  assert.equal(auditCount, 1, 'Duplicate exact canonical event must persist exactly 1 audit record');

  // Malformed main-queue poison message -> confirmed broker DLQ quarantine envelope -> bridge -> MongoDB quarantine
  const poisonRaw = '{malformed-secret-ag_live_' + 'f'.repeat(64);
  const expectedPoisonDigest = crypto.createHash('sha256').update(Buffer.from(poisonRaw, 'utf8')).digest('hex');
  testChan.publish(
    AUDIT_EXCHANGE_V2,
    AUDIT_ROUTING_KEY_V2,
    Buffer.from(poisonRaw, 'utf8'),
    { persistent: true, mandatory: true, contentType: 'application/json' }
  );
  await waitFor(async () => {
    const qDoc = await DeadLetterModel.findOne({ deadLetterId: `quarantine:${expectedPoisonDigest}` }).lean();
    if (!qDoc) throw new Error('quarantine record not yet materialized via broker DLQ bridge');
    assert.equal(qDoc.projectId, null);
    assert.equal(qDoc.status, 'quarantined');
    assert.equal(qDoc.replayable, false);
    assert.equal(qDoc.rawBody, '');
    return qDoc;
  }, 'live poison-message broker DLQ -> MongoDB quarantine');

  // Valid exhausted dead-letter envelope published to broker DLQ -> bridge -> tenant DLQ list -> replay -> audit+threat
  const bridgeEventId = crypto.randomUUID();
  const bridgeDlqEnv: DeadLetterEnvelopeV2 = {
    schemaVersion: 2,
    envelopeType: 'dead_letter',
    deadLetterId: buildDeadLetterId(String(projA._id), bridgeEventId, 0),
    eventId: bridgeEventId,
    projectId: String(projA._id),
    replayGeneration: 0,
    terminalReason: 'db_write_failed',
    attempts: 3,
    failedAt: new Date().toISOString(),
    event: {
      schemaVersion: 2,
      eventId: bridgeEventId,
      kind: 'security_block',
      requestId: 'req-bridge-1',
      projectId: String(projA._id),
      timestamp: new Date().toISOString(),
      clientIp: '198.51.100.77',
      method: 'POST',
      path: '/attack',
      statusCode: 403,
      replayGeneration: 0,
      rule: 'XSS Script Tag',
      attackVector: 'XSS Script Tag',
      severity: 'HIGH',
      summary: 'Blocked XSS'
    }
  };
  testChan.publish(
    DLX_EXCHANGE_V2,
    DLX_ROUTING_KEY_V2,
    Buffer.from(JSON.stringify(bridgeDlqEnv), 'utf8'),
    { persistent: true, mandatory: true, messageId: bridgeDlqEnv.deadLetterId, contentType: 'application/json' }
  );
  const bridgedDoc = await waitFor(async () => {
    const res = await httpJson(gwUrl, 'GET', '/api/v1/analytics/dlq', {
      Authorization: `Bearer ${tokenA}`,
      'X-Project-Id': String(projA._id)
    });
    if (res.status !== 200 || !Array.isArray(res.body)) {
      throw new Error('DLQ list unavailable');
    }
    const target = res.body.find((r: any) => r.endpoint === '/attack' && r.status === 'pending');
    if (!target) {
      throw new Error('specific bridged DLQ record (/attack) not yet visible to tenant A');
    }
    return target;
  }, 'specific bridge materialization (/attack) in tenant DLQ list');
  const bridgedId = bridgedDoc._id;
  const replayOk = await httpJson(gwUrl, 'POST', `/api/v1/analytics/dlq/${bridgedId}/retry`, {
    Authorization: `Bearer ${tokenA}`,
    'X-Project-Id': String(projA._id)
  });
  assert.equal(replayOk.status, 202);
  await waitFor(async () => {
    const aDoc = await auditColl.findOne({ projectId: String(projA._id), eventId: bridgeEventId });
    const tDoc = await ThreatLogModel.findOne({ projectId: String(projA._id), eventId: bridgeEventId }).lean();
    if (!aDoc || !tDoc) throw new Error('replayed event not yet persisted by live worker');
    return true;
  }, 'replayed event persistence in audit_logs + threat_logs');

  // Tombstone redelivery: re-publishing purged event's DLQ envelope cannot resurrect it
  const tombRedeliverEnv: DeadLetterEnvelopeV2 = {
    schemaVersion: 2,
    envelopeType: 'dead_letter',
    deadLetterId: buildDeadLetterId(String(projA._id), purgeEventId, 0),
    eventId: purgeEventId,
    projectId: String(projA._id),
    replayGeneration: 0,
    terminalReason: 'db_write_failed',
    attempts: 3,
    failedAt: new Date().toISOString(),
    event: { ...canonicalEvt, eventId: purgeEventId }
  };
  testChan.publish(DLX_EXCHANGE_V2, DLX_ROUTING_KEY_V2, Buffer.from(JSON.stringify(tombRedeliverEnv), 'utf8'), {
    persistent: true, mandatory: true, messageId: tombRedeliverEnv.deadLetterId, contentType: 'application/json'
  });
  const dlqSentinelEventId = crypto.randomUUID();
  const dlqSentinelEnv: DeadLetterEnvelopeV2 = {
    ...tombRedeliverEnv,
    deadLetterId: buildDeadLetterId(String(projA._id), dlqSentinelEventId, 0),
    eventId: dlqSentinelEventId,
    event: { ...canonicalEvt, eventId: dlqSentinelEventId, path: '/dlq-sentinel' }
  };
  testChan.publish(DLX_EXCHANGE_V2, DLX_ROUTING_KEY_V2, Buffer.from(JSON.stringify(dlqSentinelEnv), 'utf8'), {
    persistent: true, mandatory: true, messageId: dlqSentinelEnv.deadLetterId, contentType: 'application/json'
  });
  await waitFor(async () => {
    const sDoc = await DeadLetterModel.findOne({ deadLetterId: dlqSentinelEnv.deadLetterId }).lean();
    if (!sDoc) throw new Error('DLQ sentinel not yet processed');
    return sDoc;
  }, 'DLQ sentinel barrier after tombstone redelivery');
  const stillPurged = await DeadLetterModel.findById(purgeDlqDoc._id).lean();
  assert.equal(stillPurged?.status, 'purged', 'Bridge redelivery must not resurrect tombstoned purged record');

  // Worker restart & recovery: stop worker, publish event, restart worker, verify persistence
  workerProc.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => resolve(), 3_000);
    workerProc!.once('exit', () => { clearTimeout(t); resolve(); });
  });

  const restartEventId = crypto.randomUUID();
  testChan.publish(
    AUDIT_EXCHANGE_V2,
    AUDIT_ROUTING_KEY_V2,
    Buffer.from(JSON.stringify({ ...exactEvent, eventId: restartEventId, path: '/after-restart' }), 'utf8'),
    { persistent: true, mandatory: true, messageId: restartEventId, contentType: 'application/json' }
  );

  let restartLogs = '';
  workerProc = spawn(process.execPath, [workerEntry], {
    cwd: isolatedDir,
    env: {
      PATH: process.env.PATH || '',
      SystemRoot: process.env.SystemRoot || '',
      NODE_ENV: 'test',
      MONGO_URI: mongoUri,
      RABBITMQ_URL: rabbitUrl,
      WORKER_BATCH_FLUSH_MS: '100',
      WORKER_BATCH_SIZE: '5',
      WORKER_PREFETCH: '20'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  workerProc.stdout?.on('data', (chunk) => { restartLogs += chunk.toString('utf8'); });
  workerProc.stderr?.on('data', (chunk) => { restartLogs += chunk.toString('utf8'); });
  await waitFor(async () => {
    if (!/fully online/i.test(restartLogs)) throw new Error('restarted worker not online yet');
  }, 'restarted AuditWorkerRuntime online');
  await waitFor(async () => {
    const found = await auditColl.findOne({ projectId: String(projA._id), eventId: restartEventId });
    if (!found) throw new Error('post-restart event not yet persisted');
    return found;
  }, 'post-restart event persistence');

  passed += 1;
  console.log('  ✅ 7. Production AuditWorkerRuntime verified live: ingest, exact dup+sentinel, poison DLQ quarantine, specific bridge replay, tombstone non-resurrection, and worker restart recovery');

  // 8. Confirm broker unavailability returns 503 on POST /analytics/telemetry (no fake 202)
  await gatewayQueueMod.shutdownQueue(500);
  const unavailRes = await httpJson(
    gwUrl,
    'POST',
    '/api/v1/analytics/telemetry',
    { 'X-Aegis-Api-Key': keyA },
    { endpoint: '/down', method: 'POST' }
  );
  assert.equal(unavailRes.status, 503);
  assert.equal(unavailRes.body.success, false);
  passed += 1;
  console.log('  ✅ 8. POST /api/v1/analytics/telemetry returns 503 when broker is unavailable');

  await testChan.close().catch(() => {});

  console.log(`\n🎉 Phase 5 Live Disposable Integration Suite PASSED (${passed}/8)!`);
} catch (err: any) {
  console.error('❌ Phase 5 Live Integration FAILED:', err?.message || err);
  process.exitCode = 1;
} finally {
  if (workerProc && workerProc.exitCode === null) {
    workerProc.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        try { workerProc?.kill('SIGKILL'); } catch { /* ignore */ }
        resolve();
      }, 3_000);
      workerProc!.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }
  if (server) {
    await new Promise<void>((r) => server!.close(() => r()));
  }
  if (gatewayQueueMod) {
    await gatewayQueueMod.shutdownQueue(500).catch(() => {});
  }
  const connToClose = rabbitConn as amqplib.ChannelModel | null;
  if (connToClose) {
    await connToClose.close().catch(() => {});
  }
  if (redisMod?.redisClient) {
    try {
      redisMod.redisClient.disconnect();
    } catch {
      // ignore
    }
  }
  await mongoose.disconnect().catch(() => {});

  const cleanupTargets = [mongoContainer, redisContainer, rabbitContainer];
  const rmOut = docker(['rm', '-f', '-v', ...cleanupTargets], true);
  console.log(`🧹 Cleaned up disposable containers: ${cleanupTargets.join(', ')} (out=${rmOut ? 'ok' : 'none'})`);

  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
