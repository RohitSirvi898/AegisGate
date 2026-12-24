import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import amqplib from 'amqplib';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

import {
  assertV2Topology,
  buildDeadLetterId,
  EVENT_SCHEMA_VERSION
} from '../utils/eventContract.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '../../../..');
const workerEntry = path.join(repoRoot, 'services', 'async-audit-worker', 'dist', 'index.js');

const runId = crypto.randomBytes(6).toString('hex');
const mongoContainer = `aegis-p8-mongo-${runId}`;
const redisContainer = `aegis-p8-redis-${runId}`;
const rabbitContainer = `aegis-p8-rabbit-${runId}`;
const createdContainers: string[] = [];
const mongoDbName = `aegis_p8_${runId}`;
const rabbitUser = `p8user_${runId}`;
const rabbitPass = crypto.randomBytes(12).toString('hex');
const redisPass = crypto.randomBytes(12).toString('hex');
const jwtSecret = crypto.randomBytes(32).toString('hex');
const syntheticSecret = `sk_live_synthetic_p8_${crypto.randomBytes(10).toString('hex')}`;

const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-p8-deliv-${runId}-`));

function docker(args: string[], timeoutMs = 60_000): string {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: timeoutMs
  }).trim();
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
  throw new Error(`Timed out waiting for ${label}: ${(lastErr as Error)?.message || String(lastErr)}`);
}

async function httpJson(
  baseUrl: string,
  method: string,
  reqPath: string,
  headers: Record<string, string>,
  body?: unknown
): Promise<{ status: number; body: Record<string, any> }> {
  const payload = body !== undefined ? JSON.stringify(body) : undefined;
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers: {
      ...(payload !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    },
    ...(payload !== undefined ? { body: payload } : {}),
    signal: AbortSignal.timeout(10_000)
  });
  const text = await res.text();
  let parsed: Record<string, any> = { raw: text };
  try {
    const json: unknown = JSON.parse(text);
    if (json && typeof json === 'object' && !Array.isArray(json)) {
      parsed = json as Record<string, any>;
    }
  } catch {
    // keep raw text wrapper
  }
  return { status: res.status, body: parsed };
}

function closeServer(srv: http.Server | null): Promise<void> {
  return new Promise((resolve) => {
    if (!srv) return resolve();
    srv.close(() => resolve());
    srv.closeAllConnections?.();
  });
}

async function pickFreePort(): Promise<number> {
  const srv = http.createServer();
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  await closeServer(srv);
  return port;
}

const resources: {
  rabbitConn: amqplib.ChannelModel | null;
} = { rabbitConn: null };

let gatewayServer: http.Server | null = null;
let upstreamServer: http.Server | null = null;
let workerProc: ChildProcess | null = null;
let gatewayQueueMod: typeof import('../config/queue.js') | null = null;
let redisMod: typeof import('../config/redis.js') | null = null;

console.log(`🚀 Phase 8 Task C — Live Broker Recovery, Tripwire & Ambiguous Replay Suite (runId=${runId})\n`);

try {
  docker(['info', '--format', '{{.ServerVersion}}'], 10_000);
  assert.ok(fs.existsSync(workerEntry), `Worker dist entry missing at ${workerEntry}; build async-audit-worker first`);

  docker(['run', '-d', '--name', mongoContainer, '-p', '127.0.0.1::27017', 'mongo:7.0']);
  createdContainers.push(mongoContainer);

  docker(['run', '-d', '--name', redisContainer, '-p', '127.0.0.1::6379', 'redis:7.2-alpine', 'redis-server', '--requirepass', redisPass]);
  createdContainers.push(redisContainer);

  const rabbitImage = (process.env.PHASE8_RABBITMQ_IMAGE || 'rabbitmq:3.12-alpine').trim();
  const rabbitPort = await pickFreePort();
  docker([
    'run', '-d', '--name', rabbitContainer,
    '-p', `127.0.0.1:${rabbitPort}:5672`,
    '-e', `RABBITMQ_DEFAULT_USER=${rabbitUser}`,
    '-e', `RABBITMQ_DEFAULT_PASS=${rabbitPass}`,
    rabbitImage
  ]);
  createdContainers.push(rabbitContainer);

  const mongoPort = getHostPort(mongoContainer, 27017);
  const redisPort = getHostPort(redisContainer, 6379);
  const mongoUri = `mongodb://127.0.0.1:${mongoPort}/${mongoDbName}`;
  const rabbitUrl = `amqp://${rabbitUser}:${rabbitPass}@127.0.0.1:${rabbitPort}`;

  await waitFor(async () => {
    await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 2_000 });
    await mongoose.connection.db!.admin().ping();
  }, 'MongoDB readiness');

  await waitFor(async () => {
    const conn = await amqplib.connect(rabbitUrl);
    const ch = await conn.createConfirmChannel();
    await assertV2Topology(ch);
    await ch.close();
    resources.rabbitConn = conn;
  }, 'RabbitMQ readiness & topology');

  let upstreamHits = 0;
  upstreamServer = http.createServer((_req, res) => {
    upstreamHits += 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, upstreamHits }));
  });
  await new Promise<void>((resolve) => upstreamServer!.listen(0, '127.0.0.1', resolve));
  const upAddr = upstreamServer.address();
  const upstreamPort = typeof upAddr === 'object' && upAddr ? upAddr.port : 0;

  process.chdir(isolatedDir);
  process.env.NODE_ENV = 'test';
  process.env.JWT_SECRET = jwtSecret;
  process.env.MONGO_URI = mongoUri;
  process.env.REDIS_URL = `redis://:${redisPass}@127.0.0.1:${redisPort}`;
  delete process.env.REDIS_HOST;
  delete process.env.REDIS_PORT;
  delete process.env.REDIS_PASSWORD;
  process.env.RABBITMQ_URL = rabbitUrl;
  process.env.RABBITMQ_RECONNECT_BASE_MS = '250';
  process.env.RABBITMQ_RECONNECT_MAX_MS = '1000';

  const { createApp } = await import('../index.js');
  gatewayQueueMod = await import('../config/queue.js');
  redisMod = await import('../config/redis.js');
  const { ProjectModel } = await import('../models/project.js');
  const { UserModel } = await import('../models/User.js');
  const { DeadLetterModel } = await import('../models/deadLetter.js');
  const { ThreatLogModel } = await import('../models/threatLog.js');
  const { generateApiKey } = await import('../utils/apiKeys.js');
  const { getJwtConfig } = await import('../config/env.js');
  const { createSsrfSafeHttpAgent, createSsrfSafeLookup } = await import('../utils/ssrf.js');

  await waitFor(async () => {
    if (redisMod!.redisClient.status === 'wait') {
      await redisMod!.redisClient.connect();
    }
    const pong = await redisMod!.redisClient.ping();
    if (pong !== 'PONG') throw new Error(`Expected PONG got ${pong}`);
  }, 'Redis readiness');

  const connected = await gatewayQueueMod.connectRabbitMQ();
  assert.equal(connected, true, 'Gateway publisher must connect to disposable RabbitMQ');

  await Promise.all([DeadLetterModel.createIndexes(), ThreatLogModel.createIndexes()]);

  const userA = await UserModel.create({
    email: `p8-tenant-a-${runId}@example.test`,
    password: 'NotARealPasswordHash123!',
    role: 'tenant'
  });
  const userB = await UserModel.create({
    email: `p8-tenant-b-${runId}@example.test`,
    password: 'NotARealPasswordHash123!',
    role: 'tenant'
  });
  const keyObjA = generateApiKey();
  const projA = await ProjectModel.create({
    projectName: 'Tenant A P8',
    developerId: userA._id,
    apiKeyHash: keyObjA.keyHash,
    apiKeyPrefix: keyObjA.keyPrefix,
    apiKeyLast4: keyObjA.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://p8-delivery.test:${upstreamPort}`
  });
  const projAId = String(projA._id);

  const jwtCfg = getJwtConfig();
  const tokenA = jwt.sign(
    { userId: String(userA._id), role: 'tenant' },
    jwtCfg.secret,
    { algorithm: 'HS256', issuer: jwtCfg.issuer, audience: jwtCfg.audience, expiresIn: '1h' }
  );
  const tokenB = jwt.sign(
    { userId: String(userB._id), role: 'tenant' },
    jwtCfg.secret,
    { algorithm: 'HS256', issuer: jwtCfg.issuer, audience: jwtCfg.audience, expiresIn: '1h' }
  );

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
  const workerPid = workerProc.pid;
  assert.ok(workerPid, 'Worker child process must start');

  const testDnsOptions = {
    resolver: async () => [{ address: '127.0.0.1', family: 4 as const }],
    isAllowedAddress: (addr: string, host: string) =>
      addr === '127.0.0.1' && (host === '127.0.0.1' || host === 'p8-delivery.test')
  };
  const app = createApp({
    testValidateTarget: (url: string) => {
      const u = new URL(url);
      return { valid: true, canonicalUrl: url, protocol: u.protocol, hostname: u.hostname, port: Number(u.port || 80) };
    },
    testHttpAgent: createSsrfSafeHttpAgent({
      keepAlive: true,
      lookup: createSsrfSafeLookup(testDnsOptions)
    }),
    testDnsOptions
  });
  gatewayServer = http.createServer(app);
  await new Promise<void>((resolve) => gatewayServer!.listen(0, '127.0.0.1', resolve));
  const gwAddr = gatewayServer.address();
  const gwPort = typeof gwAddr === 'object' && gwAddr ? gwAddr.port : 0;
  const gwUrl = `http://127.0.0.1:${gwPort}`;

  const auditLogs = mongoose.connection.db!.collection('audit_logs');

  await waitFor(async () => {
    const ch = await resources.rabbitConn!.createChannel();
    const info = await ch.checkQueue('aegis.audit.v2');
    await ch.close();
    if (info.consumerCount < 1) throw new Error('worker consumer not attached yet');
  }, 'worker attached to aegis.audit.v2');

  const sendSentinelAndWait = async (label: string): Promise<string> => {
    const res = await httpJson(
      gwUrl, 'POST', '/api/v1/analytics/telemetry',
      { 'X-Aegis-Api-Key': keyObjA.rawKey },
      { endpoint: `/p8/sentinel/${label}`, method: 'POST', rawBody: { sentinel: label } }
    );
    assert.equal(res.status, 202, `Sentinel ${label} must return 202, got ${res.status}`);
    const eventId = String(res.body.eventId);
    await waitFor(async () => {
      const doc = await auditLogs.findOne({ eventId });
      if (!doc) throw new Error(`sentinel ${label} not persisted yet`);
    }, `sentinel ${label} persisted`, 45_000, 300);
    return eventId;
  };

  // -------------------------------------------------------------------------
  // C1: Real broker stop/start AUTOMATIC recovery + bounded outage + exact dedup
  // -------------------------------------------------------------------------
  const c1Pre = await httpJson(
    gwUrl, 'POST', '/api/v1/analytics/telemetry',
    { 'X-Aegis-Api-Key': keyObjA.rawKey },
    { endpoint: '/p8/pre-outage', method: 'POST', rawBody: { step: 'pre' } }
  );
  assert.equal(c1Pre.status, 202, `Expected 202 pre-outage got ${c1Pre.status}`);
  await waitFor(async () => {
    const doc = await auditLogs.findOne({ eventId: String(c1Pre.body.eventId) });
    if (!doc) throw new Error('pre-outage event not yet persisted in audit_logs');
  }, 'pre-outage event persisted');

  // Capture exact canonical pre-outage event for real duplicate redelivery after recovery
  const preDoc = await auditLogs.findOne({ eventId: String(c1Pre.body.eventId) });
  assert.ok(preDoc, 'preDoc must exist');

  docker(['stop', rabbitContainer], 30_000);
  await waitFor(async () => {
    if (gatewayQueueMod!.isQueuePublisherReady()) throw new Error('publisher still thinks it is ready');
  }, 'gateway detects broker disconnect', 15_000, 200);

  const c1Outage = await httpJson(
    gwUrl, 'POST', '/api/v1/analytics/telemetry',
    { 'X-Aegis-Api-Key': keyObjA.rawKey },
    { endpoint: '/p8/during-outage', method: 'POST', rawBody: { step: 'outage' } }
  );
  assert.equal(c1Outage.status, 503, `Expected 503 fail-closed during broker outage, got ${c1Outage.status}`);
  const outageSnap = gatewayQueueMod.getPublisherSnapshot();
  assert.ok(outageSnap.pendingCount >= 0 && outageSnap.pendingBytes >= 0, 'Publisher counters must remain valid and bounded during outage');

  // Restart broker on the same port; DO NOT manually call connectRabbitMQ() — prove AUTOMATIC recovery!
  docker(['start', rabbitContainer], 30_000);
  await waitFor(async () => {
    if (!gatewayQueueMod!.isQueuePublisherReady()) throw new Error('gateway publisher has not automatically reconnected yet');
  }, 'gateway publisher AUTOMATIC reconnect', 60_000, 500);

  assert.equal(workerProc.pid, workerPid, 'Worker PID must not change across broker outage');
  assert.equal(workerProc.exitCode, null, 'Worker process must remain alive without restart');

  // Tap the already-reconnected live publish channel solely to capture the exact bytes published for c1Post.
  const capturedPublishes: Array<{ exchange: string; routingKey: string; content: Buffer }> = [];
  const activePubChan = gatewayQueueMod.getRabbitChannel();
  assert.ok(activePubChan, 'Active RabbitMQ publish channel must exist after automatic recovery');
  const origPubFn = activePubChan.publish.bind(activePubChan);
  activePubChan.publish = (
    ex: string,
    rk: string,
    content: Buffer,
    opts: amqplib.Options.Publish,
    cb?: (err: unknown, ok?: unknown) => void
  ) => {
    capturedPublishes.push({ exchange: ex, routingKey: rk, content: Buffer.from(content) });
    return origPubFn(ex, rk, content, opts, cb);
  };

  let c1Post: { status: number; body: Record<string, any> };
  try {
    c1Post = await httpJson(
      gwUrl, 'POST', '/api/v1/analytics/telemetry',
      { 'X-Aegis-Api-Key': keyObjA.rawKey },
      { endpoint: '/p8/post-recovery', method: 'POST', rawBody: { step: 'post' } }
    );
  } finally {
    activePubChan.publish = origPubFn;
  }
  assert.equal(c1Post.status, 202, `Expected 202 post-recovery got ${c1Post.status}`);
  const c1PostEventId = String(c1Post.body.eventId);
  const originalPublish = capturedPublishes.find((p) => {
    try {
      const parsed = JSON.parse(p.content.toString('utf8')) as { eventId?: string };
      return parsed.eventId === c1PostEventId;
    } catch {
      return false;
    }
  });
  assert.ok(originalPublish, `Must capture exact originally published bytes for eventId=${c1PostEventId}`);
  const originalBytes = originalPublish.content;

  await waitFor(async () => {
    const doc = await auditLogs.findOne({ eventId: c1PostEventId });
    if (!doc) throw new Error('post-recovery event not yet persisted in audit_logs');
  }, 'post-recovery event persisted by same worker process', 60_000, 500);

  const firstPersistedDoc = await auditLogs.findOne({ eventId: c1PostEventId });
  assert.ok(firstPersistedDoc, 'firstPersistedDoc must exist in audit_logs');
  const firstFingerprint = String(firstPersistedDoc.contentFingerprint || '');
  assert.ok(firstFingerprint.length > 0, 'Persisted audit record must contain contentFingerprint');

  // Republish the EXACT originally published canonical event bytes + sentinel barrier
  const postDupConn = await amqplib.connect(rabbitUrl);
  try {
    const dupCh = await postDupConn.createConfirmChannel();
    await new Promise<void>((resolve, reject) => {
      dupCh.publish(
        originalPublish.exchange,
        originalPublish.routingKey,
        originalBytes,
        { persistent: true, mandatory: true },
        (err) => (err ? reject(err) : resolve())
      );
    });
    await dupCh.close();
  } finally {
    await postDupConn.close();
  }
  await sendSentinelAndWait('c1-dedup');

  const postDupCount = await auditLogs.countDocuments({ eventId: c1PostEventId });
  assert.equal(postDupCount, 1, `Exact-byte duplicate redelivery must stay idempotent (got ${postDupCount})`);
  const afterDupDoc = await auditLogs.findOne({ eventId: c1PostEventId });
  assert.equal(String(afterDupDoc?.contentFingerprint || ''), firstFingerprint, 'Content fingerprint must remain identical after exact-byte redelivery');
  const conflictDlqCount = await DeadLetterModel.countDocuments({ projectId: projAId, eventId: c1PostEventId });
  assert.equal(conflictDlqCount, 0, `Exact-byte duplicate must NOT create an identity-conflict DLQ record (got ${conflictDlqCount})`);
  console.log(`  PASS C1: real RabbitMQ stop/start AUTOMATIC recovery (pre=202, outage=503, post=202, workerPid=${workerPid}, exact-byte dedup=1, dlq=0, fpMatch=true)`);

  // -------------------------------------------------------------------------
  // C2: Mounted tripwire single canonical event + sentinel barrier + scrubbing
  // -------------------------------------------------------------------------
  const hitsBeforeAllowed = upstreamHits;
  const allowedRes = await httpJson(
    gwUrl, 'GET', '/api/v1/hello',
    { 'X-Aegis-Api-Key': keyObjA.rawKey }
  );
  assert.equal(allowedRes.status, 200, `Allowed request must proxy cleanly, got ${allowedRes.status}`);
  assert.equal(upstreamHits, hitsBeforeAllowed + 1, 'Allowed request must hit upstream exactly once');

  const tripwireReqId = `req-p8-trip-${runId}`;
  const hitsBeforeTripwire = upstreamHits;
  const tripwireRes = await httpJson(
    gwUrl, 'POST', `/items?api_key=${syntheticSecret}`,
    { 'X-Aegis-Api-Key': keyObjA.rawKey, 'X-Request-Id': tripwireReqId },
    { q: "1' OR '1'='1", apiKey: syntheticSecret }
  );
  assert.equal(tripwireRes.status, 403, `Tripwire must block with 403, got ${tripwireRes.status}`);
  assert.equal(upstreamHits, hitsBeforeTripwire, 'Blocked tripwire must cause ZERO upstream hits');

  await sendSentinelAndWait('c2-tripwire');
  const tripDocs = await ThreatLogModel.find({ projectId: projAId, requestId: tripwireReqId }).lean();
  const auditTripDocs = await auditLogs.find({ projectId: projAId, requestId: tripwireReqId }).toArray();
  assert.equal(tripDocs.length, 1, `Expected EXACTLY 1 security_block threat doc for ${tripwireReqId}, got ${tripDocs.length}`);
  assert.equal(auditTripDocs.length, 1, `Expected EXACTLY 1 matching audit record for ${tripwireReqId}, got ${auditTripDocs.length}`);
  assert.equal(String(auditTripDocs[0]?.eventId), String(tripDocs[0]?.eventId), 'Threat and audit records must share the SAME single canonical eventId (no generic duplicate)');

  const blockJson = JSON.stringify(tripDocs[0]);
  assert.equal(blockJson.includes(syntheticSecret), false, 'Synthetic secret must be scrubbed from persisted threat event');
  assert.equal(blockJson.includes(keyObjA.rawKey), false, 'Project API key must never appear in persisted threat event');
  console.log('  PASS C2: mounted tripwire emits exactly 1 canonical scrubbed security_block event (sentinel verified, shared eventId across threat+audit, 0 upstream hits)');

  // -------------------------------------------------------------------------
  // C3: Injected ambiguous replay (real broker publish + withheld ACK) + active claim + CAS + dedup
  // -------------------------------------------------------------------------
  const replayEventId = crypto.randomUUID();
  const dlqId = buildDeadLetterId(projAId, replayEventId, 0);
  const origEvent = {
    schemaVersion: EVENT_SCHEMA_VERSION,
    eventId: replayEventId,
    kind: 'security_block' as const,
    requestId: `req-p8-ambig-${runId}`,
    projectId: projAId,
    timestamp: new Date().toISOString(),
    clientIp: '198.51.100.42',
    method: 'POST',
    path: '/login',
    statusCode: 403,
    replayGeneration: 0,
    rule: 'SQL Injection OR 1=1',
    attackVector: 'SQL Injection OR 1=1',
    severity: 'HIGH' as const,
    summary: 'Phase 8 ambiguous replay fixture'
  };
  const dlqDoc = await DeadLetterModel.create({
    schemaVersion: 2,
    deadLetterId: dlqId,
    projectId: projAId,
    eventId: replayEventId,
    replayGeneration: 0,
    nextReplayGeneration: 1,
    status: 'pending',
    replayable: true,
    errorReason: 'transient_test',
    canonicalEvent: origEvent
  });
  const dlqObjectId = dlqDoc._id;
  const retryPath = `/api/v1/analytics/dlq/${String(dlqObjectId)}/retry`;
  const purgePath = `/api/v1/analytics/dlq/${String(dlqObjectId)}`;

  // Cross-tenant replay denial
  const crossTenantRes = await httpJson(
    gwUrl, 'POST', retryPath,
    { Authorization: `Bearer ${tokenB}`, 'X-Project-Id': projAId }
  );
  assert.ok(crossTenantRes.status === 403 || crossTenantRes.status === 404, `Cross-tenant replay must return 403 or 404, got ${crossTenantRes.status}`);

  // Fault injection: delegate publish to a REAL RabbitMQ confirm channel so the broker receives the message,
  // but withhold the confirm callback and emit 'close' to simulate ambiguous network loss after dispatch.
  await gatewayQueueMod.resetQueueForTest();
  gatewayQueueMod.configureQueueForTest({
    connector: async (url: string) => {
      const realConn = await amqplib.connect(url);
      const realChan = await realConn.createConfirmChannel();
      const listeners = new Map<string, Array<(...args: unknown[]) => void>>();
      const emit = (ev: string, ...args: unknown[]) => {
        for (const fn of listeners.get(ev) || []) fn(...args);
      };
      const wrappedChannel = {
        on(ev: string, fn: (...args: unknown[]) => void) {
          const arr = listeners.get(ev) || [];
          arr.push(fn);
          listeners.set(ev, arr);
          return wrappedChannel;
        },
        off: () => wrappedChannel,
        removeListener: () => wrappedChannel,
        assertExchange: (...args: Parameters<amqplib.ConfirmChannel['assertExchange']>) => realChan.assertExchange(...args),
        assertQueue: (...args: Parameters<amqplib.ConfirmChannel['assertQueue']>) => realChan.assertQueue(...args),
        bindQueue: (...args: Parameters<amqplib.ConfirmChannel['bindQueue']>) => realChan.bindQueue(...args),
        publish: (ex: string, rk: string, buf: Buffer, opts: amqplib.Options.Publish) => {
          realChan.publish(ex, rk, buf, opts, () => {
            // Intentionally withhold ACK callback after real broker received the message
          });
          setImmediate(() => emit('close'));
          return true;
        },
        close: () => realChan.close()
      };
      return {
        on: () => {},
        off: () => {},
        createConfirmChannel: async () => wrappedChannel,
        close: () => realConn.close()
      };
    },
    url: rabbitUrl
  });
  await gatewayQueueMod.connectRabbitMQ();

  const ambigRes = await httpJson(
    gwUrl, 'POST', retryPath,
    { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': projAId }
  );
  assert.equal(ambigRes.status, 503, `Expected 503 on ambiguous confirm, got ${ambigRes.status}: ${JSON.stringify(ambigRes.body)}`);
  assert.equal(ambigRes.body.error, 'broker_confirmation_ambiguous');

  const claimedDoc = await DeadLetterModel.findById(dlqObjectId).lean();
  assert.equal(claimedDoc?.status, 'retrying', 'Ambiguous outcome must retain active retrying claim status');
  assert.equal(claimedDoc?.nextReplayGeneration, 1, 'Deterministic nextReplayGeneration must stay 1');
  assert.ok(claimedDoc?.claimToken && claimedDoc?.claimExpiresAt, 'Active claim must be retained after ambiguous outcome');

  // Concurrent retry AND purge must both return 409 while claim is active
  const concurrentRetry = await httpJson(
    gwUrl, 'POST', retryPath,
    { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': projAId }
  );
  assert.equal(concurrentRetry.status, 409, `Expected 409 on concurrent retry, got ${concurrentRetry.status}`);

  const concurrentPurge = await httpJson(
    gwUrl, 'DELETE', purgePath,
    { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': projAId }
  );
  assert.equal(concurrentPurge.status, 409, `Expected 409 on concurrent purge, got ${concurrentPurge.status}`);

  // Safely expire fixture lease and restore real connector
  await DeadLetterModel.updateOne(
    { _id: dlqObjectId },
    { $set: { claimExpiresAt: new Date(Date.now() - 5_000) } }
  );
  await gatewayQueueMod.resetQueueForTest();
  gatewayQueueMod.configureQueueForTest({
    connector: async (url: string) => amqplib.connect(url),
    url: rabbitUrl
  });
  const restored = await gatewayQueueMod.connectRabbitMQ();
  assert.equal(restored, true, 'Must reconnect to real RabbitMQ after fault injection');

  const retryRes = await httpJson(
    gwUrl, 'POST', retryPath,
    { Authorization: `Bearer ${tokenA}`, 'X-Project-Id': projAId }
  );
  assert.equal(retryRes.status, 202, `Expected 202 after lease expiry & broker recovery, got ${retryRes.status}: ${JSON.stringify(retryRes.body)}`);

  const finalDlq = await DeadLetterModel.findById(dlqObjectId).lean();
  assert.equal(finalDlq?.status, 'replayed');
  assert.equal(finalDlq?.replayable, false);

  // Sentinel barrier confirms replay (both ambiguous real delivery + retry) persisted EXACTLY ONCE
  await sendSentinelAndWait('c3-replay-dedup');
  const persistedReplayCount = await ThreatLogModel.countDocuments({
    projectId: projAId,
    eventId: replayEventId
  });
  assert.equal(persistedReplayCount, 1, `Replayed event must persist exactly ONCE despite ambiguous first delivery (got ${persistedReplayCount})`);
  console.log('  PASS C3: injected ambiguous replay with REAL broker publish (503, active claim, retry+purge 409, cross-tenant 403/404, lease expiry -> 202, persisted once)');

  console.log('\n🎉 Phase 8 Task C Delivery Integration Suite: PASSED (3/3)');
} catch (err) {
  console.error('❌ Phase 8 Task C Delivery Integration Suite FAILED:', err);
  process.exitCode = 1;
} finally {
  if (workerProc && workerProc.exitCode === null) {
    workerProc.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => { workerProc?.kill('SIGKILL'); resolve(); }, 3_000);
      workerProc!.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }
  await closeServer(gatewayServer).catch(() => {});
  await closeServer(upstreamServer).catch(() => {});
  try { await gatewayQueueMod?.shutdownQueue?.(2_000); } catch (e) { console.error('shutdownQueue error:', e); process.exitCode = 1; }
  if (resources.rabbitConn) {
    try { await resources.rabbitConn.close(); } catch { /* already closed during outage test */ }
  }
  try { redisMod?.redisClient?.disconnect(false); } catch { /* ignore */ }
  try { await mongoose.disconnect(); } catch (e) { console.error('mongoose disconnect error:', e); process.exitCode = 1; }

  for (const name of createdContainers) {
    try {
      docker(['rm', '-f', name], 30_000);
    } catch (err) {
      console.error(`Cleanup failed for container ${name}:`, err);
      process.exitCode = 1;
    }
  }
  try {
    const remaining = docker(['ps', '-a', '--filter', `name=aegis-p8-.*-${runId}`, '--format', '{{.Names}}'], 10_000);
    if (remaining) {
      console.error(`Leftover containers remain for runId=${runId}: ${remaining}`);
      process.exitCode = 1;
    }
  } catch (err) {
    console.error('Failed to verify disposable container cleanup:', err);
    process.exitCode = 1;
  }

  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
