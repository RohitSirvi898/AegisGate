import crypto from 'node:crypto';
import http from 'node:http';

import amqplib from 'amqplib';
import dotenv from 'dotenv';
import mongoose from 'mongoose';

import { AuditLogModel } from './models/AuditLog.js';
import { DeadLetterModel } from './models/deadLetter.js';
import { ThreatLogModel } from './models/threatLog.js';
import {
  assertV2Topology,
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  buildCanonicalEventFingerprint,
  buildDeadLetterId,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2,
  EVENT_SCHEMA_VERSION,
  getV2TopologyConfig,
  MAX_BODY_PREVIEW_BYTES,
  MAX_EVENT_ENVELOPE_BYTES,
  MAX_REASON_LEN,
  MAX_SHORT_FIELD_LEN,
  MAX_SUMMARY_LEN,
  resolveBoundedInt,
  truncateUtf8CodePoints,
  validateCanonicalEventV2,
  validateDeadLetterEnvelopeV2,
  validateQuarantineEnvelopeV2,
  type CanonicalEventV2,
  type DeadLetterEnvelopeV2,
  type QuarantineEnvelopeV2,
  type TopologyConfig
} from './utils/eventContract.js';
import {
  deriveDeterministicRequestId,
  sanitizeClientIpForTelemetry,
  sanitizePathForTelemetry,
  sanitizePayload,
  scrubString
} from './utils/piiScrubber.js';
import { sendWebhookAlerts, type WebhookAlertPayload } from './utils/webhooks.js';

dotenv.config();

export {
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2
};

export interface WorkerConfig {
  mongoUri: string;
  rabbitUrl: string;
  prefetch: number;
  batchSize: number;
  batchFlushMs: number;
  bridgePrefetch: number;
  retryDelaysMs: number[];
  dlqConfirmTimeoutMs: number;
  reconnectBaseMs: number;
  reconnectMaxMs: number;
  maxWebhookConcurrent: number;
  maxWebhookQueued: number;
  topologyOverrides?: Partial<TopologyConfig> | undefined;
}

export function loadWorkerConfig(overrides?: Partial<WorkerConfig>): WorkerConfig {
  const prefetch = overrides?.prefetch ?? resolveBoundedInt(process.env.WORKER_PREFETCH, 50, 1, 500);
  const rawBatch = overrides?.batchSize ?? resolveBoundedInt(process.env.WORKER_BATCH_SIZE, 20, 1, 500);
  const batchSize = Math.min(rawBatch, prefetch);
  const batchFlushMs = overrides?.batchFlushMs ?? resolveBoundedInt(process.env.WORKER_BATCH_FLUSH_MS, 500, 10, 10_000);
  const bridgePrefetch = overrides?.bridgePrefetch ?? resolveBoundedInt(process.env.WORKER_BRIDGE_PREFETCH, 20, 1, 200);

  return {
    mongoUri: overrides?.mongoUri ?? (process.env.MONGO_URI || ''),
    rabbitUrl: overrides?.rabbitUrl ?? (process.env.RABBITMQ_URL || 'amqp://localhost:5672'),
    prefetch,
    batchSize,
    batchFlushMs,
    bridgePrefetch,
    retryDelaysMs: overrides?.retryDelaysMs ?? [250, 1_000],
    dlqConfirmTimeoutMs: overrides?.dlqConfirmTimeoutMs ?? 3_000,
    reconnectBaseMs: overrides?.reconnectBaseMs ?? 1_000,
    reconnectMaxMs: overrides?.reconnectMaxMs ?? 30_000,
    maxWebhookConcurrent: overrides?.maxWebhookConcurrent ?? 4,
    maxWebhookQueued: overrides?.maxWebhookQueued ?? 100,
    topologyOverrides: overrides?.topologyOverrides
  };
}

export interface PersistResult {
  auditCreated: boolean;
  threatCreated: boolean;
}

export interface WorkerPersistenceAdapter {
  upsertAudit(event: CanonicalEventV2): Promise<{ created: boolean }>;
  upsertThreat(event: CanonicalEventV2): Promise<{ created: boolean }>;
  lookupProjectWebhooks(projectId: string): Promise<{ slackWebhookUrl?: string; discordWebhookUrl?: string } | null>;
  upsertDeadLetter(envelope: DeadLetterEnvelopeV2): Promise<void>;
  upsertQuarantine(digest: string, reason: string, byteLength: number): Promise<void>;
  dispatchWebhook(payload: WebhookAlertPayload): Promise<void>;
}

/**
 * R36: Defense-in-depth sanitization of canonical v2 events at worker ingestion.
 */
export function sanitizeEventDefenseInDepth(event: CanonicalEventV2): CanonicalEventV2 | null {
  const safePath = truncateUtf8CodePoints(sanitizePathForTelemetry(event.path), 512);
  // R36: Deterministic safe requestId & validated clientIp so repeated sanitization produces identical fingerprints.
  const safeReqId = deriveDeterministicRequestId(event.requestId, event.eventId);
  const safeIp = sanitizeClientIpForTelemetry(event.clientIp);

  let safeBodyPreview: string | undefined;
  if (event.bodyPreview !== undefined) {
    try {
      const cleaned = sanitizePayload(event.bodyPreview);
      const serialized = typeof cleaned === 'string' ? cleaned : JSON.stringify(cleaned);
      const trimmed = serialized.trim();
      if (trimmed) {
        safeBodyPreview = truncateUtf8CodePoints(scrubString(trimmed), MAX_BODY_PREVIEW_BYTES);
      }
    } catch {
      // Omit body preview if structured sanitization fails.
      safeBodyPreview = undefined;
    }
  }

  const scrubbed: CanonicalEventV2 = {
    ...event,
    requestId: safeReqId,
    clientIp: safeIp,
    path: safePath,
    ...(event.errorCode !== undefined ? { errorCode: truncateUtf8CodePoints(scrubString(event.errorCode), MAX_SHORT_FIELD_LEN) } : {}),
    ...(event.rule !== undefined ? { rule: truncateUtf8CodePoints(scrubString(event.rule), MAX_SHORT_FIELD_LEN) } : {}),
    ...(event.attackVector !== undefined ? { attackVector: truncateUtf8CodePoints(scrubString(event.attackVector), MAX_SHORT_FIELD_LEN) } : {}),
    ...(event.category !== undefined ? { category: truncateUtf8CodePoints(scrubString(event.category), MAX_SHORT_FIELD_LEN) } : {}),
    ...(event.summary !== undefined ? { summary: truncateUtf8CodePoints(scrubString(event.summary), MAX_SUMMARY_LEN) } : {}),
    ...(safeBodyPreview !== undefined ? { bodyPreview: safeBodyPreview } : {}),
    ...(event.reportedClientIp !== undefined ? { reportedClientIp: sanitizeClientIpForTelemetry(event.reportedClientIp) } : {})
  };
  if (safeBodyPreview === undefined) {
    delete scrubbed.bodyPreview;
  }
  const checked = validateCanonicalEventV2(scrubbed);
  return checked.ok ? checked.value : null;
}

const defaultPersistence: WorkerPersistenceAdapter = {
  async upsertAudit(event: CanonicalEventV2): Promise<{ created: boolean }> {
    const filter = { projectId: event.projectId, eventId: event.eventId };
    const fingerprint = buildCanonicalEventFingerprint(event);
    const doc = {
      eventId: event.eventId,
      contentFingerprint: fingerprint,
      schemaVersion: event.schemaVersion,
      kind: event.kind,
      replayGeneration: event.replayGeneration,
      requestId: event.requestId,
      projectId: event.projectId,
      ip: event.clientIp,
      method: event.method,
      path: event.path,
      status: event.statusCode,
      ...(event.rule !== undefined ? { rule: event.rule } : {}),
      ...(event.errorCode !== undefined ? { errorCode: event.errorCode } : {}),
      ...(event.severity !== undefined ? { severity: event.severity } : {}),
      ...(event.summary !== undefined ? { summary: event.summary } : {}),
      ...(event.bodyPreview !== undefined ? { body: event.bodyPreview } : {}),
      ...(event.reportedClientIp !== undefined ? { reportedClientIp: event.reportedClientIp } : {}),
      ...(event.reportedTimestamp !== undefined ? { reportedTimestamp: new Date(event.reportedTimestamp) } : {}),
      createdAt: new Date(event.timestamp)
    };

    try {
      const res = await AuditLogModel.updateOne(
        filter,
        { $setOnInsert: doc },
        { upsert: true, writeConcern: { w: 1 } }
      );
      if ((res.upsertedCount ?? 0) > 0) return { created: true };
      // R38: Missing OR conflicting contentFingerprint must NOT be accepted as a verified duplicate.
      const existing = await AuditLogModel.findOne(filter).select('contentFingerprint').lean() as { contentFingerprint?: string } | null;
      if (!existing?.contentFingerprint || existing.contentFingerprint !== fingerprint) {
        const conflictErr = new Error('event_identity_conflict');
        (conflictErr as any).permanent = true;
        throw conflictErr;
      }
      return { created: false };
    } catch (err: any) {
      if (err?.code === 11000) {
        const existing = await AuditLogModel.findOne(filter).select('contentFingerprint').lean() as { contentFingerprint?: string } | null;
        if (existing) {
          if (!existing.contentFingerprint || existing.contentFingerprint !== fingerprint) {
            const conflictErr = new Error('event_identity_conflict');
            (conflictErr as any).permanent = true;
            throw conflictErr;
          }
          return { created: false };
        }
      }
      throw err;
    }
  },

  async upsertThreat(event: CanonicalEventV2): Promise<{ created: boolean }> {
    const filter = { projectId: event.projectId, eventId: event.eventId };
    const fingerprint = buildCanonicalEventFingerprint(event);
    const doc = {
      eventId: event.eventId,
      contentFingerprint: fingerprint,
      schemaVersion: event.schemaVersion,
      requestId: event.requestId,
      replayGeneration: event.replayGeneration,
      projectId: event.projectId,
      clientIp: event.clientIp,
      endpoint: event.path,
      method: event.method,
      timestamp: new Date(event.timestamp),
      ...(event.bodyPreview !== undefined ? { rawBody: event.bodyPreview } : {}),
      category: event.category || 'Injection',
      attackVector: event.attackVector || event.rule || 'WAF_BLOCK',
      severity: event.severity || 'HIGH',
      summary: event.summary || `Blocked threat: ${event.rule || event.attackVector || 'security_block'}`,
      createdAt: new Date(event.timestamp)
    };

    try {
      const res = await ThreatLogModel.updateOne(
        filter,
        { $setOnInsert: doc },
        { upsert: true, writeConcern: { w: 1 } }
      );
      if ((res.upsertedCount ?? 0) > 0) return { created: true };
      const existing = await ThreatLogModel.findOne(filter).select('contentFingerprint').lean() as { contentFingerprint?: string } | null;
      if (!existing?.contentFingerprint || existing.contentFingerprint !== fingerprint) {
        const conflictErr = new Error('event_identity_conflict');
        (conflictErr as any).permanent = true;
        throw conflictErr;
      }
      return { created: false };
    } catch (err: any) {
      if (err?.code === 11000) {
        const existing = await ThreatLogModel.findOne(filter).select('contentFingerprint').lean() as { contentFingerprint?: string } | null;
        if (existing) {
          if (!existing.contentFingerprint || existing.contentFingerprint !== fingerprint) {
            const conflictErr = new Error('event_identity_conflict');
            (conflictErr as any).permanent = true;
            throw conflictErr;
          }
          return { created: false };
        }
      }
      throw err;
    }
  },

  async lookupProjectWebhooks(projectId: string): Promise<{ slackWebhookUrl?: string; discordWebhookUrl?: string } | null> {
    if (!mongoose.connection.db) return null;
    if (!/^[0-9a-fA-F]{24}$/.test(projectId)) return null;
    const objId = new mongoose.Types.ObjectId(projectId);
    const project = await mongoose.connection.db
      .collection('projects')
      .findOne(
        { _id: objId },
        { projection: { slackWebhookUrl: 1, discordWebhookUrl: 1 } }
      );
    if (!project) return null;
    return {
      slackWebhookUrl: typeof project.slackWebhookUrl === 'string' ? project.slackWebhookUrl : undefined,
      discordWebhookUrl: typeof project.discordWebhookUrl === 'string' ? project.discordWebhookUrl : undefined
    };
  },

  async upsertDeadLetter(envelope: DeadLetterEnvelopeV2): Promise<void> {
    const now = new Date();
    const filter = { deadLetterId: envelope.deadLetterId };
    try {
      await DeadLetterModel.updateOne(
        filter,
        {
          $setOnInsert: {
            schemaVersion: envelope.schemaVersion,
            deadLetterId: envelope.deadLetterId,
            eventId: envelope.eventId,
            projectId: envelope.projectId,
            replayGeneration: envelope.replayGeneration,
            nextReplayGeneration: envelope.replayGeneration + 1,
            status: 'pending',
            replayable: envelope.projectId !== null && envelope.replayGeneration < 3,
            claimToken: null,
            claimExpiresAt: null,
            claimVersion: 0,
            canonicalEvent: envelope.event,
            clientIp: envelope.event.clientIp,
            endpoint: envelope.event.path,
            method: envelope.event.method,
            timestamp: new Date(envelope.event.timestamp),
            rawBody: envelope.event.bodyPreview || '',
            errorReason: envelope.terminalReason,
            retryCount: envelope.attempts,
            createdAt: now,
            updatedAt: now
          }
        },
        { upsert: true }
      );
    } catch (err: any) {
      if (err?.code === 11000) {
        // Already materialized or tombstoned (replayed/purged); never resurrect.
        return;
      }
      throw err;
    }
  },

  async upsertQuarantine(digest: string, reason: string, byteLength: number): Promise<void> {
    const deadLetterId = `quarantine:${digest}`;
    const now = new Date();
    try {
      await DeadLetterModel.updateOne(
        { deadLetterId },
        {
          $setOnInsert: {
            schemaVersion: EVENT_SCHEMA_VERSION,
            deadLetterId,
            projectId: null,
            status: 'quarantined',
            replayable: false,
            canonicalEvent: null,
            clientIp: 'unknown',
            endpoint: '',
            method: 'UNKNOWN',
            timestamp: now,
            rawBody: '',
            errorReason: truncateUtf8CodePoints(reason, MAX_REASON_LEN),
            retryCount: 0,
            quarantineDigest: `${digest}:${byteLength}`,
            createdAt: now,
            updatedAt: now
          }
        },
        { upsert: true }
      );
    } catch (err: any) {
      if (err?.code === 11000) return;
      throw err;
    }
  },

  async dispatchWebhook(payload: WebhookAlertPayload): Promise<void> {
    await sendWebhookAlerts(payload);
  }
};

export interface WorkerMetrics {
  processed: number;
  auditCreated: number;
  threatCreated: number;
  dlqPublished: number;
  dlqPublishFailed: number;
  bridgePersisted: number;
  bridgeQuarantined: number;
  webhooksEnqueued: number;
  webhooksDropped: number;
}

export interface DeliveryRecord {
  msg: amqplib.ConsumeMessage;
  channel: amqplib.Channel;
  generation: number;
  acked: boolean;
}

export class AuditWorkerRuntime {
  private readonly cfg: WorkerConfig;
  private readonly persistence: WorkerPersistenceAdapter;
  private topology: TopologyConfig;

  private conn: amqplib.ChannelModel | null = null;
  private mainChan: amqplib.Channel | null = null;
  private dlqConfirmChan: amqplib.ConfirmChannel | null = null;
  private bridgeChan: amqplib.Channel | null = null;
  private mainConsumerTag: string | null = null;
  private bridgeConsumerTag: string | null = null;

  private generation = 0;
  private lifecycleState: 'starting' | 'accepting' | 'draining' | 'stopped' = 'starting';
  private indexesReady = false;
  private requireMongoForReadiness = false;
  private activeBridgeCount = 0;
  private healthServer: http.Server | null = null;
  private stopPromise: Promise<{ ok: boolean; drained: boolean; errors: string[] }> | null = null;
  private get stopping(): boolean {
    return this.lifecycleState === 'draining' || this.lifecycleState === 'stopped';
  }
  private set stopping(val: boolean) {
    if (val) {
      if (this.lifecycleState === 'accepting' || this.lifecycleState === 'starting') {
        this.lifecycleState = 'draining';
      }
    } else {
      this.lifecycleState = 'accepting';
    }
  }
  private connecting = false;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private reconnectAttempts = 0;

  private batch: DeliveryRecord[] = [];
  private batchTimer: NodeJS.Timeout | null = null;
  private flushing = false;

  private activeDlqReturns = new Map<string, boolean>();

  private webhookActive = 0;
  private webhookQueue: Array<() => Promise<void>> = [];

  public readonly metrics: WorkerMetrics = {
    processed: 0,
    auditCreated: 0,
    threatCreated: 0,
    dlqPublished: 0,
    dlqPublishFailed: 0,
    bridgePersisted: 0,
    bridgeQuarantined: 0,
    webhooksEnqueued: 0,
    webhooksDropped: 0
  };

  constructor(config?: Partial<WorkerConfig>, persistence?: WorkerPersistenceAdapter) {
    this.cfg = loadWorkerConfig(config);
    this.persistence = persistence ?? defaultPersistence;
    this.topology = getV2TopologyConfig(this.cfg.topologyOverrides);
  }

  public getCurrentGeneration(): number {
    return this.generation;
  }

  public getLifecycleState(): 'starting' | 'accepting' | 'draining' | 'stopped' {
    return this.lifecycleState;
  }

  public isRunning(): boolean {
    return this.lifecycleState === 'accepting' && this.conn !== null && this.mainChan !== null;
  }

  public getReadiness(): {
    ready: boolean;
    checks: {
      lifecycle: string;
      mongo: 'ok' | 'unavailable';
      indexes: 'ok' | 'unavailable';
      broker: 'ok' | 'unavailable';
      mainConsumer: 'ok' | 'unavailable';
      bridgeConsumer: 'ok' | 'unavailable';
      confirmChannel: 'ok' | 'unavailable';
    };
  } {
    const mongoOk = !this.requireMongoForReadiness || mongoose.connection.readyState === 1;
    const indexesOk = !this.requireMongoForReadiness || this.indexesReady;
    const brokerOk = this.conn !== null;
    const mainConsumerOk = this.mainChan !== null && this.mainConsumerTag !== null;
    const bridgeConsumerOk = this.bridgeChan !== null && this.bridgeConsumerTag !== null;
    const confirmChanOk = this.dlqConfirmChan !== null;

    const ready =
      this.lifecycleState === 'accepting' &&
      mongoOk &&
      indexesOk &&
      brokerOk &&
      mainConsumerOk &&
      bridgeConsumerOk &&
      confirmChanOk;

    return {
      ready,
      checks: {
        lifecycle: this.lifecycleState,
        mongo: mongoOk ? 'ok' : 'unavailable',
        indexes: indexesOk ? 'ok' : 'unavailable',
        broker: brokerOk ? 'ok' : 'unavailable',
        mainConsumer: mainConsumerOk ? 'ok' : 'unavailable',
        bridgeConsumer: bridgeConsumerOk ? 'ok' : 'unavailable',
        confirmChannel: confirmChanOk ? 'ok' : 'unavailable'
      }
    };
  }

  public isReady(): boolean {
    return this.getReadiness().ready;
  }

  public async startHealthServer(port: number = Number(process.env.WORKER_HEALTH_PORT) || 9091): Promise<http.Server> {
    if (this.healthServer) return this.healthServer;
    const srv = http.createServer((req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', 'application/json');
      const rawPath = (req.url || '/').split('?')[0];
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.setHeader('Allow', 'GET, HEAD');
        res.writeHead(405);
        res.end(JSON.stringify({ status: 'method_not_allowed' }));
        return;
      }
      if (rawPath === '/livez') {
        res.writeHead(200);
        res.end(JSON.stringify({ status: 'alive' }));
        return;
      }
      if (rawPath === '/readyz') {
        const readiness = this.getReadiness();
        res.writeHead(readiness.ready ? 200 : 503);
        res.end(JSON.stringify({ status: readiness.ready ? 'ready' : 'not_ready', checks: readiness.checks }));
        return;
      }
      res.writeHead(404);
      res.end(JSON.stringify({ status: 'not_found' }));
    });
    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(port, '127.0.0.1', () => resolve());
    });
    this.healthServer = srv;
    return srv;
  }

  public async stopHealthServer(): Promise<void> {
    if (!this.healthServer) return;
    const srv = this.healthServer;
    this.healthServer = null;
    await new Promise<void>((resolve) => {
      if (!srv.listening) {
        resolve();
        return;
      }
      srv.close(() => resolve());
    });
  }

  public async ensureIndexes(): Promise<void> {
    await AuditLogModel.createIndexes();
    await ThreatLogModel.createIndexes();
    await DeadLetterModel.createIndexes();
    this.indexesReady = true;
  }

  public async start(connectMongo: boolean = true): Promise<void> {
    // Task C: stopped is terminal for a runtime instance; never reopen or transition back to accepting.
    if (this.lifecycleState === 'stopped') {
      throw new Error('AuditWorkerRuntime is permanently stopped and cannot be restarted.');
    }
    if (this.lifecycleState === 'draining') {
      return;
    }
    this.lifecycleState = 'starting';
    this.requireMongoForReadiness = connectMongo;
    this.indexesReady = !connectMongo;

    if (connectMongo) {
      if (!this.cfg.mongoUri) {
        throw new Error('MONGO_URI is required to start the audit worker.');
      }
      await mongoose.connect(this.cfg.mongoUri, {
        serverSelectionTimeoutMS: 5_000,
        connectTimeoutMS: 5_000,
        socketTimeoutMS: 10_000,
        waitQueueTimeoutMS: 5_000,
        maxPoolSize: 20
      });
      await this.ensureIndexes();
    }

    if (this.lifecycleState !== 'starting') {
      return;
    }

    this.lifecycleState = 'accepting';
    await this.connectBroker();
    if (this.lifecycleState !== 'accepting') {
      await this.closeGeneration(this.generation, false);
    }
  }

  private scheduleReconnect(): void {
    if (this.stopping || this.reconnectTimer) return;
    const delay = Math.min(
      this.cfg.reconnectBaseMs * Math.pow(2, this.reconnectAttempts),
      this.cfg.reconnectMaxMs
    );
    this.reconnectAttempts = Math.min(this.reconnectAttempts + 1, 10);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.connectBroker();
    }, delay);
    this.reconnectTimer.unref?.();
  }

  private async cleanupBrokerResourcesBounded(
    ops: Array<Promise<unknown> | undefined>,
    timeoutMs = 1_000
  ): Promise<void> {
    const active = ops.filter((op): op is Promise<unknown> => op !== undefined);
    if (active.length === 0) return;

    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        Promise.allSettled(active),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref?.();
        })
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private async closeGeneration(expectedGen: number, scheduleRetry: boolean): Promise<void> {
    if (expectedGen !== this.generation) return;
    const conn = this.conn;
    const main = this.mainChan;
    const dlqConfirm = this.dlqConfirmChan;
    const bridge = this.bridgeChan;

    this.conn = null;
    this.mainChan = null;
    this.dlqConfirmChan = null;
    this.bridgeChan = null;
    this.mainConsumerTag = null;
    this.bridgeConsumerTag = null;
    this.activeDlqReturns.clear();
    this.clearBatchTimer();
    this.batch = [];
    this.generation += 1;

    // Schedule reconnect BEFORE awaiting potentially stalled close() calls on a dead broker socket.
    // A real broker stop/network drop can leave amqplib channel.close() unresolved indefinitely.
    if (scheduleRetry && !this.stopping) {
      this.scheduleReconnect();
    }

    await this.cleanupBrokerResourcesBounded([
      main?.close(),
      dlqConfirm?.close(),
      bridge?.close(),
      conn?.close()
    ]);
  }

  public attachDlqReturnListener(chan: amqplib.ConfirmChannel, gen: number): void {
    chan.on('return', (msg: amqplib.Message | undefined) => {
      if (gen !== this.generation) return;
      const pubId = msg?.properties?.headers?.['x-aegis-dlq-pub-id'];
      if (typeof pubId === 'string') {
        this.activeDlqReturns.set(pubId, true);
      }
    });
  }

  public async connectBroker(): Promise<boolean> {
    if (this.stopping || this.connecting || this.conn) return false;
    this.connecting = true;
    const gen = ++this.generation;

    let conn: amqplib.ChannelModel | null = null;
    let main: amqplib.Channel | null = null;
    let dlqConfirm: amqplib.ConfirmChannel | null = null;
    let bridge: amqplib.Channel | null = null;
    let mainTag: string | null = null;
    let bridgeTag: string | null = null;
    let shouldReconnect = false;

    const cleanupLocal = () => {
      const ops: Array<Promise<unknown> | undefined> = [];
      if (main && mainTag) ops.push(main.cancel(mainTag).catch(() => {}));
      if (bridge && bridgeTag) ops.push(bridge.cancel(bridgeTag).catch(() => {}));
      if (main) ops.push(main.close().catch(() => {}));
      if (dlqConfirm) ops.push(dlqConfirm.close().catch(() => {}));
      if (bridge) ops.push(bridge.close().catch(() => {}));
      if (conn) ops.push(conn.close().catch(() => {}));
      return this.cleanupBrokerResourcesBounded(ops);
    };

    try {
      const onFatal = () => {
        void this.closeGeneration(gen, true);
      };

      conn = await amqplib.connect(this.cfg.rabbitUrl);
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }
      conn.on('error', onFatal);
      conn.on('close', onFatal);

      dlqConfirm = await conn.createConfirmChannel();
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }
      dlqConfirm.on('error', onFatal);
      dlqConfirm.on('close', onFatal);
      this.attachDlqReturnListener(dlqConfirm, gen);

      main = await conn.createChannel();
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }
      main.on('error', onFatal);
      main.on('close', onFatal);

      bridge = await conn.createChannel();
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }
      bridge.on('error', onFatal);
      bridge.on('close', onFatal);

      this.topology = await assertV2Topology(dlqConfirm, this.cfg.topologyOverrides);
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }

      await main.prefetch(this.cfg.prefetch);
      await bridge.prefetch(this.cfg.bridgePrefetch);
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        return false;
      }

      this.conn = conn;
      this.mainChan = main;
      this.dlqConfirmChan = dlqConfirm;
      this.bridgeChan = bridge;
      this.reconnectAttempts = 0;

      const mainRes = await main.consume(
        this.topology.auditQueue,
        (msg) => {
          if (!msg) {
            onFatal();
            return;
          }
          this.enqueueMainMessage(msg, main!, gen);
        },
        { noAck: false }
      );
      mainTag = mainRes.consumerTag;
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        shouldReconnect = !this.stopping;
        return false;
      }
      this.mainConsumerTag = mainRes.consumerTag;

      const bridgeRes = await bridge.consume(
        this.topology.dlxQueue,
        (msg) => {
          if (!msg) {
            onFatal();
            return;
          }
          void this.handleBridgeMessage(msg, bridge!, gen);
        },
        { noAck: false }
      );
      bridgeTag = bridgeRes.consumerTag;
      if (this.stopping || gen !== this.generation) {
        await cleanupLocal();
        shouldReconnect = !this.stopping;
        return false;
      }
      this.bridgeConsumerTag = bridgeRes.consumerTag;

      return true;
    } catch {
      if (gen === this.generation) {
        this.conn = null;
        this.mainChan = null;
        this.dlqConfirmChan = null;
        this.bridgeChan = null;
        this.mainConsumerTag = null;
        this.bridgeConsumerTag = null;
        this.activeDlqReturns.clear();
        this.generation += 1;
        shouldReconnect = !this.stopping;
      }
      await cleanupLocal();
      return false;
    } finally {
      this.connecting = false;
      if ((shouldReconnect || !this.conn) && !this.stopping) {
        this.scheduleReconnect();
      }
    }
  }

  private clearBatchTimer(): void {
    if (this.batchTimer) {
      clearTimeout(this.batchTimer);
      this.batchTimer = null;
    }
  }

  private scheduleBatchFlush(): void {
    if (this.batchTimer || this.stopping) return;
    this.batchTimer = setTimeout(() => {
      this.batchTimer = null;
      void this.flushBatch();
    }, this.cfg.batchFlushMs);
    this.batchTimer.unref?.();
  }

  public enqueueMainMessage(msg: amqplib.ConsumeMessage, chan: amqplib.Channel, gen: number): void {
    if (this.stopping || gen !== this.generation) return;
    this.batch.push({ msg, channel: chan, generation: gen, acked: false });

    if (this.batch.length >= this.cfg.batchSize) {
      this.clearBatchTimer();
      void this.flushBatch();
      return;
    }
    this.scheduleBatchFlush();
  }

  private safeAckSingle(delivery: DeliveryRecord): boolean {
    if (delivery.acked || delivery.generation !== this.generation || this.lifecycleState === 'stopped') return false;
    try {
      delivery.channel.ack(delivery.msg, false);
      delivery.acked = true;
      return true;
    } catch {
      return false;
    }
  }

  public async publishTerminalToDlq(
    envelope: DeadLetterEnvelopeV2 | QuarantineEnvelopeV2,
    expectedGen: number
  ): Promise<boolean> {
    const chan = this.dlqConfirmChan;
    if (!chan || expectedGen !== this.generation) return false;

    const buffer = Buffer.from(JSON.stringify(envelope), 'utf8');
    if (buffer.byteLength > MAX_EVENT_ENVELOPE_BYTES) return false;

    const pubId = crypto.randomUUID();
    this.activeDlqReturns.set(pubId, false);

    return new Promise<boolean>((resolve) => {
      let settled = false;
      const done = (ok: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.activeDlqReturns.delete(pubId);
        if (ok) this.metrics.dlqPublished += 1;
        else this.metrics.dlqPublishFailed += 1;
        resolve(ok);
      };

      const timer = setTimeout(() => done(false), this.cfg.dlqConfirmTimeoutMs);
      timer.unref?.();

      try {
        chan.publish(
          this.topology.dlxExchange,
          this.topology.dlxRoutingKey,
          buffer,
          {
            persistent: true,
            mandatory: true,
            messageId: envelope.deadLetterId,
            contentType: 'application/json',
            headers: {
              'x-aegis-dlq-pub-id': pubId,
              'x-aegis-schema': EVENT_SCHEMA_VERSION
            }
          },
          (err: unknown) => {
            if (expectedGen !== this.generation) {
              done(false);
              return;
            }
            const returned = this.activeDlqReturns.get(pubId) === true;
            if (err || returned) {
              done(false);
              return;
            }
            done(true);
          }
        );
      } catch {
        done(false);
      }
    });
  }

  private async persistWithRetry(
    event: CanonicalEventV2,
    expectedGen: number
  ): Promise<{ ok: true; result: PersistResult } | { ok: false; attempts: number; reason: string; obsolete?: boolean }> {
    const maxAttempts = 1 + this.cfg.retryDelaysMs.length;
    let lastReason = 'db_write_failed';

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      // Phase 7B: Allow already-admitted deliveries to finish persisting during 'draining';
      // abort only if the generation is obsolete or the worker has reached 'stopped'.
      if (expectedGen !== this.generation || this.lifecycleState === 'stopped') {
        return { ok: false, attempts: attempt - 1, reason: 'generation_obsolete', obsolete: true };
      }
      try {
        const auditRes = await this.persistence.upsertAudit(event);
        let threatCreated = false;
        if (event.kind === 'security_block') {
          const threatRes = await this.persistence.upsertThreat(event);
          threatCreated = threatRes.created;
        }
        return {
          ok: true,
          result: { auditCreated: auditRes.created, threatCreated }
        };
      } catch (err: any) {
        // R38: Permanent conflict errors (same eventId, different immutable content) never retry.
        if (err?.permanent === true) {
          return { ok: false, attempts: attempt, reason: 'event_identity_conflict' };
        }
        lastReason = err?.name === 'MongoServerError' ? `mongo_${err?.code ?? 'error'}` : 'db_write_failed';
        if (attempt < maxAttempts) {
          const delay = this.cfg.retryDelaysMs[attempt - 1] ?? 250;
          await new Promise((r) => setTimeout(r, delay));
        }
      }
    }

    return { ok: false, attempts: maxAttempts, reason: lastReason };
  }

  private enqueueWebhook(event: CanonicalEventV2): void {
    if (!event.projectId) return;
    if (this.webhookQueue.length >= this.cfg.maxWebhookQueued) {
      this.metrics.webhooksDropped += 1;
      return;
    }

    const task = async () => {
      try {
        const hooks = await this.persistence.lookupProjectWebhooks(event.projectId!);
        if (!hooks || (!hooks.slackWebhookUrl && !hooks.discordWebhookUrl)) return;
        await this.persistence.dispatchWebhook({
          projectId: event.projectId!,
          clientIp: event.clientIp,
          path: event.path,
          method: event.method,
          status: event.statusCode,
          rule: event.rule || event.attackVector,
          summary: event.summary,
          body: event.bodyPreview,
          timestamp: event.timestamp,
          slackWebhookUrl: hooks.slackWebhookUrl,
          discordWebhookUrl: hooks.discordWebhookUrl
        });
      } catch {
        // Best-effort post-persistence side effect; never affects DB ACK.
      }
    };

    this.webhookQueue.push(task);
    this.metrics.webhooksEnqueued += 1;
    this.drainWebhooks();
  }

  private drainWebhooks(): void {
    while (this.webhookActive < this.cfg.maxWebhookConcurrent && this.webhookQueue.length > 0) {
      const next = this.webhookQueue.shift()!;
      this.webhookActive += 1;
      void next().finally(() => {
        this.webhookActive -= 1;
        this.drainWebhooks();
      });
    }
  }

  private async processMainDelivery(delivery: DeliveryRecord): Promise<boolean> {
    if (delivery.generation !== this.generation) return false;
    const rawBuf = delivery.msg.content;

    // 1. Validate size & JSON
    let parsed: unknown;
    let validationError: string | null = null;
    if (rawBuf.byteLength > MAX_EVENT_ENVELOPE_BYTES) {
      validationError = 'envelope_too_large';
    } else {
      try {
        parsed = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        validationError = 'invalid_json';
      }
    }

    let event: CanonicalEventV2 | null = null;
    if (!validationError) {
      const check = validateCanonicalEventV2(parsed);
      if (check.ok) {
        event = sanitizeEventDefenseInDepth(check.value);
        if (!event) validationError = 'defense_in_depth_sanitization_failed';
      } else {
        validationError = `schema_${check.reason}`;
      }
    }

    // R39: Permanent validation/poison error: publish minimal validated quarantine envelope to
    // broker DLQ using confirmed mandatory delivery BEFORE ACKing the original message.
    if (!event) {
      const digest = crypto.createHash('sha256').update(rawBuf).digest('hex');
      const quarantineEnvelope: QuarantineEnvelopeV2 = {
        schemaVersion: EVENT_SCHEMA_VERSION,
        envelopeType: 'quarantine',
        deadLetterId: `quarantine:${digest}`,
        digest,
        reason: truncateUtf8CodePoints(validationError || 'invalid_event', MAX_REASON_LEN),
        byteLength: rawBuf.byteLength,
        failedAt: new Date().toISOString()
      };

      // R39: Always publish poison quarantine envelope to broker DLQ with mandatory confirmation.
      // Never bypass the broker with a direct MongoDB write when dlqConfirmChan is unavailable.
      const handedOff = await this.publishTerminalToDlq(quarantineEnvelope, delivery.generation);

      if (!handedOff) {
        await this.closeGeneration(delivery.generation, true);
        return false;
      }
      if (!this.safeAckSingle(delivery)) {
        await this.closeGeneration(delivery.generation, true);
        return false;
      }
      this.metrics.bridgeQuarantined += 1;
      return true;
    }

    // 2. Idempotent DB upsert (audit + threat for security_block) with bounded retries
    const outcome = await this.persistWithRetry(event, delivery.generation);
    if (!outcome.ok && outcome.obsolete) {
      return false;
    }
    if (outcome.ok) {
      if (delivery.generation !== this.generation) return false;
      if (!this.safeAckSingle(delivery)) {
        await this.closeGeneration(delivery.generation, true);
        return false;
      }
      this.metrics.processed += 1;
      if (outcome.result.auditCreated) this.metrics.auditCreated += 1;
      if (outcome.result.threatCreated) {
        this.metrics.threatCreated += 1;
        // Post-persistence best-effort webhook ONLY on newly created threat projection.
        this.enqueueWebhook(event);
      }
      return true;
    }

    // 3. Exhausted retries or conflict: confirmed mandatory publish to broker DLQ BEFORE ACKing source.
    const dlqEnvelope: DeadLetterEnvelopeV2 = {
      schemaVersion: EVENT_SCHEMA_VERSION,
      envelopeType: 'dead_letter',
      deadLetterId: buildDeadLetterId(event.projectId, event.eventId, event.replayGeneration),
      eventId: event.eventId,
      projectId: event.projectId,
      replayGeneration: event.replayGeneration,
      terminalReason: truncateUtf8CodePoints(outcome.reason, MAX_REASON_LEN),
      attempts: outcome.attempts,
      failedAt: new Date().toISOString(),
      event
    };

    const handedOff = await this.publishTerminalToDlq(dlqEnvelope, delivery.generation);
    if (!handedOff) {
      // Leave original unacked, close affected generation and recover with backoff.
      await this.closeGeneration(delivery.generation, true);
      return false;
    }

    if (!this.safeAckSingle(delivery)) {
      await this.closeGeneration(delivery.generation, true);
      return false;
    }
    return true;
  }

  public async flushBatch(): Promise<void> {
    if (this.flushing || this.batch.length === 0) return;
    this.clearBatchTimer();
    this.flushing = true;

    const current = this.batch;
    this.batch = [];

    try {
      for (const delivery of current) {
        if (delivery.generation !== this.generation) continue;
        const ok = await this.processMainDelivery(delivery);
        if (!ok) {
          // Generation was closed for recovery; remaining deliveries will be requeued by broker.
          break;
        }
      }
    } finally {
      this.flushing = false;
      // R50: Continue draining residual admitted batches while in 'accepting' OR 'draining'.
      // Stop only once 'stopped' has been reached.
      if (this.batch.length > 0 && this.lifecycleState !== 'stopped') {
        if (this.lifecycleState === 'draining' || this.batch.length >= this.cfg.batchSize) {
          setImmediate(() => {
            void this.flushBatch();
          });
        } else {
          this.scheduleBatchFlush();
        }
      }
    }
  }

  public async handleBridgeMessage(msg: amqplib.ConsumeMessage, chan: amqplib.Channel, gen: number): Promise<void> {
    if (this.stopping || gen !== this.generation) return;
    this.activeBridgeCount += 1;
    const delivery: DeliveryRecord = { msg, channel: chan, generation: gen, acked: false };
    const rawBuf = msg.content;

    try {
      if (rawBuf.byteLength > MAX_EVENT_ENVELOPE_BYTES) {
        const digest = crypto.createHash('sha256').update(rawBuf).digest('hex');
        await this.persistence.upsertQuarantine(digest, 'dlq_envelope_too_large', rawBuf.byteLength);
        this.metrics.bridgeQuarantined += 1;
        if (!this.safeAckSingle(delivery)) {
          await this.closeGeneration(gen, true);
        }
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        const digest = crypto.createHash('sha256').update(rawBuf).digest('hex');
        await this.persistence.upsertQuarantine(digest, 'dlq_invalid_json', rawBuf.byteLength);
        this.metrics.bridgeQuarantined += 1;
        if (!this.safeAckSingle(delivery)) {
          await this.closeGeneration(gen, true);
        }
        return;
      }

      // R39: Accept validated minimal quarantine envelopes produced by the main worker.
      const qCheck = validateQuarantineEnvelopeV2(parsed);
      if (qCheck.ok) {
        await this.persistence.upsertQuarantine(qCheck.value.digest, qCheck.value.reason, qCheck.value.byteLength);
        this.metrics.bridgeQuarantined += 1;
        if (!this.safeAckSingle(delivery)) {
          await this.closeGeneration(gen, true);
        }
        return;
      }

      const check = validateDeadLetterEnvelopeV2(parsed);
      if (!check.ok) {
        const digest = crypto.createHash('sha256').update(rawBuf).digest('hex');
        await this.persistence.upsertQuarantine(digest, `dlq_${check.reason}`, rawBuf.byteLength);
        this.metrics.bridgeQuarantined += 1;
        if (!this.safeAckSingle(delivery)) {
          await this.closeGeneration(gen, true);
        }
        return;
      }

      const sanitizedEvent = sanitizeEventDefenseInDepth(check.value.event);
      if (!sanitizedEvent) {
        const digest = crypto.createHash('sha256').update(rawBuf).digest('hex');
        await this.persistence.upsertQuarantine(digest, 'dlq_sanitization_failed', rawBuf.byteLength);
        this.metrics.bridgeQuarantined += 1;
        if (!this.safeAckSingle(delivery)) {
          await this.closeGeneration(gen, true);
        }
        return;
      }

      await this.persistence.upsertDeadLetter({
        ...check.value,
        event: sanitizedEvent
      });
      this.metrics.bridgePersisted += 1;
      if (!this.safeAckSingle(delivery)) {
        await this.closeGeneration(gen, true);
      }
    } catch {
      // DB unavailable: leave unacked, close bridge/connection generation and recover with backoff.
      await this.closeGeneration(gen, true);
    } finally {
      this.activeBridgeCount = Math.max(0, this.activeBridgeCount - 1);
    }
  }

  public stop(drainTimeoutMs: number = 5_000, disconnectMongo: boolean = false): Promise<{ ok: boolean; drained: boolean; errors: string[] }> {
    if (this.stopPromise) return this.stopPromise;

    this.stopPromise = (async () => {
      const deadline = Date.now() + Math.max(0, drainTimeoutMs);
      const remainingMs = () => deadline - Date.now();
      const errors: string[] = [];

      const runWithBudget = async (label: string, fn: () => Promise<void>): Promise<void> => {
        const budget = remainingMs();
        if (budget <= 0) {
          errors.push(`${label}:deadline_exceeded`);
          return;
        }
        let timer: NodeJS.Timeout | null = null;
        try {
          await Promise.race([
            fn(),
            new Promise<void>((_, reject) => {
              timer = setTimeout(() => reject(new Error(`${label}_timeout`)), budget);
            })
          ]);
        } catch (err: any) {
          errors.push(`${label}:${err?.name || 'Error'}`);
        } finally {
          if (timer) clearTimeout(timer);
        }
      };

      // 1. Mark readiness unavailable immediately and enter draining state.
      if (this.lifecycleState !== 'stopped') {
        this.lifecycleState = 'draining';
      }
      if (this.reconnectTimer) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this.clearBatchTimer();

      // 2. Cancel consumers so broker stops pushing new deliveries (bounded by shared deadline).
      if (this.mainChan && this.mainConsumerTag) {
        const chan = this.mainChan;
        const tag = this.mainConsumerTag;
        this.mainConsumerTag = null;
        await runWithBudget('cancel_main', () => chan.cancel(tag).then(() => undefined));
      }
      if (this.bridgeChan && this.bridgeConsumerTag) {
        const chan = this.bridgeChan;
        const tag = this.bridgeConsumerTag;
        this.bridgeConsumerTag = null;
        await runWithBudget('cancel_bridge', () => chan.cancel(tag).then(() => undefined));
      }

      // 3. Drain already-admitted main-queue batch (including residuals arriving mid-flush) and bridge work.
      if (this.batch.length > 0 && !this.flushing && remainingMs() > 0) {
        void this.flushBatch();
      }
      while ((this.flushing || this.batch.length > 0 || this.activeBridgeCount > 0) && remainingMs() > 0) {
        if (this.batch.length > 0 && !this.flushing) {
          void this.flushBatch();
        }
        await new Promise((r) => setTimeout(r, Math.min(25, Math.max(1, remainingMs()))));
      }

      const drained = !this.flushing && this.batch.length === 0 && this.activeBridgeCount === 0;
      if (!drained) {
        errors.push('drain_incomplete');
      }

      // 4. Transition to stopped (terminal), invalidate active generation so zero late ACKs occur,
      //    and initiate broker/DB/health closure reporting any rejected close operations truthfully.
      const prevGen = this.generation;
      this.lifecycleState = 'stopped';
      this.generation += 1;

      const closeBrokerNow = async () => {
        const closeErrors: string[] = [];
        const conn = this.conn;
        const mainChan = this.mainChan;
        const bridgeChan = this.bridgeChan;
        const dlqConfirmChan = this.dlqConfirmChan;
        this.conn = null;
        this.mainChan = null;
        this.bridgeChan = null;
        this.dlqConfirmChan = null;
        this.mainConsumerTag = null;
        this.bridgeConsumerTag = null;

        // Task 2: Initiate all channel and broker connection closures concurrently via allSettled
        // so a stalled channel close NEVER blocks remaining channel or connection closures.
        const closeTargets: Array<[string, any]> = [
          ['mainChan', mainChan],
          ['bridgeChan', bridgeChan],
          ['dlqConfirmChan', dlqConfirmChan],
          ['conn', conn]
        ];
        const results = await Promise.allSettled(
          closeTargets
            .filter(([, target]) => target && typeof target.close === 'function')
            .map(async ([name, target]) => {
              try {
                await target.close();
              } catch (err: any) {
                closeErrors.push(`${name}_close:${err?.name || 'Error'}`);
              }
            })
        );
        for (const r of results) {
          if (r.status === 'rejected') {
            closeErrors.push(`close_rejected:${r.reason?.name || 'Error'}`);
          }
        }
        if (closeErrors.length > 0) {
          throw new Error(closeErrors.join(','));
        }
      };

      // Always initiate closure even if drain deadline expired; bound any waiting to remaining budget.
      if (remainingMs() <= 0) {
        errors.push(`close_generation:deadline_exceeded(gen=${prevGen})`);
        void closeBrokerNow().catch((err: any) => {
          errors.push(`close_generation:${err?.message || err?.name || 'Error'}`);
        });
      } else {
        await runWithBudget('close_generation', closeBrokerNow);
      }

      if (disconnectMongo && mongoose.connection.readyState !== 0) {
        await runWithBudget('mongo_disconnect', () => mongoose.disconnect());
      }

      if (remainingMs() <= 0) {
        errors.push('health_close:deadline_exceeded');
        void this.stopHealthServer().catch(() => {});
      } else {
        await runWithBudget('health_close', () => this.stopHealthServer());
      }

      return { ok: drained && errors.length === 0, drained, errors };
    })();

    return this.stopPromise;
  }
}

let defaultRuntime: AuditWorkerRuntime | null = null;

export async function startWorker(): Promise<AuditWorkerRuntime> {
  const runtime = new AuditWorkerRuntime();
  defaultRuntime = runtime;
  const healthPortRaw = process.env.WORKER_HEALTH_PORT;
  const healthPort = healthPortRaw ? Number(healthPortRaw) : 9091;
  if (!Number.isSafeInteger(healthPort) || healthPort < 1 || healthPort > 65535) {
    throw new Error('FATAL: WORKER_HEALTH_PORT must be an integer between 1 and 65535.');
  }
  await runtime.startHealthServer(healthPort);
  try {
    await runtime.start(true);
  } catch (err) {
    await runtime.stop(500, true).catch(() => {});
    defaultRuntime = null;
    throw err;
  }
  console.log(`AegisGate Async Audit Worker v2 is fully online — connected to MongoDB and RabbitMQ (audit=${AUDIT_QUEUE_V2}, dlq=${DLX_QUEUE_V2}).`);
  return runtime;
}

export async function stopWorker(): Promise<{ ok: boolean; drained: boolean; errors: string[] }> {
  if (defaultRuntime) {
    const rt = defaultRuntime;
    defaultRuntime = null;
    return rt.stop(5_000, true);
  }
  return { ok: true, drained: true, errors: [] };
}
