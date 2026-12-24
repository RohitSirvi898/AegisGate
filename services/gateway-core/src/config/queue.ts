import crypto from 'node:crypto';

import amqplib from 'amqplib';

import {
  assertV2Topology,
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2,
  EVENT_SCHEMA_VERSION,
  generateEventId,
  getV2TopologyConfig,
  isValidObjectIdString,
  MAX_BODY_PREVIEW_BYTES,
  MAX_CLIENT_IP_LEN,
  MAX_EVENT_ENVELOPE_BYTES,
  MAX_REASON_LEN,
  MAX_SHORT_FIELD_LEN,
  MAX_SUMMARY_LEN,
  truncateUtf8CodePoints,
  validateCanonicalEventV2,
  type CanonicalEventV2,
  type EventKind,
  type EventSeverity,
  type TopologyAssertChannel,
  type TopologyConfig
} from '../utils/eventContract.js';
import {
  deriveDeterministicRequestId,
  sanitizeClientIpForTelemetry,
  sanitizePathForTelemetry,
  sanitizePayload,
  scrubString
} from '../utils/piiScrubber.js';

export {
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2
};

export type PublishOutcome = 'confirmed' | 'rejected' | 'ambiguous';

export interface PublishConfirmResult {
  ok: boolean;
  confirmed: boolean;
  outcome: PublishOutcome;
  eventId?: string;
  reason?: string;
}

export interface AdmitEventResult {
  admitted: boolean;
  confirmed: boolean;
  eventId?: string;
  reason?: string;
}

export interface PublisherDropCounters {
  sanitizationFailed: number;
  validationFailed: number;
  oversized: number;
  queueFull: number;
  bytesFull: number;
  expired: number;
  retriesExhausted: number;
  shuttingDown: number;
}

export interface PublisherSnapshot {
  state: 'disconnected' | 'connecting' | 'connected' | 'shutting_down';
  generation: number;
  pausedForDrain: boolean;
  admitted: number;
  confirmed: number;
  returned: number;
  nacked: number;
  timedOut: number;
  pendingCount: number;
  pendingBytes: number;
  inFlightCount: number;
  inFlightBytes: number;
  dropped: PublisherDropCounters;
}

export interface PublisherConfig {
  maxPendingCount: number;
  maxPendingBytes: number;
  maxInFlight: number;
  confirmTimeoutMs: number;
  maxPendingAgeMs: number;
  maxRetries: number;
  reconnectBaseMs: number;
  reconnectMaxMs: number;
  retryBackoffBaseMs: number;
  retryBackoffMaxMs: number;
  topologyOverrides?: Partial<TopologyConfig> | undefined;
}

const DEFAULT_CONFIG: PublisherConfig = {
  maxPendingCount: 1_000,
  maxPendingBytes: 8 * 1024 * 1024,
  maxInFlight: 32,
  confirmTimeoutMs: 2_000,
  maxPendingAgeMs: 5 * 60 * 1_000,
  maxRetries: 5,
  reconnectBaseMs: 1_000,
  reconnectMaxMs: 30_000,
  retryBackoffBaseMs: 250,
  retryBackoffMaxMs: 5_000
};

export interface ConfirmChannelLike extends TopologyAssertChannel {
  publish(
    exchange: string,
    routingKey: string,
    content: Buffer,
    options: amqplib.Options.Publish,
    callback?: (err: unknown, ok: unknown) => void
  ): boolean;
  on(event: string, listener: (...args: any[]) => void): unknown;
  close(): Promise<unknown>;
}

export interface ConnectionLike {
  createConfirmChannel(): Promise<ConfirmChannelLike>;
  on(event: string, listener: (...args: any[]) => void): unknown;
  close(): Promise<unknown>;
}

export type QueueConnector = (url: string) => Promise<ConnectionLike>;

interface QueuedItem {
  eventId: string;
  buffer: Buffer;
  byteLength: number;
  enqueuedAt: number;
  attempts: number;
  nextAttemptAt: number;
}

interface InFlightItem {
  pubId: string;
  eventId: string;
  byteLength: number;
  kind: 'best_effort' | 'confirmed_only';
  returned: boolean;
  settled: boolean;
  timer: NodeJS.Timeout;
  resolve: (result: PublishConfirmResult) => void;
}

const DEFAULT_CONNECTOR: QueueConnector = async (url: string) => {
  return (await amqplib.connect(url)) as unknown as ConnectionLike;
};

let config: PublisherConfig = { ...DEFAULT_CONFIG };
let connector: QueueConnector = DEFAULT_CONNECTOR;
let rabbitUrl: string = process.env.RABBITMQ_URL || 'amqp://localhost:5672';

let activeConn: ConnectionLike | null = null;
let activeChan: ConfirmChannelLike | null = null;
let activeTopology: TopologyConfig = getV2TopologyConfig();
let currentGeneration = 0;
let state: 'disconnected' | 'connecting' | 'connected' | 'shutting_down' = 'disconnected';
let pausedForDrain = false;
let shuttingDown = false;

let reconnectTimer: NodeJS.Timeout | null = null;
let retryBackoffTimer: NodeJS.Timeout | null = null;
let reconnectAttempts = 0;
let drainingQueue = false;

const pendingQueue: QueuedItem[] = [];
let pendingBytes = 0;
let inFlightBytes = 0;
const inFlightByPubId = new Map<string, InFlightItem>();

let admittedTotal = 0;
let confirmedTotal = 0;
let returnedTotal = 0;
let nackedTotal = 0;
let timedOutTotal = 0;

const dropped: PublisherDropCounters = {
  sanitizationFailed: 0,
  validationFailed: 0,
  oversized: 0,
  queueFull: 0,
  bytesFull: 0,
  expired: 0,
  retriesExhausted: 0,
  shuttingDown: 0
};

function clearReconnectTimer(): void {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function clearRetryBackoffTimer(): void {
  if (retryBackoffTimer) {
    clearTimeout(retryBackoffTimer);
    retryBackoffTimer = null;
  }
}

function settleInFlight(pubId: string, result: PublishConfirmResult): void {
  const entry = inFlightByPubId.get(pubId);
  if (!entry || entry.settled) return;
  entry.settled = true;
  clearTimeout(entry.timer);
  inFlightByPubId.delete(pubId);
  inFlightBytes = Math.max(0, inFlightBytes - entry.byteLength);
  if (result.confirmed) {
    confirmedTotal += 1;
  }
  entry.resolve(result);
}

function settleAllInFlight(reason: string): void {
  for (const pubId of Array.from(inFlightByPubId.keys())) {
    settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'ambiguous', reason });
  }
}

function safeCloseGeneration(expectedGen: number, reason: string, scheduleRetry: boolean): void {
  if (expectedGen !== currentGeneration) return;
  const conn = activeConn;
  const chan = activeChan;
  activeConn = null;
  activeChan = null;
  pausedForDrain = false;
  currentGeneration += 1;

  if (!shuttingDown) {
    state = 'disconnected';
  }

  settleAllInFlight(reason);

  if (chan) {
    chan.close().catch(() => {});
  }
  if (conn) {
    conn.close().catch(() => {});
  }

  if (scheduleRetry && !shuttingDown) {
    scheduleReconnect();
  }
}

function scheduleReconnect(): void {
  if (shuttingDown || reconnectTimer || state === 'connecting' || state === 'connected') {
    return;
  }
  const delay = Math.min(
    config.reconnectBaseMs * Math.pow(2, reconnectAttempts),
    config.reconnectMaxMs
  );
  reconnectAttempts = Math.min(reconnectAttempts + 1, 10);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    void connectRabbitMQ();
  }, delay);
  reconnectTimer.unref?.();
}

export async function connectRabbitMQ(): Promise<boolean> {
  if (shuttingDown || state === 'connecting' || state === 'connected') {
    return state === 'connected';
  }
  clearReconnectTimer();
  state = 'connecting';
  const gen = ++currentGeneration;

  let conn: ConnectionLike | null = null;
  let chan: ConfirmChannelLike | null = null;

  try {
    conn = await connector(rabbitUrl);
    if (shuttingDown || gen !== currentGeneration) {
      await conn.close().catch(() => {});
      return false;
    }
    conn.on('error', () => {
      safeCloseGeneration(gen, 'connection_error', true);
    });
    conn.on('close', () => {
      safeCloseGeneration(gen, 'connection_closed', true);
    });

    chan = await conn.createConfirmChannel();
    if (shuttingDown || gen !== currentGeneration) {
      await chan.close().catch(() => {});
      await conn.close().catch(() => {});
      return false;
    }
    // R37: Attach channel listeners BEFORE topology assertion so partial init errors are handled.
    chan.on('return', (msg: amqplib.Message | undefined) => {
      if (gen !== currentGeneration) return;
      const pubId = msg?.properties?.headers?.['x-aegis-pub-id'];
      if (typeof pubId === 'string') {
        const entry = inFlightByPubId.get(pubId);
        if (entry && !entry.settled) {
          entry.returned = true;
          returnedTotal += 1;
        }
      }
    });
    chan.on('drain', () => {
      if (gen !== currentGeneration) return;
      pausedForDrain = false;
      scheduleDrain();
    });
    chan.on('error', () => {
      safeCloseGeneration(gen, 'channel_error', true);
    });
    chan.on('close', () => {
      safeCloseGeneration(gen, 'channel_closed', true);
    });

    activeTopology = await assertV2Topology(chan, config.topologyOverrides);
    if (shuttingDown || gen !== currentGeneration) {
      await chan.close().catch(() => {});
      await conn.close().catch(() => {});
      return false;
    }

    activeConn = conn;
    activeChan = chan;
    pausedForDrain = false;
    state = 'connected';
    reconnectAttempts = 0;

    scheduleDrain();
    return true;
  } catch {
    if (chan) await chan.close().catch(() => {});
    if (conn) await conn.close().catch(() => {});
    if (gen === currentGeneration && !shuttingDown) {
      state = 'disconnected';
      scheduleReconnect();
    }
    return false;
  }
}

export async function initQueue(): Promise<void> {
  shuttingDown = false;
  rabbitUrl = process.env.RABBITMQ_URL || 'amqp://localhost:5672';
  void connectRabbitMQ();
}

function sendOnActiveChannel(
  eventId: string,
  buffer: Buffer,
  timeoutMs: number,
  kind: 'best_effort' | 'confirmed_only' = 'confirmed_only'
): Promise<PublishConfirmResult> {
  const chan = activeChan;
  const gen = currentGeneration;
  if (!chan || state !== 'connected') {
    return Promise.resolve({ ok: false, confirmed: false, outcome: 'rejected', eventId, reason: 'broker_unavailable' });
  }
  if (pausedForDrain) {
    return Promise.resolve({ ok: false, confirmed: false, outcome: 'rejected', eventId, reason: 'backpressure_paused' });
  }
  if (inFlightByPubId.size >= config.maxInFlight) {
    return Promise.resolve({ ok: false, confirmed: false, outcome: 'rejected', eventId, reason: 'inflight_saturated' });
  }

  const pubId = crypto.randomUUID();
  const byteLength = buffer.byteLength;

  return new Promise<PublishConfirmResult>((resolve) => {
    const timer = setTimeout(() => {
      timedOutTotal += 1;
      settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'ambiguous', eventId, reason: 'confirm_timeout' });
      // Invalidate timed-out generation so unresolved confirms cannot accumulate.
      safeCloseGeneration(gen, 'confirm_timeout', true);
    }, timeoutMs);

    const entry: InFlightItem = {
      pubId,
      eventId,
      byteLength,
      kind,
      returned: false,
      settled: false,
      timer,
      resolve
    };

    inFlightByPubId.set(pubId, entry);
    inFlightBytes += byteLength;

    try {
      const wrote = chan.publish(
        activeTopology.auditExchange,
        activeTopology.auditRoutingKey,
        buffer,
        {
          persistent: true,
          mandatory: true,
          messageId: eventId,
          contentType: 'application/json',
          headers: {
            'x-aegis-pub-id': pubId,
            'x-aegis-schema': EVENT_SCHEMA_VERSION
          }
        },
        (err: unknown) => {
          if (gen !== currentGeneration) return;
          if (err) {
            // R40: amqplib emits Error('message nacked') for broker Basic.Nack,
            // and Error('channel closed') (or other errors) for ambiguous transport loss.
            const errMsg = err instanceof Error ? err.message.toLowerCase() : '';
            if (errMsg === 'message nacked') {
              nackedTotal += 1;
              settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'rejected', eventId, reason: 'broker_nack' });
            } else {
              settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'ambiguous', eventId, reason: 'channel_closed' });
            }
            return;
          }
          if (entry.returned) {
            // ACK on a mandatory-returned (unroutable) message is NOT success.
            settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'rejected', eventId, reason: 'message_returned' });
            return;
          }
          settleInFlight(pubId, { ok: true, confirmed: true, outcome: 'confirmed', eventId });
        }
      );

      if (!wrote) {
        // Client write-buffer backpressure, NOT a failed send. Do not duplicate.
        pausedForDrain = true;
      }
    } catch {
      settleInFlight(pubId, { ok: false, confirmed: false, outcome: 'ambiguous', eventId, reason: 'publish_error' });
      safeCloseGeneration(gen, 'publish_error', true);
    }
  });
}

function scheduleDrain(): void {
  if (drainingQueue) return;
  setImmediate(() => {
    void drainBestEffortQueue();
  });
}

function scheduleDrainAfter(delayMs: number): void {
  if (shuttingDown || retryBackoffTimer) return;
  retryBackoffTimer = setTimeout(() => {
    retryBackoffTimer = null;
    if (pendingQueue.length > 0 && state === 'connected' && !pausedForDrain) {
      scheduleDrain();
    }
  }, Math.max(10, delayMs));
  retryBackoffTimer.unref?.();
}

async function drainBestEffortQueue(): Promise<void> {
  if (drainingQueue) return;
  drainingQueue = true;

  try {
    const now = Date.now();
    let earliestFuture = Number.POSITIVE_INFINITY;
    let processedThisPass = 0;
    const maxPass = pendingQueue.length;

    while (processedThisPass < maxPass && pendingQueue.length > 0 && state === 'connected' && !pausedForDrain) {
      if (inFlightByPubId.size >= config.maxInFlight) {
        break;
      }

      const item = pendingQueue[0]!;
      processedThisPass += 1;

      if (now - item.enqueuedAt > config.maxPendingAgeMs) {
        pendingQueue.shift();
        pendingBytes = Math.max(0, pendingBytes - item.byteLength);
        dropped.expired += 1;
        continue;
      }

      if (item.nextAttemptAt > now) {
        earliestFuture = Math.min(earliestFuture, item.nextAttemptAt);
        pendingQueue.push(pendingQueue.shift()!);
        continue;
      }

      pendingQueue.shift();
      pendingBytes = Math.max(0, pendingBytes - item.byteLength);

      const sendPromise = sendOnActiveChannel(item.eventId, item.buffer, config.confirmTimeoutMs, 'best_effort');
      void sendPromise.then((res) => {
        if (!res.confirmed) {
          if (shuttingDown) {
            dropped.shuttingDown += 1;
          } else {
            item.attempts += 1;
            if (item.attempts > config.maxRetries) {
              dropped.retriesExhausted += 1;
            } else if (Date.now() - item.enqueuedAt > config.maxPendingAgeMs) {
              dropped.expired += 1;
            } else if (pendingQueue.length + inFlightByPubId.size >= config.maxPendingCount) {
              dropped.queueFull += 1;
            } else if (pendingBytes + inFlightBytes + item.byteLength > config.maxPendingBytes) {
              dropped.bytesFull += 1;
            } else {
              const backoff = Math.min(
                config.retryBackoffBaseMs * Math.pow(2, item.attempts - 1),
                config.retryBackoffMaxMs
              );
              item.nextAttemptAt = Date.now() + backoff;
              pendingQueue.push(item);
              pendingBytes += item.byteLength;
              scheduleDrainAfter(backoff);
            }
          }
        }
        if (pendingQueue.length > 0 && state === 'connected' && !pausedForDrain) {
          const nextReady = pendingQueue.some((q) => q.nextAttemptAt <= Date.now());
          if (nextReady) scheduleDrain();
        }
      });
    }

    if (Number.isFinite(earliestFuture) && earliestFuture > now) {
      scheduleDrainAfter(earliestFuture - now);
    }
  } finally {
    drainingQueue = false;
  }
}

export interface BuildCanonicalEventInput {
  eventId?: string | undefined;
  kind: EventKind;
  requestId?: string | undefined;
  projectId?: string | null | undefined;
  timestamp?: string | undefined;
  clientIp?: string | undefined;
  method?: string | undefined;
  path?: string | undefined;
  statusCode: number;
  replayGeneration?: number | undefined;
  errorCode?: string | undefined;
  rule?: string | undefined;
  attackVector?: string | undefined;
  category?: string | undefined;
  severity?: EventSeverity | undefined;
  summary?: string | undefined;
  bodyPreview?: unknown;
  omitBodyPreview?: boolean | undefined;
  reportedClientIp?: string | undefined;
  reportedTimestamp?: string | undefined;
}

function sanitizeOptionalShort(raw: unknown, maxBytes: number): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  return truncateUtf8CodePoints(scrubString(trimmed), maxBytes);
}

function sanitizeBodyPreview(raw: unknown, omit?: boolean): string | undefined {
  if (omit || raw === undefined || raw === null) return undefined;
  let serialized: string;
  try {
    if (typeof raw === 'string') {
      const scrubbed = sanitizePayload(raw);
      serialized = typeof scrubbed === 'string' ? scrubbed : JSON.stringify(scrubbed);
    } else if (typeof raw === 'object') {
      const scrubbed = sanitizePayload(raw);
      serialized = JSON.stringify(scrubbed);
    } else {
      return undefined;
    }
  } catch {
    // R36: Omit body previews that fail structured sanitization (never fall back to raw).
    return undefined;
  }
  const trimmed = serialized.trim();
  if (!trimmed) return undefined;
  return truncateUtf8CodePoints(scrubString(trimmed), MAX_BODY_PREVIEW_BYTES);
}

/**
 * Builds and validates a canonical v2 event at the single sanitization boundary.
 * Returns null if sanitization or validation fails (never falls back to raw data).
 */
export function buildCanonicalEventV2(input: BuildCanonicalEventInput): CanonicalEventV2 | null {
  try {
    const eventId = input.eventId ?? generateEventId();
    // R36: Deterministic safe requestId (unsafe/credential-shaped IDs become eventId).
    const requestId = deriveDeterministicRequestId(input.requestId, eventId);

    const projectId =
      input.projectId && isValidObjectIdString(input.projectId)
        ? input.projectId.toLowerCase()
        : null;

    const methodRaw = typeof input.method === 'string' ? input.method.toUpperCase().replace(/[^A-Z]/g, '') : 'GET';
    const method = (methodRaw || 'GET').slice(0, 16);
    const path = truncateUtf8CodePoints(sanitizePathForTelemetry(input.path || '/'), 512);
    const clientIp = sanitizeClientIpForTelemetry(input.clientIp);

    const candidate: CanonicalEventV2 = {
      schemaVersion: EVENT_SCHEMA_VERSION,
      eventId,
      kind: input.kind,
      requestId,
      projectId,
      timestamp: input.timestamp || new Date().toISOString(),
      clientIp: clientIp || 'unknown-client',
      method,
      path,
      statusCode: Number.isInteger(input.statusCode) && input.statusCode >= 100 && input.statusCode <= 599
        ? input.statusCode
        : 500,
      replayGeneration: input.replayGeneration ?? 0
    };

    const errorCode = sanitizeOptionalShort(input.errorCode, MAX_SHORT_FIELD_LEN);
    if (errorCode) candidate.errorCode = errorCode;

    const rule = sanitizeOptionalShort(input.rule, MAX_SHORT_FIELD_LEN);
    if (rule) candidate.rule = rule;

    const attackVector = sanitizeOptionalShort(input.attackVector, MAX_SHORT_FIELD_LEN);
    if (attackVector) candidate.attackVector = attackVector;

    const category = sanitizeOptionalShort(input.category, MAX_SHORT_FIELD_LEN);
    if (category) candidate.category = category;

    if (input.severity) candidate.severity = input.severity;

    const summary = sanitizeOptionalShort(input.summary, MAX_SUMMARY_LEN);
    if (summary) candidate.summary = summary;

    const bodyPreview = sanitizeBodyPreview(input.bodyPreview, input.omitBodyPreview);
    if (bodyPreview) candidate.bodyPreview = bodyPreview;

    const reportedClientIp = sanitizeOptionalShort(input.reportedClientIp, MAX_CLIENT_IP_LEN);
    if (reportedClientIp) candidate.reportedClientIp = reportedClientIp;

    if (typeof input.reportedTimestamp === 'string' && !Number.isNaN(Date.parse(input.reportedTimestamp))) {
      candidate.reportedTimestamp = new Date(input.reportedTimestamp).toISOString();
    }

    const validated = validateCanonicalEventV2(candidate);
    if (!validated.ok) {
      dropped.validationFailed += 1;
      return null;
    }
    return validated.value;
  } catch {
    dropped.sanitizationFailed += 1;
    return null;
  }
}

/**
 * Best-effort asynchronous admission into the unified confirm-channel publisher.
 * Never throws; drops new events on saturation/oversize/sanitization failure.
 */
export function admitTelemetryEvent(event: CanonicalEventV2): AdmitEventResult {
  if (shuttingDown) {
    dropped.shuttingDown += 1;
    return { admitted: false, confirmed: false, reason: 'shutting_down' };
  }

  const validated = validateCanonicalEventV2(event);
  if (!validated.ok) {
    dropped.validationFailed += 1;
    return { admitted: false, confirmed: false, reason: validated.reason };
  }

  // Same deterministic sanitization boundary as confirmed-only publication.
  const sanitized = buildCanonicalEventV2({
    ...validated.value,
    bodyPreview: validated.value.bodyPreview
  });
  if (!sanitized) {
    dropped.sanitizationFailed += 1;
    return { admitted: false, confirmed: false, eventId: validated.value.eventId, reason: 'sanitization_failed' };
  }

  const buffer = Buffer.from(JSON.stringify(sanitized), 'utf8');
  if (buffer.byteLength > MAX_EVENT_ENVELOPE_BYTES) {
    dropped.oversized += 1;
    return { admitted: false, confirmed: false, eventId: sanitized.eventId, reason: 'oversized' };
  }

  // R37: Count BOTH pending and in-flight publications against count & byte caps.
  if (pendingQueue.length + inFlightByPubId.size >= config.maxPendingCount) {
    dropped.queueFull += 1;
    return { admitted: false, confirmed: false, eventId: sanitized.eventId, reason: 'queue_full' };
  }

  if (pendingBytes + inFlightBytes + buffer.byteLength > config.maxPendingBytes) {
    dropped.bytesFull += 1;
    return { admitted: false, confirmed: false, eventId: sanitized.eventId, reason: 'bytes_full' };
  }

  pendingQueue.push({
    eventId: sanitized.eventId,
    buffer,
    byteLength: buffer.byteLength,
    enqueuedAt: Date.now(),
    attempts: 0,
    nextAttemptAt: 0
  });
  pendingBytes += buffer.byteLength;
  admittedTotal += 1;

  if (state === 'connected' && !pausedForDrain) {
    scheduleDrain();
  }

  return { admitted: true, confirmed: false, eventId: sanitized.eventId };
}

/**
 * Deadline-bounded confirmed-only publication for POST /analytics/telemetry and DLQ replay.
 * Does NOT enqueue into the best-effort buffer on failure.
 */
export async function publishCanonicalEventConfirmed(
  event: CanonicalEventV2,
  timeoutMs: number = config.confirmTimeoutMs
): Promise<PublishConfirmResult> {
  if (shuttingDown) {
    dropped.shuttingDown += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', reason: 'shutting_down' };
  }

  const validated = validateCanonicalEventV2(event);
  if (!validated.ok) {
    dropped.validationFailed += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', reason: validated.reason };
  }

  // R36: Deterministic defense-in-depth sanitization on confirmed-only publication path.
  const sanitized = buildCanonicalEventV2({
    ...validated.value,
    bodyPreview: validated.value.bodyPreview
  });
  if (!sanitized) {
    dropped.sanitizationFailed += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', eventId: validated.value.eventId, reason: 'sanitization_failed' };
  }

  const buffer = Buffer.from(JSON.stringify(sanitized), 'utf8');
  if (buffer.byteLength > MAX_EVENT_ENVELOPE_BYTES) {
    dropped.oversized += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', eventId: sanitized.eventId, reason: 'oversized' };
  }

  // R37: Apply combined pending + in-flight count and byte limits to confirmed-only publications too.
  if (pendingQueue.length + inFlightByPubId.size >= config.maxPendingCount) {
    dropped.queueFull += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', eventId: sanitized.eventId, reason: 'queue_full' };
  }

  if (pendingBytes + inFlightBytes + buffer.byteLength > config.maxPendingBytes) {
    dropped.bytesFull += 1;
    return { ok: false, confirmed: false, outcome: 'rejected', eventId: sanitized.eventId, reason: 'bytes_full' };
  }

  const boundedTimeout = Math.max(50, Math.min(timeoutMs, 10_000));
  return sendOnActiveChannel(sanitized.eventId, buffer, boundedTimeout);
}

/**
 * Thin compatibility wrapper for security_block best-effort admission.
 * Uses the unified confirm-channel publisher (no separate buffer or publish path).
 */
export async function publishThreatLog(payload: Record<string, unknown>): Promise<AdmitEventResult> {
  const event = buildCanonicalEventV2({
    kind: 'security_block',
    requestId: typeof payload.requestId === 'string' ? payload.requestId : undefined,
    projectId: typeof payload.projectId === 'string' ? payload.projectId : null,
    clientIp: typeof payload.clientIp === 'string' ? payload.clientIp : undefined,
    method: typeof payload.method === 'string' ? payload.method : 'POST',
    path: typeof payload.endpoint === 'string'
      ? payload.endpoint
      : typeof payload.path === 'string'
        ? payload.path
        : '/',
    statusCode: typeof payload.statusCode === 'number' ? payload.statusCode : 403,
    rule: typeof payload.rule === 'string' ? payload.rule : undefined,
    attackVector: typeof payload.attackVector === 'string' ? payload.attackVector : undefined,
    category: typeof payload.category === 'string' ? payload.category : undefined,
    severity: (typeof payload.severity === 'string' ? payload.severity.toUpperCase() : 'HIGH') as EventSeverity,
    summary: typeof payload.summary === 'string' ? payload.summary : undefined,
    bodyPreview: payload.rawBody
  });

  if (!event) {
    return { admitted: false, confirmed: false, reason: 'validation_failed' };
  }
  return admitTelemetryEvent(event);
}

export async function shutdownQueue(timeoutMs: number = 3_000): Promise<void> {
  shuttingDown = true;
  clearReconnectTimer();
  clearRetryBackoffTimer();

  const deadline = Date.now() + Math.max(0, timeoutMs);

  // Attempt to drain already-admitted pending work while the broker remains connected and budget remains.
  if (Date.now() < deadline && state === 'connected' && !pausedForDrain && pendingQueue.length > 0) {
    await drainBestEffortQueue();
  }

  while ((inFlightByPubId.size > 0 || (state === 'connected' && !pausedForDrain && pendingQueue.length > 0)) && Date.now() < deadline) {
    if (state === 'connected' && !pausedForDrain && pendingQueue.length > 0 && !drainingQueue) {
      await drainBestEffortQueue();
    }
    await new Promise((r) => setTimeout(r, Math.min(25, Math.max(1, deadline - Date.now()))));
  }

  state = 'shutting_down';

  // Explicitly account for any pending or unresolved best-effort items discarded on shutdown.
  if (pendingQueue.length > 0) {
    dropped.shuttingDown += pendingQueue.length;
    pendingQueue.length = 0;
    pendingBytes = 0;
  }

  safeCloseGeneration(currentGeneration, 'shutdown', false);
  state = 'disconnected';
}

export function getPublisherSnapshot(): PublisherSnapshot {
  return {
    state,
    generation: currentGeneration,
    pausedForDrain,
    admitted: admittedTotal,
    confirmed: confirmedTotal,
    returned: returnedTotal,
    nacked: nackedTotal,
    timedOut: timedOutTotal,
    pendingCount: pendingQueue.length,
    pendingBytes,
    inFlightCount: inFlightByPubId.size,
    inFlightBytes,
    dropped: { ...dropped }
  };
}

export function isQueuePublisherReady(): boolean {
  return state === 'connected' && activeConn !== null && activeChan !== null && !shuttingDown;
}

export function getRabbitConnection(): ConnectionLike | null {
  return activeConn;
}

export function getRabbitChannel(): ConfirmChannelLike | null {
  return activeChan;
}

/**
 * TEST-ONLY helper to inject a controlled connector and/or config overrides.
 */
export function configureQueueForTest(options: {
  connector?: QueueConnector | undefined;
  url?: string | undefined;
  config?: Partial<PublisherConfig> | undefined;
}): void {
  if (options.connector !== undefined) connector = options.connector;
  if (options.url !== undefined) rabbitUrl = options.url;
  if (options.config !== undefined) config = { ...DEFAULT_CONFIG, ...options.config };
}

export async function resetQueueForTest(): Promise<void> {
  clearReconnectTimer();
  clearRetryBackoffTimer();
  safeCloseGeneration(currentGeneration, 'test_reset', false);
  pendingQueue.length = 0;
  pendingBytes = 0;
  inFlightBytes = 0;
  inFlightByPubId.clear();
  admittedTotal = 0;
  confirmedTotal = 0;
  returnedTotal = 0;
  nackedTotal = 0;
  timedOutTotal = 0;
  for (const k of Object.keys(dropped) as (keyof PublisherDropCounters)[]) {
    dropped[k] = 0;
  }
  reconnectAttempts = 0;
  drainingQueue = false;
  pausedForDrain = false;
  shuttingDown = false;
  state = 'disconnected';
  connector = DEFAULT_CONNECTOR;
  config = { ...DEFAULT_CONFIG };
  rabbitUrl = process.env.RABBITMQ_URL || 'amqp://localhost:5672';
}

export function formatSafeDropReason(raw: string): string {
  return truncateUtf8CodePoints(scrubString(raw || 'unknown'), MAX_REASON_LEN);
}
