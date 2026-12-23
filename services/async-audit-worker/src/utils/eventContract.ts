import crypto from 'node:crypto';

export const EVENT_SCHEMA_VERSION = 2 as const;

// Versioned RabbitMQ v2 topology (isolated from legacy v1 drop-head queues)
export const AUDIT_EXCHANGE_V2 = 'aegis_security_bus.v2';
export const AUDIT_QUEUE_V2 = 'aegis.audit.v2';
export const AUDIT_ROUTING_KEY_V2 = 'audit.v2';

export const DLX_EXCHANGE_V2 = 'aegis_dlx.v2';
export const DLX_QUEUE_V2 = 'aegis.audit.dlq.v2';
export const DLX_ROUTING_KEY_V2 = 'dlq.v2';

export const DEFAULT_AUDIT_QUEUE_MAX_LENGTH = 100_000;
export const DEFAULT_AUDIT_QUEUE_MAX_BYTES = 128 * 1024 * 1024; // 128 MiB
export const DEFAULT_DLQ_MAX_LENGTH = 10_000;
export const DEFAULT_DLQ_MAX_BYTES = 64 * 1024 * 1024; // 64 MiB

export const MAX_EVENT_ENVELOPE_BYTES = 16 * 1024; // 16 KiB
export const MAX_BODY_PREVIEW_BYTES = 2 * 1024; // 2 KiB UTF-8
export const MAX_REPLAY_GENERATIONS = 3;

export const MAX_REQUEST_ID_LEN = 128;
export const MAX_METHOD_LEN = 16;
export const MAX_PATH_LEN = 512;
export const MAX_CLIENT_IP_LEN = 64;
export const MAX_SHORT_FIELD_LEN = 128;
export const MAX_SUMMARY_LEN = 512;
export const MAX_REASON_LEN = 256;
export const MAX_OBJECT_KEYS = 32;
export const MAX_JSON_DEPTH = 6;

const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const METHOD_REGEX = /^[A-Z]{1,16}$/;
const REQUEST_ID_REGEX = /^[A-Za-z0-9._-]{1,128}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const VALID_EVENT_KINDS = ['gateway_error', 'security_block', 'telemetry_ingest'] as const;
export type EventKind = (typeof VALID_EVENT_KINDS)[number];
const EVENT_KIND_SET = new Set<string>(VALID_EVENT_KINDS);

export const VALID_SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type EventSeverity = (typeof VALID_SEVERITIES)[number];
const SEVERITY_SET = new Set<string>(VALID_SEVERITIES);

export interface CanonicalEventV2 {
  schemaVersion: 2;
  eventId: string;
  kind: EventKind;
  requestId: string;
  projectId: string | null;
  timestamp: string;
  clientIp: string;
  method: string;
  path: string;
  statusCode: number;
  replayGeneration: number;
  errorCode?: string | undefined;
  rule?: string | undefined;
  attackVector?: string | undefined;
  category?: string | undefined;
  severity?: EventSeverity | undefined;
  summary?: string | undefined;
  bodyPreview?: string | undefined;
  reportedClientIp?: string | undefined;
  reportedTimestamp?: string | undefined;
}

export interface DeadLetterEnvelopeV2 {
  schemaVersion: 2;
  envelopeType: 'dead_letter';
  deadLetterId: string;
  eventId: string;
  projectId: string | null;
  replayGeneration: number;
  terminalReason: string;
  attempts: number;
  failedAt: string;
  event: CanonicalEventV2;
}

export interface QuarantineEnvelopeV2 {
  schemaVersion: 2;
  envelopeType: 'quarantine';
  deadLetterId: string;
  digest: string;
  reason: string;
  byteLength: number;
  failedAt: string;
}

const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_REGEX.test(value);
}

/**
 * Deterministic fingerprint over immutable canonical event fields,
 * explicitly excluding replayGeneration metadata (R38).
 */
export function buildCanonicalEventFingerprint(event: CanonicalEventV2): string {
  const immutable = {
    schemaVersion: event.schemaVersion,
    eventId: event.eventId,
    kind: event.kind,
    requestId: event.requestId,
    projectId: event.projectId,
    timestamp: event.timestamp,
    clientIp: event.clientIp,
    method: event.method,
    path: event.path,
    statusCode: event.statusCode,
    errorCode: event.errorCode ?? null,
    rule: event.rule ?? null,
    attackVector: event.attackVector ?? null,
    category: event.category ?? null,
    severity: event.severity ?? null,
    summary: event.summary ?? null,
    bodyPreview: event.bodyPreview ?? null,
    reportedClientIp: event.reportedClientIp ?? null,
    reportedTimestamp: event.reportedTimestamp ?? null
  };
  return crypto.createHash('sha256').update(JSON.stringify(immutable), 'utf8').digest('hex');
}

const ALLOWED_QUARANTINE_KEYS = new Set([
  'schemaVersion',
  'envelopeType',
  'deadLetterId',
  'digest',
  'reason',
  'byteLength',
  'failedAt'
]);

export function validateQuarantineEnvelopeV2(raw: unknown): ValidationResult<QuarantineEnvelopeV2> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'q_not_an_object' };
  }
  if (hasUnsafeKeysOrDepth(raw, 0)) {
    return { ok: false, reason: 'q_unsafe_structure' };
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_QUARANTINE_KEYS.has(key)) {
      return { ok: false, reason: 'q_unexpected_field' };
    }
  }
  if (obj.schemaVersion !== EVENT_SCHEMA_VERSION || obj.envelopeType !== 'quarantine') {
    return { ok: false, reason: 'q_invalid_header' };
  }
  if (!isValidSha256Hex(obj.digest)) {
    return { ok: false, reason: 'q_invalid_digest' };
  }
  const expectedId = `quarantine:${obj.digest}`;
  if (obj.deadLetterId !== expectedId) {
    return { ok: false, reason: 'q_id_mismatch' };
  }
  if (typeof obj.reason !== 'string' || obj.reason.length === 0 || Buffer.byteLength(obj.reason, 'utf8') > MAX_REASON_LEN) {
    return { ok: false, reason: 'q_invalid_reason' };
  }
  if (typeof obj.byteLength !== 'number' || !Number.isInteger(obj.byteLength) || obj.byteLength < 0 || obj.byteLength > 100 * 1024 * 1024) {
    return { ok: false, reason: 'q_invalid_byte_length' };
  }
  if (typeof obj.failedAt !== 'string' || obj.failedAt.length > 64 || Number.isNaN(Date.parse(obj.failedAt))) {
    return { ok: false, reason: 'q_invalid_failed_at' };
  }

  const normalized: QuarantineEnvelopeV2 = {
    schemaVersion: EVENT_SCHEMA_VERSION,
    envelopeType: 'quarantine',
    deadLetterId: expectedId,
    digest: obj.digest,
    reason: obj.reason,
    byteLength: obj.byteLength,
    failedAt: new Date(obj.failedAt).toISOString()
  };

  const byteLength = Buffer.byteLength(JSON.stringify(normalized), 'utf8');
  if (byteLength > MAX_EVENT_ENVELOPE_BYTES) {
    return { ok: false, reason: 'q_envelope_too_large' };
  }
  return { ok: true, value: normalized, byteLength };
}

export interface TopologyConfig {
  auditExchange: string;
  auditQueue: string;
  auditRoutingKey: string;
  dlxExchange: string;
  dlxQueue: string;
  dlxRoutingKey: string;
  auditMaxLength: number;
  auditMaxBytes: number;
  dlqMaxLength: number;
  dlqMaxBytes: number;
}

export function resolveBoundedInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid bounded integer configuration (expected ${min}..${max}).`);
  }
  return parsed;
}

export function getV2TopologyConfig(overrides?: Partial<TopologyConfig>): TopologyConfig {
  const envAuditMax = resolveBoundedInt(
    process.env.AUDIT_QUEUE_MAX_LENGTH,
    DEFAULT_AUDIT_QUEUE_MAX_LENGTH,
    1,
    1_000_000
  );
  const envAuditMaxBytes = resolveBoundedInt(
    process.env.AUDIT_QUEUE_MAX_BYTES,
    DEFAULT_AUDIT_QUEUE_MAX_BYTES,
    16 * 1024,
    2 * 1024 * 1024 * 1024
  );
  const envDlqMax = resolveBoundedInt(
    process.env.DLQ_QUEUE_MAX_LENGTH,
    DEFAULT_DLQ_MAX_LENGTH,
    1,
    500_000
  );
  const envDlqMaxBytes = resolveBoundedInt(
    process.env.DLQ_QUEUE_MAX_BYTES,
    DEFAULT_DLQ_MAX_BYTES,
    16 * 1024,
    1024 * 1024 * 1024
  );

  return {
    auditExchange: overrides?.auditExchange ?? AUDIT_EXCHANGE_V2,
    auditQueue: overrides?.auditQueue ?? AUDIT_QUEUE_V2,
    auditRoutingKey: overrides?.auditRoutingKey ?? AUDIT_ROUTING_KEY_V2,
    dlxExchange: overrides?.dlxExchange ?? DLX_EXCHANGE_V2,
    dlxQueue: overrides?.dlxQueue ?? DLX_QUEUE_V2,
    dlxRoutingKey: overrides?.dlxRoutingKey ?? DLX_ROUTING_KEY_V2,
    auditMaxLength: overrides?.auditMaxLength ?? envAuditMax,
    auditMaxBytes: overrides?.auditMaxBytes ?? envAuditMaxBytes,
    dlqMaxLength: overrides?.dlqMaxLength ?? envDlqMax,
    dlqMaxBytes: overrides?.dlqMaxBytes ?? envDlqMaxBytes
  };
}

export interface TopologyAssertChannel {
  assertExchange(exchange: string, type: string, options?: { durable?: boolean }): Promise<unknown>;
  assertQueue(queue: string, options?: { durable?: boolean; arguments?: Record<string, unknown> }): Promise<unknown>;
  bindQueue(queue: string, source: string, pattern: string): Promise<unknown>;
}

/**
 * Declares isolated v2 exchanges, bounded reject-publish queues, and single bindings.
 * Gateway and worker share this exact contract so initialization works in any start order.
 */
export async function assertV2Topology(
  chan: TopologyAssertChannel,
  overrides?: Partial<TopologyConfig>
): Promise<TopologyConfig> {
  const cfg = getV2TopologyConfig(overrides);

  await chan.assertExchange(cfg.auditExchange, 'direct', { durable: true });
  await chan.assertExchange(cfg.dlxExchange, 'direct', { durable: true });

  await chan.assertQueue(cfg.auditQueue, {
    durable: true,
    arguments: {
      'x-max-length': cfg.auditMaxLength,
      'x-max-length-bytes': cfg.auditMaxBytes,
      'x-overflow': 'reject-publish'
    }
  });
  await chan.bindQueue(cfg.auditQueue, cfg.auditExchange, cfg.auditRoutingKey);

  await chan.assertQueue(cfg.dlxQueue, {
    durable: true,
    arguments: {
      'x-max-length': cfg.dlqMaxLength,
      'x-max-length-bytes': cfg.dlqMaxBytes,
      'x-overflow': 'reject-publish'
    }
  });
  await chan.bindQueue(cfg.dlxQueue, cfg.dlxExchange, cfg.dlxRoutingKey);

  return cfg;
}

export function isValidObjectIdString(value: unknown): value is string {
  return typeof value === 'string' && OBJECT_ID_REGEX.test(value);
}

export function isValidUuidString(value: unknown): value is string {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

export function generateEventId(): string {
  return crypto.randomUUID();
}

export function buildDeadLetterId(
  projectId: string | null,
  eventId: string,
  replayGeneration: number
): string {
  const scope = projectId === null ? 'system' : projectId.toLowerCase();
  return `${scope}:${eventId.toLowerCase()}:${replayGeneration}`;
}

export function stripQueryAndFragment(rawPath: string): string {
  if (typeof rawPath !== 'string' || rawPath.length === 0) return '/';
  const qIdx = rawPath.indexOf('?');
  const hIdx = rawPath.indexOf('#');
  let cut = rawPath.length;
  if (qIdx >= 0 && qIdx < cut) cut = qIdx;
  if (hIdx >= 0 && hIdx < cut) cut = hIdx;
  const cleaned = rawPath.slice(0, cut).trim();
  if (!cleaned) return '/';
  return truncateUtf8CodePoints(cleaned, MAX_PATH_LEN);
}

/**
 * Truncates a string to at most `maxBytes` UTF-8 bytes without splitting Unicode code points.
 */
export function truncateUtf8CodePoints(input: string, maxBytes: number): string {
  if (maxBytes <= 0 || input.length === 0) return '';
  if (Buffer.byteLength(input, 'utf8') <= maxBytes) return input;

  let used = 0;
  let result = '';
  for (const ch of input) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > maxBytes) break;
    result += ch;
    used += chBytes;
  }
  return result;
}

function hasUnsafeKeysOrDepth(value: unknown, depth: number): boolean {
  if (depth > MAX_JSON_DEPTH) return true;
  if (value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    if (value.length > MAX_OBJECT_KEYS) return true;
    for (const item of value) {
      if (hasUnsafeKeysOrDepth(item, depth + 1)) return true;
    }
    return false;
  }
  const keys = Object.keys(value);
  if (keys.length > MAX_OBJECT_KEYS) return true;
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasUnsafeKeysOrDepth((value as Record<string, unknown>)[key], depth + 1)) return true;
  }
  return false;
}

const ALLOWED_EVENT_KEYS = new Set([
  'schemaVersion',
  'eventId',
  'kind',
  'requestId',
  'projectId',
  'timestamp',
  'clientIp',
  'method',
  'path',
  'statusCode',
  'replayGeneration',
  'errorCode',
  'rule',
  'attackVector',
  'category',
  'severity',
  'summary',
  'bodyPreview',
  'reportedClientIp',
  'reportedTimestamp'
]);

const ALLOWED_DLQ_KEYS = new Set([
  'schemaVersion',
  'envelopeType',
  'deadLetterId',
  'eventId',
  'projectId',
  'replayGeneration',
  'terminalReason',
  'attempts',
  'failedAt',
  'event'
]);

function checkOptionalString(
  obj: Record<string, unknown>,
  key: string,
  maxBytes: number
): { ok: true; value: string | undefined } | { ok: false; reason: string } {
  const val = obj[key];
  if (val === undefined) return { ok: true, value: undefined };
  if (typeof val !== 'string') return { ok: false, reason: `invalid_${key}_type` };
  if (Buffer.byteLength(val, 'utf8') > maxBytes) return { ok: false, reason: `${key}_too_large` };
  return { ok: true, value: val };
}

export type ValidationResult<T> =
  | { ok: true; value: T; byteLength: number }
  | { ok: false; reason: string };

export function validateCanonicalEventV2(raw: unknown): ValidationResult<CanonicalEventV2> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'not_an_object' };
  }
  if (hasUnsafeKeysOrDepth(raw, 0)) {
    return { ok: false, reason: 'unsafe_structure' };
  }

  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_EVENT_KEYS.has(key)) {
      return { ok: false, reason: 'unexpected_field' };
    }
  }

  if (obj.schemaVersion !== EVENT_SCHEMA_VERSION) {
    return { ok: false, reason: 'unsupported_schema_version' };
  }
  if (!isValidUuidString(obj.eventId)) {
    return { ok: false, reason: 'invalid_event_id' };
  }
  if (typeof obj.kind !== 'string' || !EVENT_KIND_SET.has(obj.kind)) {
    return { ok: false, reason: 'invalid_kind' };
  }
  if (typeof obj.requestId !== 'string' || !REQUEST_ID_REGEX.test(obj.requestId)) {
    return { ok: false, reason: 'invalid_request_id' };
  }
  if (obj.projectId !== null && !isValidObjectIdString(obj.projectId)) {
    return { ok: false, reason: 'invalid_project_id' };
  }
  if (typeof obj.timestamp !== 'string' || obj.timestamp.length > 64 || Number.isNaN(Date.parse(obj.timestamp))) {
    return { ok: false, reason: 'invalid_timestamp' };
  }
  if (typeof obj.clientIp !== 'string' || obj.clientIp.length === 0 || obj.clientIp.length > MAX_CLIENT_IP_LEN) {
    return { ok: false, reason: 'invalid_client_ip' };
  }
  if (typeof obj.method !== 'string' || !METHOD_REGEX.test(obj.method)) {
    return { ok: false, reason: 'invalid_method' };
  }
  if (typeof obj.path !== 'string' || obj.path.length === 0 || Buffer.byteLength(obj.path, 'utf8') > MAX_PATH_LEN) {
    return { ok: false, reason: 'invalid_path' };
  }
  if (obj.path.includes('?') || obj.path.includes('#')) {
    return { ok: false, reason: 'path_contains_query_or_fragment' };
  }
  if (typeof obj.statusCode !== 'number' || !Number.isInteger(obj.statusCode) || obj.statusCode < 100 || obj.statusCode > 599) {
    return { ok: false, reason: 'invalid_status_code' };
  }
  if (
    typeof obj.replayGeneration !== 'number' ||
    !Number.isInteger(obj.replayGeneration) ||
    obj.replayGeneration < 0 ||
    obj.replayGeneration > MAX_REPLAY_GENERATIONS
  ) {
    return { ok: false, reason: 'invalid_replay_generation' };
  }

  let severity: EventSeverity | undefined;
  if (obj.severity !== undefined) {
    if (typeof obj.severity !== 'string' || !SEVERITY_SET.has(obj.severity)) {
      return { ok: false, reason: 'invalid_severity' };
    }
    severity = obj.severity as EventSeverity;
  }

  const errorCode = checkOptionalString(obj, 'errorCode', MAX_SHORT_FIELD_LEN);
  if (!errorCode.ok) return errorCode;
  const rule = checkOptionalString(obj, 'rule', MAX_SHORT_FIELD_LEN);
  if (!rule.ok) return rule;
  const attackVector = checkOptionalString(obj, 'attackVector', MAX_SHORT_FIELD_LEN);
  if (!attackVector.ok) return attackVector;
  const category = checkOptionalString(obj, 'category', MAX_SHORT_FIELD_LEN);
  if (!category.ok) return category;
  const summary = checkOptionalString(obj, 'summary', MAX_SUMMARY_LEN);
  if (!summary.ok) return summary;
  const bodyPreview = checkOptionalString(obj, 'bodyPreview', MAX_BODY_PREVIEW_BYTES);
  if (!bodyPreview.ok) return bodyPreview;
  const reportedClientIp = checkOptionalString(obj, 'reportedClientIp', MAX_CLIENT_IP_LEN);
  if (!reportedClientIp.ok) return reportedClientIp;
  const reportedTimestamp = checkOptionalString(obj, 'reportedTimestamp', 64);
  if (!reportedTimestamp.ok) return reportedTimestamp;
  if (reportedTimestamp.value !== undefined && Number.isNaN(Date.parse(reportedTimestamp.value))) {
    return { ok: false, reason: 'invalid_reported_timestamp' };
  }

  const normalized: CanonicalEventV2 = {
    schemaVersion: EVENT_SCHEMA_VERSION,
    eventId: obj.eventId.toLowerCase(),
    kind: obj.kind as EventKind,
    requestId: obj.requestId,
    projectId: obj.projectId === null ? null : obj.projectId.toLowerCase(),
    timestamp: new Date(obj.timestamp).toISOString(),
    clientIp: obj.clientIp,
    method: obj.method,
    path: obj.path,
    statusCode: obj.statusCode,
    replayGeneration: obj.replayGeneration,
    ...(errorCode.value !== undefined ? { errorCode: errorCode.value } : {}),
    ...(rule.value !== undefined ? { rule: rule.value } : {}),
    ...(attackVector.value !== undefined ? { attackVector: attackVector.value } : {}),
    ...(category.value !== undefined ? { category: category.value } : {}),
    ...(severity !== undefined ? { severity } : {}),
    ...(summary.value !== undefined ? { summary: summary.value } : {}),
    ...(bodyPreview.value !== undefined ? { bodyPreview: bodyPreview.value } : {}),
    ...(reportedClientIp.value !== undefined ? { reportedClientIp: reportedClientIp.value } : {}),
    ...(reportedTimestamp.value !== undefined ? { reportedTimestamp: new Date(reportedTimestamp.value).toISOString() } : {})
  };

  let serialized: string;
  try {
    serialized = JSON.stringify(normalized);
  } catch {
    return { ok: false, reason: 'serialization_failed' };
  }

  const byteLength = Buffer.byteLength(serialized, 'utf8');
  if (byteLength > MAX_EVENT_ENVELOPE_BYTES) {
    return { ok: false, reason: 'envelope_too_large' };
  }

  return { ok: true, value: normalized, byteLength };
}

export function validateDeadLetterEnvelopeV2(raw: unknown): ValidationResult<DeadLetterEnvelopeV2> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'dlq_not_an_object' };
  }
  if (hasUnsafeKeysOrDepth(raw, 0)) {
    return { ok: false, reason: 'dlq_unsafe_structure' };
  }

  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_DLQ_KEYS.has(key)) {
      return { ok: false, reason: 'dlq_unexpected_field' };
    }
  }

  if (obj.schemaVersion !== EVENT_SCHEMA_VERSION || obj.envelopeType !== 'dead_letter') {
    return { ok: false, reason: 'dlq_invalid_header' };
  }

  const eventResult = validateCanonicalEventV2(obj.event);
  if (!eventResult.ok) {
    return { ok: false, reason: `dlq_invalid_event:${eventResult.reason}` };
  }
  const event = eventResult.value;

  if (typeof obj.eventId !== 'string' || obj.eventId.toLowerCase() !== event.eventId) {
    return { ok: false, reason: 'dlq_event_id_mismatch' };
  }
  const rawProjectId = obj.projectId === null ? null : (typeof obj.projectId === 'string' ? obj.projectId.toLowerCase() : undefined);
  if (rawProjectId !== event.projectId) {
    return { ok: false, reason: 'dlq_project_id_mismatch' };
  }
  if (obj.replayGeneration !== event.replayGeneration) {
    return { ok: false, reason: 'dlq_replay_generation_mismatch' };
  }
  const expectedDeadLetterId = buildDeadLetterId(event.projectId, event.eventId, event.replayGeneration);
  if (typeof obj.deadLetterId !== 'string' || obj.deadLetterId !== expectedDeadLetterId) {
    return { ok: false, reason: 'dlq_id_mismatch' };
  }
  if (typeof obj.terminalReason !== 'string' || obj.terminalReason.length === 0 || Buffer.byteLength(obj.terminalReason, 'utf8') > MAX_REASON_LEN) {
    return { ok: false, reason: 'dlq_invalid_reason' };
  }
  if (typeof obj.attempts !== 'number' || !Number.isInteger(obj.attempts) || obj.attempts < 0 || obj.attempts > 100) {
    return { ok: false, reason: 'dlq_invalid_attempts' };
  }
  if (typeof obj.failedAt !== 'string' || obj.failedAt.length > 64 || Number.isNaN(Date.parse(obj.failedAt))) {
    return { ok: false, reason: 'dlq_invalid_failed_at' };
  }

  const normalized: DeadLetterEnvelopeV2 = {
    schemaVersion: EVENT_SCHEMA_VERSION,
    envelopeType: 'dead_letter',
    deadLetterId: expectedDeadLetterId,
    eventId: event.eventId,
    projectId: event.projectId,
    replayGeneration: event.replayGeneration,
    terminalReason: obj.terminalReason,
    attempts: obj.attempts,
    failedAt: new Date(obj.failedAt).toISOString(),
    event
  };

  let serialized: string;
  try {
    serialized = JSON.stringify(normalized);
  } catch {
    return { ok: false, reason: 'dlq_serialization_failed' };
  }
  const byteLength = Buffer.byteLength(serialized, 'utf8');
  if (byteLength > MAX_EVENT_ENVELOPE_BYTES) {
    return { ok: false, reason: 'dlq_envelope_too_large' };
  }

  return { ok: true, value: normalized, byteLength };
}
