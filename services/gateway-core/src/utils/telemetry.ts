import {
  admitTelemetryEvent,
  buildCanonicalEventV2,
  getPublisherSnapshot
} from '../config/queue.js';

export interface TelemetryEvent {
  requestId: string;
  timestamp: string;
  projectId?: string | undefined;
  apiKeyId?: string | undefined;
  clientIp: string;
  method: string;
  path: string;
  statusCode: number;
  rule?: string | undefined;
  errorCode?: string | undefined;
  upstreamOrigin?: string | undefined;
  headers?: Record<string, string> | Record<string, any> | undefined;
  query?: Record<string, any> | string | undefined;
  rawBody?: string | undefined;
  omitBodyPreview?: boolean | undefined;
  attackVector?: string | undefined;
  summary?: string | undefined;
}

/**
 * Thin compatibility wrapper around the unified confirm-channel publisher in config/queue.ts.
 * Phase 5 retired the independent telemetry buffer and publish path.
 */
export function recordTelemetryEvent(event: TelemetryEvent): void {
  const canonical = buildCanonicalEventV2({
    kind: event.errorCode === 'request_blocked' ? 'security_block' : 'gateway_error',
    requestId: event.requestId,
    projectId: event.projectId ?? null,
    clientIp: event.clientIp,
    method: event.method,
    path: event.path,
    statusCode: event.statusCode,
    errorCode: event.errorCode,
    rule: event.rule,
    attackVector: event.attackVector,
    summary: event.summary,
    bodyPreview: event.omitBodyPreview ? undefined : event.rawBody,
    omitBodyPreview: event.omitBodyPreview
  });

  if (!canonical) return;
  admitTelemetryEvent(canonical);
}

export function getTelemetryDroppedTotal(): number {
  const d = getPublisherSnapshot().dropped;
  return (
    d.sanitizationFailed +
    d.validationFailed +
    d.oversized +
    d.queueFull +
    d.bytesFull +
    d.expired +
    d.retriesExhausted +
    d.shuttingDown
  );
}

export function getTelemetryBufferSize(): number {
  return getPublisherSnapshot().pendingCount;
}
