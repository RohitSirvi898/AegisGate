import assert from 'node:assert/strict';
import EventEmitter from 'node:events';

import {
  admitTelemetryEvent,
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  buildCanonicalEventV2,
  configureQueueForTest,
  connectRabbitMQ,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2,
  getPublisherSnapshot,
  publishCanonicalEventConfirmed,
  resetQueueForTest,
  shutdownQueue,
  type ConfirmChannelLike,
  type ConnectionLike
} from '../config/queue.js';
import {
  buildDeadLetterId,
  MAX_BODY_PREVIEW_BYTES,
  MAX_EVENT_ENVELOPE_BYTES,
  stripQueryAndFragment,
  truncateUtf8CodePoints,
  validateCanonicalEventV2,
  validateDeadLetterEnvelopeV2
} from '../utils/eventContract.js';
import { sanitizePayload, scrubString } from '../utils/piiScrubber.js';

console.log('🧪 Starting Gateway Phase 5 Telemetry & Publisher Tests...\n');

class FakeConfirmChannel extends EventEmitter implements ConfirmChannelLike {
  published: Array<{ exchange: string; routingKey: string; content: Buffer; options: any; cb?: ((err: unknown, ok: unknown) => void) | undefined }> = [];
  declaredExchanges: string[] = [];
  declaredQueues: Array<{ name: string; options: any }> = [];
  bindings: Array<{ queue: string; source: string; pattern: string }> = [];
  closed = false;
  writeReturn = true;
  autoConfirm: 'ack' | 'nack' | 'return_and_ack' | 'manual' = 'ack';

  async assertExchange(exchange: string) {
    this.declaredExchanges.push(exchange);
  }
  async assertQueue(queue: string, options?: any) {
    this.declaredQueues.push({ name: queue, options });
  }
  async bindQueue(queue: string, source: string, pattern: string) {
    this.bindings.push({ queue, source, pattern });
  }
  async close() {
    this.closed = true;
  }
  publish(exchange: string, routingKey: string, content: Buffer, options: any, cb?: (err: unknown, ok: unknown) => void): boolean {
    this.published.push({ exchange, routingKey, content, options, cb });
    if (this.autoConfirm === 'ack') {
      setImmediate(() => cb?.(null, {}));
    } else if (this.autoConfirm === 'nack') {
      setImmediate(() => cb?.(new Error('message nacked'), null));
    } else if (this.autoConfirm === 'return_and_ack') {
      setImmediate(() => {
        this.emit('return', { properties: { headers: options.headers } });
        cb?.(null, {});
      });
    }
    return this.writeReturn;
  }
}

class FakeConnection extends EventEmitter implements ConnectionLike {
  channel: FakeConfirmChannel;
  closed = false;
  constructor(channel: FakeConfirmChannel) {
    super();
    this.channel = channel;
  }
  async createConfirmChannel(): Promise<ConfirmChannelLike> {
    return this.channel;
  }
  async close() {
    this.closed = true;
  }
}

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => Promise<void> | void) {
  try {
    await resetQueueForTest();
    await fn();
    passed += 1;
    console.log(`  ✅ ${name}`);
  } catch (err: any) {
    failed += 1;
    console.error(`  ❌ ${name}:`, err?.message || err);
  }
}

const VALID_PROJECT = '507f1f77bcf86cd799439011';

await test('v2 topology declares isolated exchanges, bounded reject-publish queues, and single bindings', async () => {
  const chan = new FakeConfirmChannel();
  const conn = new FakeConnection(chan);
  configureQueueForTest({ connector: async () => conn });

  const ok = await connectRabbitMQ();
  assert.equal(ok, true);
  assert.deepEqual(chan.declaredExchanges, [AUDIT_EXCHANGE_V2, DLX_EXCHANGE_V2]);
  assert.equal(chan.declaredQueues.length, 2);
  assert.equal(chan.declaredQueues[0]!.name, AUDIT_QUEUE_V2);
  assert.equal(chan.declaredQueues[0]!.options.arguments['x-overflow'], 'reject-publish');
  assert.equal(chan.declaredQueues[1]!.name, DLX_QUEUE_V2);
  assert.equal(chan.declaredQueues[1]!.options.arguments['x-overflow'], 'reject-publish');
  assert.equal(chan.bindings.length, 2);
  assert.deepEqual(chan.bindings[0], { queue: AUDIT_QUEUE_V2, source: AUDIT_EXCHANGE_V2, pattern: AUDIT_ROUTING_KEY_V2 });
  assert.deepEqual(chan.bindings[1], { queue: DLX_QUEUE_V2, source: DLX_EXCHANGE_V2, pattern: DLX_ROUTING_KEY_V2 });
});

await test('canonical contract enforces query/fragment strip, UTF-8 code-point truncation, and redaction', () => {
  assert.equal(stripQueryAndFragment('/api/orders?token=secret#frag'), '/api/orders');
  const multiByte = '🔒'.repeat(1000); // 4 bytes each
  const truncated = truncateUtf8CodePoints(multiByte, MAX_BODY_PREVIEW_BYTES);
  assert.ok(Buffer.byteLength(truncated, 'utf8') <= MAX_BODY_PREVIEW_BYTES);
  assert.equal(truncated.includes('\uFFFD'), false);

  const key64 = 'ag_live_' + 'a'.repeat(48) + '1234567890abcdef';
  const key48 = 'ag_live_' + 'b'.repeat(32) + 'fedcba0987654321';
  const dirty = `k=${key64} k2=${key48} https://hooks.slack.com/services/T1/B2/SECRET Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123`;
  const scrubbed = scrubString(dirty);
  assert.equal(scrubbed.includes(key64), false);
  assert.equal(scrubbed.includes('1234567890abcdef'), false);
  assert.equal(scrubbed.includes(key48), false);
  assert.equal(scrubbed.includes('fedcba0987654321'), false);
  assert.equal(scrubbed.includes('hooks.slack.com'), false);
  assert.equal(scrubbed.includes('signature123'), false);

  // Prototype keys skipped
  const protoInput = JSON.parse('{"__proto__":{"polluted":true},"safe":"ok"}');
  const protoClean = sanitizePayload(protoInput);
  assert.equal(protoClean.safe, 'ok');
  assert.equal(({} as any).polluted, undefined);

  const event = buildCanonicalEventV2({
    kind: 'telemetry_ingest',
    projectId: VALID_PROJECT,
    path: '/v1/items?secret=1#h',
    statusCode: 202,
    bodyPreview: { ok: true, apiKey: key64 }
  });
  assert.ok(event);
  assert.equal(event.path, '/v1/items');
  assert.equal(event.bodyPreview?.includes(key64), false);
  assert.equal(validateCanonicalEventV2(event).ok, true);
  assert.ok(Buffer.byteLength(JSON.stringify(event), 'utf8') <= MAX_EVENT_ENVELOPE_BYTES);

  const dlqEnv = {
    schemaVersion: 2 as const,
    envelopeType: 'dead_letter' as const,
    deadLetterId: buildDeadLetterId(VALID_PROJECT, event.eventId, 0),
    eventId: event.eventId,
    projectId: VALID_PROJECT,
    replayGeneration: 0,
    terminalReason: 'db_write_failed',
    attempts: 3,
    failedAt: new Date().toISOString(),
    event
  };
  assert.equal(validateDeadLetterEnvelopeV2(dlqEnv).ok, true);
});

await test('confirm ACK succeeds, NACK fails, mandatory return + ACK fails', async () => {
  const chan = new FakeConfirmChannel();
  const conn = new FakeConnection(chan);
  configureQueueForTest({ connector: async () => conn });
  await connectRabbitMQ();

  const evt = buildCanonicalEventV2({ kind: 'telemetry_ingest', projectId: VALID_PROJECT, path: '/ok', statusCode: 202 })!;

  chan.autoConfirm = 'ack';
  const rAck = await publishCanonicalEventConfirmed(evt);
  assert.equal(rAck.confirmed, true);
  assert.equal(chan.published[0]!.options.mandatory, true);
  assert.equal(chan.published[0]!.options.persistent, true);
  assert.equal(chan.published[0]!.options.messageId, evt.eventId);

  chan.autoConfirm = 'nack';
  const rNack = await publishCanonicalEventConfirmed(evt);
  assert.equal(rNack.confirmed, false);
  assert.equal(rNack.reason, 'broker_nack');

  chan.autoConfirm = 'return_and_ack';
  const rRet = await publishCanonicalEventConfirmed(evt);
  assert.equal(rRet.confirmed, false);
  assert.equal(rRet.reason, 'message_returned');
});

await test('publish(false) pauses for drain without duplicating, then resumes on drain', async () => {
  const chan = new FakeConfirmChannel();
  const conn = new FakeConnection(chan);
  chan.autoConfirm = 'manual';
  chan.writeReturn = false;
  configureQueueForTest({ connector: async () => conn, config: { confirmTimeoutMs: 2_000 } });
  await connectRabbitMQ();

  const e1 = buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/a', statusCode: 503 })!;
  const e2 = buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/b', statusCode: 503 })!;
  admitTelemetryEvent(e1);
  admitTelemetryEvent(e2);
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(chan.published.length, 1, 'Must pause after publish(false) without duplicating');
  assert.equal(getPublisherSnapshot().pausedForDrain, true);
  assert.equal(getPublisherSnapshot().pendingCount, 1);

  // Confirm first and emit drain
  chan.writeReturn = true;
  chan.autoConfirm = 'ack';
  chan.published[0]!.cb?.(null, {});
  chan.emit('drain');
  await new Promise((r) => setTimeout(r, 50));

  assert.equal(chan.published.length, 2, 'Second queued event must drain asynchronously without new request');
  assert.equal(getPublisherSnapshot().pendingCount, 0);
  assert.equal(getPublisherSnapshot().confirmed, 2);
});

await test('confirm timeout closes generation and fails cleanly', async () => {
  const chan = new FakeConfirmChannel();
  const conn = new FakeConnection(chan);
  chan.autoConfirm = 'manual';
  configureQueueForTest({ connector: async () => conn, config: { confirmTimeoutMs: 60, reconnectBaseMs: 60_000 } });
  await connectRabbitMQ();

  const evt = buildCanonicalEventV2({ kind: 'telemetry_ingest', projectId: VALID_PROJECT, path: '/slow', statusCode: 202 })!;
  const res = await publishCanonicalEventConfirmed(evt, 60);
  assert.equal(res.confirmed, false);
  assert.equal(res.reason, 'confirm_timeout');
  assert.equal(chan.closed, true);
});

await test('best-effort queue enforces count cap and drop-new, shutdown stops cleanly', async () => {
  configureQueueForTest({ config: { maxPendingCount: 3 } });
  for (let i = 0; i < 5; i++) {
    const evt = buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: `/p${i}`, statusCode: 500 })!;
    admitTelemetryEvent(evt);
  }
  const snap = getPublisherSnapshot();
  assert.equal(snap.pendingCount, 3);
  assert.equal(snap.dropped.queueFull, 2);

  await shutdownQueue(200);
  const evtAfter = buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/after', statusCode: 500 })!;
  const resAfter = admitTelemetryEvent(evtAfter);
  assert.equal(resAfter.admitted, false);
  assert.equal(resAfter.reason, 'shutting_down');
});

await test('R36: encoded credentials in path and credential-shaped request IDs are scrubbed/omitted', () => {
  const key64 = 'ag_live_' + 'c'.repeat(48) + '1234567890abcdef';
  const encodedPath = `/users/${encodeURIComponent(key64)}/profile`;
  const evt = buildCanonicalEventV2({
    kind: 'gateway_error',
    requestId: key64,
    projectId: VALID_PROJECT,
    path: encodedPath,
    statusCode: 500,
    summary: `failed with ${key64}`
  });
  assert.ok(evt);
  assert.equal(evt.path, '/[REDACTED_PATH]');
  assert.notEqual(evt.requestId, key64, 'Credential-shaped requestId must be replaced with UUID');
  assert.equal(evt.summary?.includes(key64), false);
});

await test('R37: shutdown accounts for discarded pending work and error listeners attach before topology', async () => {
  const chan = new FakeConfirmChannel();
  const listenerOrder: string[] = [];
  const origOn = chan.on.bind(chan);
  chan.on = ((ev: string, fn: any) => {
    listenerOrder.push(`on:${ev}`);
    return origOn(ev, fn);
  }) as any;
  chan.assertExchange = async (exchange: string) => {
    listenerOrder.push(`assertExchange:${exchange}`);
    chan.declaredExchanges.push(exchange);
  };

  configureQueueForTest({
    connector: async () => new FakeConnection(chan),
    config: { maxPendingCount: 2, confirmTimeoutMs: 500 }
  });
  await connectRabbitMQ();

  const firstOnIdx = listenerOrder.findIndex((x) => x.startsWith('on:error'));
  const firstAssertIdx = listenerOrder.findIndex((x) => x.startsWith('assertExchange:'));
  assert.ok(firstOnIdx >= 0 && firstOnIdx < firstAssertIdx, 'error listener must be registered before topology assertion');

  await shutdownQueue(100);
  await resetQueueForTest();

  // Offline admission -> shutdown discards pending and increments dropped.shuttingDown
  configureQueueForTest({ config: { maxPendingCount: 3 } });
  admitTelemetryEvent(buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/1', statusCode: 500 })!);
  admitTelemetryEvent(buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/2', statusCode: 500 })!);
  assert.equal(getPublisherSnapshot().pendingCount, 2);
  await shutdownQueue(100);
  assert.equal(getPublisherSnapshot().pendingCount, 0);
  assert.equal(getPublisherSnapshot().dropped.shuttingDown, 2);
});

await test('R36/R40: deterministic requestId, IP sentinel, deep JSON omission, and amqplib nack vs channel_closed classification', async () => {
  const key64 = 'ag_live_' + 'e'.repeat(48) + '1234567890abcdef';
  const e1 = buildCanonicalEventV2({
    eventId: '11111111-1111-4111-8111-111111111111',
    kind: 'gateway_error',
    requestId: key64,
    clientIp: 'bad-ip-value',
    projectId: VALID_PROJECT,
    path: '/ok',
    statusCode: 500,
    bodyPreview: '{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":"deep"}}}}}}}}'
  });
  assert.ok(e1);
  assert.equal(e1.requestId, '11111111-1111-4111-8111-111111111111', 'Unsafe requestId must deterministically become eventId');
  assert.equal(e1.clientIp, 'unknown-client', 'Invalid clientIp must become sentinel');
  assert.equal(e1.bodyPreview, undefined, 'Overly deep JSON body preview must be omitted rather than emitted raw');

  const chan = new FakeConfirmChannel();
  chan.autoConfirm = 'manual';
  configureQueueForTest({ connector: async () => new FakeConnection(chan), config: { confirmTimeoutMs: 500 } });
  await connectRabbitMQ();

  const evt = buildCanonicalEventV2({ kind: 'telemetry_ingest', projectId: VALID_PROJECT, path: '/r40', statusCode: 202 })!;
  const pNack = publishCanonicalEventConfirmed(evt);
  await new Promise((r) => setTimeout(r, 10));
  chan.published[0]!.cb?.(new Error('message nacked'), null);
  const rNack = await pNack;
  assert.equal(rNack.outcome, 'rejected');
  assert.equal(rNack.reason, 'broker_nack');

  const pClosed = publishCanonicalEventConfirmed(evt);
  await new Promise((r) => setTimeout(r, 10));
  chan.published[1]!.cb?.(new Error('channel closed'), null);
  const rClosed = await pClosed;
  assert.equal(rClosed.outcome, 'ambiguous');
  assert.equal(rClosed.reason, 'channel_closed');
});

await test('Acceptance Gate A/B: encoded key omitted, scoped IPv6 rejected, shutdown drains connected and marks unresolved ambiguous', async () => {
  const key64 = 'ag_live_' + '9'.repeat(48) + '1234567890abcdef';
  const encodedKey = encodeURIComponent(key64);
  const cleanedObj = sanitizePayload({ [encodedKey]: 'val', normal: 'ok' });
  assert.equal(Object.keys(cleanedObj).length, 1, 'Encoded credential-bearing property name must be omitted');
  assert.equal(cleanedObj.normal, 'ok');

  const scopedEvt = buildCanonicalEventV2({
    kind: 'gateway_error',
    clientIp: 'fe80::1%eth0',
    projectId: VALID_PROJECT,
    path: '/ip',
    statusCode: 500
  });
  assert.ok(scopedEvt);
  assert.equal(scopedEvt.clientIp, 'unknown-client');

  // Unresolved in-flight publish during shutdown settles with explicit outcome='ambiguous'
  const chan = new FakeConfirmChannel();
  chan.autoConfirm = 'manual';
  configureQueueForTest({
    connector: async () => new FakeConnection(chan),
    config: { confirmTimeoutMs: 5_000, maxPendingCount: 10 }
  });
  await connectRabbitMQ();
  const evt = buildCanonicalEventV2({ kind: 'telemetry_ingest', projectId: VALID_PROJECT, path: '/sd', statusCode: 202 })!;
  const p = publishCanonicalEventConfirmed(evt, 5_000);
  await new Promise((r) => setTimeout(r, 10));
  await shutdownQueue(100);
  const res = await p;
  assert.equal(res.confirmed, false);
  assert.equal(res.outcome, 'ambiguous');
  assert.equal(res.reason, 'shutdown');
});

await test('Final Verification: percent-encoded, Base64-encoded, malformed JSON previews, and shutdown best-effort accounting', async () => {
  const key64 = 'ag_live_' + '7'.repeat(48) + '1234567890abcdef';
  const pctEncoded = key64.split('').map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
  const b64Encoded = Buffer.from(key64, 'utf8').toString('base64');

  const ePct = buildCanonicalEventV2({
    kind: 'gateway_error',
    projectId: VALID_PROJECT,
    path: `/items/${pctEncoded}`,
    statusCode: 500,
    bodyPreview: `{"broken_json": "${pctEncoded}`
  });
  assert.ok(ePct);
  assert.equal(ePct.path, '/[REDACTED_PATH]', 'Percent-encoded credential in path must be redacted');
  assert.equal(ePct.bodyPreview, undefined, 'Malformed JSON preview with percent-encoded credential must be omitted');

  const eB64 = buildCanonicalEventV2({
    kind: 'gateway_error',
    projectId: VALID_PROJECT,
    path: `/b64/${b64Encoded}`,
    statusCode: 500,
    bodyPreview: `{"note":"prefix ${b64Encoded} suffix"}`
  });
  assert.ok(eB64);
  assert.equal(eB64.path, '/[REDACTED_PATH]', 'Base64-encoded credential in path must be redacted');
  assert.equal(eB64.bodyPreview?.includes(b64Encoded), false, 'Base64-encoded credential in bodyPreview must be redacted');
  assert.equal(eB64.bodyPreview?.includes('[REDACTED_ENCODED_CREDENTIAL]'), true);

  const eMalformed = buildCanonicalEventV2({
    kind: 'gateway_error',
    projectId: VALID_PROJECT,
    path: '/ok',
    statusCode: 500,
    bodyPreview: `{malformed "password": "secret fragment ${key64} ${b64Encoded}`
  });
  assert.ok(eMalformed);
  assert.equal(eMalformed.bodyPreview, undefined, 'Malformed structured JSON preview must be omitted completely');

  const eMultiWord = buildCanonicalEventV2({
    kind: 'gateway_error',
    projectId: VALID_PROJECT,
    path: '/ok',
    statusCode: 500,
    bodyPreview: 'password=correct horse battery staple; token: "alpha beta gamma"; user=alice'
  });
  assert.ok(eMultiWord);
  assert.equal(eMultiWord.bodyPreview?.includes('correct'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('horse'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('battery'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('staple'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('alpha'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('beta'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('gamma'), false);
  assert.equal(eMultiWord.bodyPreview?.includes('user=alice'), true);

  // Best-effort in-flight item unresolved on shutdown is counted in dropped.shuttingDown
  const chan = new FakeConfirmChannel();
  chan.autoConfirm = 'manual';
  configureQueueForTest({
    connector: async () => new FakeConnection(chan),
    config: { confirmTimeoutMs: 5_000, maxPendingCount: 5 }
  });
  await connectRabbitMQ();
  admitTelemetryEvent(buildCanonicalEventV2({ kind: 'gateway_error', projectId: VALID_PROJECT, path: '/be-sd', statusCode: 500 })!);
  await new Promise((r) => setTimeout(r, 20));
  await shutdownQueue(100);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(getPublisherSnapshot().dropped.shuttingDown, 1, 'Unresolved best-effort in-flight item must be counted on shutdown');
});

await resetQueueForTest();

console.log(`\nGateway Phase 5 Tests: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
