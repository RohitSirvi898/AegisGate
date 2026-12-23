import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import EventEmitter from 'node:events';

import {
  AUDIT_EXCHANGE_V2,
  AUDIT_QUEUE_V2,
  AUDIT_ROUTING_KEY_V2,
  buildCanonicalEventFingerprint,
  buildDeadLetterId,
  DLX_EXCHANGE_V2,
  DLX_QUEUE_V2,
  DLX_ROUTING_KEY_V2,
  EVENT_SCHEMA_VERSION,
  validateCanonicalEventV2,
  validateDeadLetterEnvelopeV2,
  validateQuarantineEnvelopeV2,
  type CanonicalEventV2,
  type DeadLetterEnvelopeV2
} from '../utils/eventContract.js';
import {
  clearWebhookRateLimits,
  escapeWebhookContent,
  isWebhookRateLimited,
  sendWebhookAlerts
} from '../utils/webhooks.js';
import {
  AuditWorkerRuntime,
  sanitizeEventDefenseInDepth,
  type WorkerPersistenceAdapter
} from '../worker.js';

console.log('🧪 Starting AegisGate Audit Worker Phase 5 Tests...\n');

const PROJECT_ID = '507f1f77bcf86cd799439011';

function makeEvent(overrides: Partial<CanonicalEventV2> = {}): CanonicalEventV2 {
  return {
    schemaVersion: EVENT_SCHEMA_VERSION,
    eventId: crypto.randomUUID(),
    kind: 'security_block',
    requestId: 'req-1234',
    projectId: PROJECT_ID,
    timestamp: new Date().toISOString(),
    clientIp: '198.51.100.42',
    method: 'POST',
    path: '/api/v1/checkout',
    statusCode: 403,
    replayGeneration: 0,
    rule: 'SQL Injection OR 1=1',
    attackVector: 'SQL Injection OR 1=1',
    severity: 'HIGH',
    summary: 'Blocked SQLi attempt',
    ...overrides
  };
}

function makeMsg(content: unknown, tag: number): any {
  const buf = Buffer.isBuffer(content)
    ? content
    : Buffer.from(typeof content === 'string' ? content : JSON.stringify(content));
  return {
    content: buf,
    fields: { deliveryTag: tag },
    properties: { headers: {} }
  };
}

class FakeChannel extends EventEmitter {
  acked: Array<{ tag: number; multiple: boolean }> = [];
  nacked: Array<{ tag: number; allUpTo: boolean; requeue: boolean }> = [];
  published: Array<{ exchange: string; routingKey: string; content: Buffer; options: any }> = [];
  closed = false;
  confirmBehavior: 'ack' | 'nack' | 'return_and_ack' = 'ack';

  ack(msg: any, multiple?: boolean) {
    this.acked.push({ tag: msg.fields.deliveryTag, multiple: !!multiple });
  }
  nack(msg: any, allUpTo?: boolean, requeue?: boolean) {
    this.nacked.push({ tag: msg.fields.deliveryTag, allUpTo: !!allUpTo, requeue: !!requeue });
  }
  async assertExchange() {}
  async assertQueue() {}
  async bindQueue() {}
  async prefetch() {}
  async cancel() {}
  async close() {
    this.closed = true;
  }
  publish(exchange: string, routingKey: string, content: Buffer, options: any, cb?: (err: unknown, ok: unknown) => void) {
    this.published.push({ exchange, routingKey, content, options });
    setImmediate(() => {
      if (this.confirmBehavior === 'nack') {
        cb?.(new Error('nack'), null);
      } else if (this.confirmBehavior === 'return_and_ack') {
        this.emit('return', { properties: { headers: options.headers } });
        cb?.(null, {});
      } else {
        cb?.(null, {});
      }
    });
    return true;
  }
}

function createMemoryPersistence(overrides: Partial<WorkerPersistenceAdapter> = {}) {
  const audits = new Map<string, CanonicalEventV2>();
  const threats = new Map<string, CanonicalEventV2>();
  const deadLetters = new Map<string, DeadLetterEnvelopeV2>();
  const quarantines = new Map<string, { reason: string; byteLength: number }>();
  const webhooks: any[] = [];

  const adapter: WorkerPersistenceAdapter = {
    async upsertAudit(event) {
      const k = `${event.projectId}:${event.eventId}`;
      if (audits.has(k)) return { created: false };
      audits.set(k, event);
      return { created: true };
    },
    async upsertThreat(event) {
      const k = `${event.projectId}:${event.eventId}`;
      if (threats.has(k)) return { created: false };
      threats.set(k, event);
      return { created: true };
    },
    async lookupProjectWebhooks() {
      return { slackWebhookUrl: 'https://hooks.slack.com/services/T0/B0/X0' };
    },
    async upsertDeadLetter(env) {
      if (!deadLetters.has(env.deadLetterId)) {
        deadLetters.set(env.deadLetterId, env);
      }
    },
    async upsertQuarantine(digest, reason, byteLength) {
      if (!quarantines.has(digest)) {
        quarantines.set(digest, { reason, byteLength });
      }
    },
    async dispatchWebhook(payload) {
      webhooks.push(payload);
    },
    ...overrides
  };

  return { adapter, audits, threats, deadLetters, quarantines, webhooks };
}

// Test 1: v2 Topology & Contract Parity
console.log('--- TEST 1: v2 Topology & Contract Parity ---');
assert.equal(AUDIT_EXCHANGE_V2, 'aegis_security_bus.v2');
assert.equal(AUDIT_QUEUE_V2, 'aegis.audit.v2');
assert.equal(AUDIT_ROUTING_KEY_V2, 'audit.v2');
assert.equal(DLX_EXCHANGE_V2, 'aegis_dlx.v2');
assert.equal(DLX_QUEUE_V2, 'aegis.audit.dlq.v2');
assert.equal(DLX_ROUTING_KEY_V2, 'dlq.v2');

const validEvt = makeEvent();
assert.equal(validateCanonicalEventV2(validEvt).ok, true);
assert.equal(validateCanonicalEventV2({ ...validEvt, path: '/ok?secret=1' }).ok, false);
assert.equal(validateCanonicalEventV2({ ...validEvt, unexpected: true }).ok, false);
assert.equal(validateCanonicalEventV2({ ...validEvt, projectId: 'default-tenant' }).ok, false);

const validDlq: DeadLetterEnvelopeV2 = {
  schemaVersion: 2,
  envelopeType: 'dead_letter',
  deadLetterId: buildDeadLetterId(validEvt.projectId, validEvt.eventId, 0),
  eventId: validEvt.eventId,
  projectId: validEvt.projectId,
  replayGeneration: 0,
  terminalReason: 'db_write_failed',
  attempts: 3,
  failedAt: new Date().toISOString(),
  event: validEvt
};
assert.equal(validateDeadLetterEnvelopeV2(validDlq).ok, true);
assert.equal(validateDeadLetterEnvelopeV2({ ...validDlq, deadLetterId: 'tampered' }).ok, false);
console.log('✅ v2 topology and contract parity passed!');

// Test 2: Single-message ACKs (no multiple: true) & idempotent dedup + single webhook
console.log('\n--- TEST 2: Per-delivery ACK, Idempotent Persistence & Webhook Dedup ---');
{
  const mem = createMemoryPersistence();
  const chan = new FakeChannel();
  const worker = new AuditWorkerRuntime({ batchSize: 2, batchFlushMs: 50, retryDelaysMs: [10, 10] }, mem.adapter);
  const evt = makeEvent();
  const gen = worker.getCurrentGeneration();

  worker.enqueueMainMessage(makeMsg(evt, 1), chan as any, gen);
  worker.enqueueMainMessage(makeMsg(evt, 2), chan as any, gen);
  await new Promise((r) => setTimeout(r, 80));

  assert.equal(mem.audits.size, 1, 'Duplicate event must persist exactly 1 audit record');
  assert.equal(mem.threats.size, 1, 'Duplicate security_block must persist exactly 1 threat record');
  assert.equal(mem.webhooks.length, 1, 'Webhook must fire only once on newly created threat');
  assert.equal(chan.acked.length, 2, 'Each delivery must be acked individually');
  assert.ok(chan.acked.every((a) => a.multiple === false), 'multiple=true ACK is forbidden');
}
console.log('✅ Per-delivery ACK and idempotency passed!');

// Test 3: Partial-write recovery (audit saved, threat fails once, succeeds on retry)
console.log('\n--- TEST 3: Partial-write Recovery ---');
{
  let threatFails = 1;
  const mem = createMemoryPersistence({
    async upsertThreat(event) {
      if (threatFails > 0) {
        threatFails -= 1;
        throw new Error('transient threat error');
      }
      const k = `${event.projectId}:${event.eventId}`;
      if (mem.threats.has(k)) return { created: false };
      mem.threats.set(k, event);
      return { created: true };
    }
  });
  const chan = new FakeChannel();
  const worker = new AuditWorkerRuntime({ batchSize: 1, retryDelaysMs: [5, 5] }, mem.adapter);
  worker.enqueueMainMessage(makeMsg(makeEvent(), 7), chan as any, worker.getCurrentGeneration());
  await new Promise((r) => setTimeout(r, 60));

  assert.equal(mem.audits.size, 1);
  assert.equal(mem.threats.size, 1);
  assert.equal(chan.acked.length, 1);
}
console.log('✅ Partial-write recovery passed!');

// Test 4: Poison JSON published to broker DLQ with mandatory confirm (no direct Mongo fallback)
console.log('\n--- TEST 4: Poison Message Confirmed DLQ Quarantine Handoff ---');
{
  const mem = createMemoryPersistence();
  const mainChan = new FakeChannel();
  const dlqChan = new FakeChannel();
  const worker = new AuditWorkerRuntime({ batchSize: 1, retryDelaysMs: [5, 5], dlqConfirmTimeoutMs: 200 }, mem.adapter);
  (worker as any).dlqConfirmChan = dlqChan;
  (worker as any).mainChan = mainChan;
  const gen = worker.getCurrentGeneration();
  worker.attachDlqReturnListener(dlqChan as any, gen);
  worker.enqueueMainMessage(makeMsg('{invalid_json', 10), mainChan as any, gen);
  await new Promise((r) => setTimeout(r, 60));

  assert.equal(dlqChan.published.length, 1, 'Poison message must publish quarantine envelope to broker DLQ');
  assert.equal(mem.quarantines.size, 0, 'Main consumer must NOT bypass broker DLQ to write quarantine directly');
  assert.equal(mem.audits.size, 0);
  assert.equal(mainChan.acked.length, 1);
  assert.equal(mainChan.acked[0]!.multiple, false);

  // Without dlqConfirmChan, poison message must NOT be acked and must close generation
  const mainChanNoDlq = new FakeChannel();
  const workerNoDlq = new AuditWorkerRuntime({ batchSize: 1, retryDelaysMs: [5, 5] }, mem.adapter);
  (workerNoDlq as any).mainChan = mainChanNoDlq;
  (workerNoDlq as any).scheduleReconnect = () => {};
  workerNoDlq.enqueueMainMessage(makeMsg('{invalid_json', 11), mainChanNoDlq as any, workerNoDlq.getCurrentGeneration());
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(mainChanNoDlq.acked.length, 0, 'Must NOT ack poison message when DLQ confirm channel is unavailable');
  assert.equal(mainChanNoDlq.closed, true, 'Must close generation when DLQ confirm channel is unavailable');
  assert.equal(mem.quarantines.size, 0);
}
console.log('✅ Poison message confirmed DLQ handoff passed!');

// Test 5: Exhausted transient DB failure -> confirmed DLQ handoff BEFORE source ACK
console.log('\n--- TEST 5: Confirm-before-ACK DLQ Handoff ---');
{
  const mem = createMemoryPersistence({
    async upsertAudit() {
      throw new Error('db down');
    }
  });
  const mainChan = new FakeChannel();
  const dlqChan = new FakeChannel();
  const worker = new AuditWorkerRuntime({ batchSize: 1, retryDelaysMs: [5, 5], dlqConfirmTimeoutMs: 200 }, mem.adapter);
  (worker as any).dlqConfirmChan = dlqChan;
  (worker as any).mainChan = mainChan;

  const gen = worker.getCurrentGeneration();
  worker.enqueueMainMessage(makeMsg(makeEvent(), 21), mainChan as any, gen);
  await new Promise((r) => setTimeout(r, 120));

  assert.equal(dlqChan.published.length, 1, 'Terminal envelope must be published to v2 DLQ');
  assert.equal(mainChan.acked.length, 1, 'Source message acked only after confirmed DLQ publish');

  // Now verify FAILED DLQ handoff (return+ACK) leaves source UNACKED and closes generation
  const mainChan2 = new FakeChannel();
  const dlqChan2 = new FakeChannel();
  dlqChan2.confirmBehavior = 'return_and_ack';
  const worker2 = new AuditWorkerRuntime({ batchSize: 1, retryDelaysMs: [5, 5], dlqConfirmTimeoutMs: 200 }, mem.adapter);
  const gen2 = worker2.getCurrentGeneration();
  worker2.attachDlqReturnListener(dlqChan2 as any, gen2);
  (worker2 as any).dlqConfirmChan = dlqChan2;
  (worker2 as any).mainChan = mainChan2;
  (worker2 as any).stopping = false;
  (worker2 as any).scheduleReconnect = () => {};

  worker2.enqueueMainMessage(makeMsg(makeEvent(), 22), mainChan2 as any, gen2);
  await new Promise((r) => setTimeout(r, 120));

  assert.equal(mainChan2.acked.length, 0, 'Must NOT ack source when DLQ publish returns/fails');
  assert.equal(mainChan2.closed, true, 'Must close affected generation on failed DLQ handoff');
}
console.log('✅ Confirm-before-ACK DLQ handoff passed!');

// Test 6: DLQ bridge materialization & malformed quarantine
console.log('\n--- TEST 6: DLQ Bridge Materialization & Quarantine ---');
{
  const mem = createMemoryPersistence();
  const bridgeChan = new FakeChannel();
  const worker = new AuditWorkerRuntime({}, mem.adapter);
  const gen = worker.getCurrentGeneration();
  const evt = makeEvent();
  const env: DeadLetterEnvelopeV2 = {
    schemaVersion: 2,
    envelopeType: 'dead_letter',
    deadLetterId: buildDeadLetterId(evt.projectId, evt.eventId, 0),
    eventId: evt.eventId,
    projectId: evt.projectId,
    replayGeneration: 0,
    terminalReason: 'db_write_failed',
    attempts: 3,
    failedAt: new Date().toISOString(),
    event: evt
  };

  await worker.handleBridgeMessage(makeMsg(env, 30), bridgeChan as any, gen);
  await worker.handleBridgeMessage(makeMsg(env, 31), bridgeChan as any, gen);
  await worker.handleBridgeMessage(makeMsg('not json', 32), bridgeChan as any, gen);

  assert.equal(mem.deadLetters.size, 1, 'Bridge must deduplicate redelivered DLQ envelopes');
  assert.equal(mem.quarantines.size, 1, 'Malformed DLQ payload must be quarantined');
  assert.equal(bridgeChan.acked.length, 3);
}
console.log('✅ DLQ bridge materialization and quarantine passed!');

// Test 7: Webhook Dispatcher Hardening (retained from prior tests)
console.log('\n--- TEST 7: Webhook Dispatcher Hardening ---');
clearWebhookRateLimits();
const projId = 'rate-limited-proj';
for (let i = 0; i < 5; i++) {
  assert.equal(isWebhookRateLimited(projId), false);
}
assert.equal(isWebhookRateLimited(projId), true);
assert.equal(isWebhookRateLimited('other-proj'), false);

const dirtyPayload = 'User injected @everyone and @here with <@&98765> and `eval()` code ' + 'x'.repeat(600);
const escaped = escapeWebhookContent(dirtyPayload, 500);
assert.ok(!escaped.includes('@everyone'));
assert.ok(!escaped.includes('@here'));
assert.ok(escaped.includes('@\u200beveryone'));
assert.ok(!escaped.includes('<@&98765>'));
assert.ok(!escaped.includes('`'));
assert.ok(escaped.endsWith('...[TRUNCATED]'));

await sendWebhookAlerts({
  projectId: 'p1',
  clientIp: '1.2.3.4',
  path: '/safe',
  method: 'GET',
  status: 200,
  slackWebhookUrl: 'https://hooks.slack.com/dummy'
});
console.log('✅ Webhook dispatcher hardening tests passed!');

// Test 8: R38 fingerprint excludes replayGeneration & R39 quarantine envelope validation & R36 worker defense-in-depth
console.log('\n--- TEST 8: R36/R38/R39 Fingerprint, Quarantine Envelope & Defense-in-Depth ---');
{
  const baseEvt = makeEvent({ replayGeneration: 0 });
  const replayedEvt = { ...baseEvt, replayGeneration: 1 };
  const mutatedEvt = { ...baseEvt, summary: 'tampered summary' };
  assert.equal(
    buildCanonicalEventFingerprint(baseEvt),
    buildCanonicalEventFingerprint(replayedEvt),
    'Fingerprint must exclude replayGeneration'
  );
  assert.notEqual(
    buildCanonicalEventFingerprint(baseEvt),
    buildCanonicalEventFingerprint(mutatedEvt),
    'Fingerprint must detect immutable content conflict'
  );

  const digest = crypto.createHash('sha256').update('bad').digest('hex');
  assert.equal(
    validateQuarantineEnvelopeV2({
      schemaVersion: 2,
      envelopeType: 'quarantine',
      deadLetterId: `quarantine:${digest}`,
      digest,
      reason: 'invalid_json',
      byteLength: 3,
      failedAt: new Date().toISOString()
    }).ok,
    true
  );
  assert.equal(
    validateQuarantineEnvelopeV2({
      schemaVersion: 2,
      envelopeType: 'quarantine',
      deadLetterId: `quarantine:${digest}`,
      digest,
      reason: 'invalid_json',
      byteLength: 3,
      failedAt: new Date().toISOString(),
      rawPayload: 'must be rejected'
    }).ok,
    false
  );

  const leakKey = 'ag_live_' + 'd'.repeat(48) + '1234567890abcdef';
  const evtWithBadFields = makeEvent({
    requestId: leakKey,
    clientIp: 'not-an-ip-secret',
    summary: `leak ${leakKey}`,
    path: `/x/${encodeURIComponent(leakKey)}`
  });
  const cleaned1 = sanitizeEventDefenseInDepth(evtWithBadFields);
  const cleaned2 = sanitizeEventDefenseInDepth(evtWithBadFields);
  assert.ok(cleaned1 && cleaned2);
  assert.equal(cleaned1.path, '/[REDACTED_PATH]');
  assert.equal(cleaned1.clientIp, 'unknown-client');
  assert.equal(cleaned1.requestId, cleaned1.eventId, 'Unsafe requestId must deterministically become eventId');
  assert.equal(cleaned1.summary?.includes(leakKey), false);
  assert.equal(
    buildCanonicalEventFingerprint(cleaned1),
    buildCanonicalEventFingerprint(cleaned2),
    'Repeated sanitization must produce identical fingerprint'
  );
  const encodedKey = encodeURIComponent(leakKey);
  const b64Key = Buffer.from(leakKey, 'utf8').toString('base64');
  const cleanedWithEncKey = sanitizeEventDefenseInDepth(
    makeEvent({
      clientIp: 'fe80::1%eth0',
      bodyPreview: JSON.stringify({ [encodedKey]: 'v', note: `x ${b64Key} y`, safe: 'yes' })
    })
  );
  assert.ok(cleanedWithEncKey);
  assert.equal(cleanedWithEncKey.clientIp, 'unknown-client');
  assert.equal(cleanedWithEncKey.bodyPreview?.includes(encodedKey), false);
  assert.equal(cleanedWithEncKey.bodyPreview?.includes(b64Key), false, 'Base64 credential inside worker bodyPreview must be redacted');
  assert.equal(cleanedWithEncKey.bodyPreview?.includes('yes'), true);

  // Malformed structured preview is omitted completely at worker boundary
  const cleanedMalformed = sanitizeEventDefenseInDepth(
    makeEvent({
      bodyPreview: '{"password": "correct horse battery staple'
    })
  );
  assert.ok(cleanedMalformed);
  assert.equal(cleanedMalformed.bodyPreview, undefined, 'Malformed JSON preview must be omitted by worker sanitizer');

  // Unstructured multi-word password & token assignments are fully redacted at worker boundary
  const cleanedMultiWord = sanitizeEventDefenseInDepth(
    makeEvent({
      bodyPreview: 'password=correct horse battery staple; token: "alpha beta gamma"; ok=1'
    })
  );
  assert.ok(cleanedMultiWord);
  assert.equal(cleanedMultiWord.bodyPreview?.includes('horse'), false);
  assert.equal(cleanedMultiWord.bodyPreview?.includes('staple'), false);
  assert.equal(cleanedMultiWord.bodyPreview?.includes('beta'), false);
  assert.equal(cleanedMultiWord.bodyPreview?.includes('gamma'), false);
  assert.equal(cleanedMultiWord.bodyPreview?.includes('ok=1'), true);

  // Failed ACK in bridge dlq_invalid_json and dlq_envelope_too_large closes generation
  const memBridge = createMemoryPersistence();
  const badAckChan = new FakeChannel();
  badAckChan.ack = () => {
    throw new Error('ack failed');
  };
  const wBridge = new AuditWorkerRuntime({}, memBridge.adapter);
  (wBridge as any).bridgeChan = badAckChan;
  (wBridge as any).scheduleReconnect = () => {};
  const bGen = wBridge.getCurrentGeneration();
  await wBridge.handleBridgeMessage(makeMsg('{not-json', 99), badAckChan as any, bGen);
  assert.equal(badAckChan.closed, true, 'Failed bridge ACK on invalid JSON must close generation');
}
console.log('✅ R36/R38/R39 worker contract & defense-in-depth passed!');

console.log('\n🎉 All Audit Worker Phase 5 tests PASSED!');
