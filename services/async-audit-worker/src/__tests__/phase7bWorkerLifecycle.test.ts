import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import amqplib from 'amqplib';

import { AuditWorkerRuntime } from '../worker.js';
import type { CanonicalEventV2 } from '../utils/eventContract.js';

function makeEvent(id: string): CanonicalEventV2 {
  return {
    schemaVersion: 2,
    eventId: id,
    requestId: `req-${id}`,
    timestamp: new Date().toISOString(),
    kind: 'telemetry_ingest',
    projectId: '66f000000000000000000001',
    clientIp: '198.51.100.5',
    method: 'GET',
    path: '/api/ping',
    statusCode: 200,
    severity: 'LOW',
    rule: 'allowed',
    summary: 'ok',
    replayGeneration: 0
  };
}

async function main() {
  console.log('🧪 Starting Phase 7B Worker Lifecycle Tests...\n');

  // 1. Internal health server binds 127.0.0.1, reports /livez=200, /readyz=503 until full readiness
  {
    const rt = new AuditWorkerRuntime({ mongoUri: '', rabbitUrl: 'amqp://127.0.0.1:1' });
    const srv = await rt.startHealthServer(0);
    const port = (srv.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const live = await fetch(`${base}/livez`);
      assert.equal(live.status, 200);
      assert.equal(live.headers.get('cache-control'), 'no-store');

      const ready = await fetch(`${base}/readyz`);
      assert.equal(ready.status, 503);
      const body = await ready.json();
      assert.equal(body.status, 'not_ready');
      assert.equal(body.checks.mainConsumer, 'unavailable');
      assert.equal(body.checks.bridgeConsumer, 'unavailable');
      assert.equal(body.checks.confirmChannel, 'unavailable');

      const post = await fetch(`${base}/livez`, { method: 'POST' });
      assert.equal(post.status, 405);

      const unknown = await fetch(`${base}/nope`);
      assert.equal(unknown.status, 404);
      console.log('  ✅ 1. Worker health server serves /livez=200, /readyz=503, 405/404 properly');
    } finally {
      await rt.stopHealthServer();
    }
  }

  // 2. R50: Residual batch draining — Message A starts, Message B arrives mid-flush, stop() begins,
  //    release A -> BOTH A and B persist and ACK cleanly; stop() is idempotent.
  {
    let releaseA!: () => void;
    const persistedIds: string[] = [];
    const ackedIds: string[] = [];
    let callCount = 0;

    const rt = new AuditWorkerRuntime(
      { retryDelaysMs: [10], batchSize: 10 },
      {
        upsertAudit: async (ev) => {
          callCount += 1;
          if (callCount === 1) {
            await new Promise<void>((resolve) => { releaseA = resolve; });
          }
          persistedIds.push(ev.eventId);
          return { created: true };
        },
        upsertThreat: async () => ({ created: false }),
        upsertDeadLetter: async () => {},
        upsertQuarantine: async () => {},
        lookupProjectWebhooks: async () => null,
        dispatchWebhook: async () => {}
      }
    );
    (rt as any).lifecycleState = 'accepting';

    const evA = makeEvent(crypto.randomUUID());
    const evB = makeEvent(crypto.randomUUID());
    const makeFakeDelivery = (ev: CanonicalEventV2) => ({
      msg: { content: Buffer.from(JSON.stringify(ev)) } as any,
      channel: { ack: () => { ackedIds.push(ev.eventId); }, nack: () => {}, cancel: async () => ({}) } as any,
      generation: 0,
      acked: false
    });

    (rt as any).batch.push(makeFakeDelivery(evA));
    const flushPromise = rt.flushBatch();
    await new Promise((r) => setTimeout(r, 20));
    // Admit Message B while Message A is still persisting
    (rt as any).batch.push(makeFakeDelivery(evB));

    const stopP1 = rt.stop(2_000, false);
    const stopP2 = rt.stop(2_000, false);
    assert.strictEqual(stopP1, stopP2, 'Repeated stop() calls must be idempotent');
    assert.equal(rt.getLifecycleState(), 'draining', 'stop() must enter draining state before finalizing');
    assert.equal(rt.isReady(), false, 'stop() must immediately mark worker not ready');

    // Release Message A after stop() began draining
    await new Promise((r) => setTimeout(r, 30));
    releaseA();

    const result = await stopP1;
    await flushPromise;
    assert.equal(result.ok, true);
    assert.equal(result.drained, true);
    assert.deepEqual(persistedIds, [evA.eventId, evB.eventId], 'Both A and residual B must persist during draining');
    assert.deepEqual(ackedIds, [evA.eventId, evB.eventId], 'Both A and residual B must ACK during draining');
    assert.equal(rt.getLifecycleState(), 'stopped');
    console.log('  ✅ 2. R50 residual batch draining (A + B) and idempotent stop() verified');
  }

  // 2b. R50: Active DLQ bridge operation drains cleanly before stop() finishes
  {
    let releaseBridge!: () => void;
    let bridgeAcked = false;
    let bridgePersisted = false;
    const rt = new AuditWorkerRuntime(
      { retryDelaysMs: [10] },
      {
        upsertAudit: async () => ({ created: true }),
        upsertThreat: async () => ({ created: false }),
        upsertDeadLetter: async () => {
          await new Promise<void>((resolve) => { releaseBridge = resolve; });
          bridgePersisted = true;
        },
        upsertQuarantine: async () => {
          await new Promise<void>((resolve) => { releaseBridge = resolve; });
          bridgePersisted = true;
        },
        lookupProjectWebhooks: async () => null,
        dispatchWebhook: async () => {}
      }
    );
    (rt as any).lifecycleState = 'accepting';
    const fakeChan: any = { ack: () => { bridgeAcked = true; }, nack: () => {}, cancel: async () => ({}) };
    const bridgeMsg: any = { content: Buffer.from('not-json-quarantine') };

    const bridgePromise = rt.handleBridgeMessage(bridgeMsg, fakeChan, 0);
    await new Promise((r) => setTimeout(r, 20));
    const stopPromise = rt.stop(1_000, false);
    await new Promise((r) => setTimeout(r, 30));
    releaseBridge();

    const [res] = await Promise.all([stopPromise, bridgePromise]);
    assert.equal(res.drained, true);
    assert.equal(res.ok, true);
    assert.equal(bridgePersisted, true);
    assert.equal(bridgeAcked, true);
    console.log('  ✅ 2b. R50 active DLQ bridge operation drained and ACKed cleanly');
  }

  // 3. Shutdown deadline expiry does NOT ACK unfinished delivery and reports drained=false
  {
    let acked = false;
    const rt = new AuditWorkerRuntime(
      { retryDelaysMs: [10] },
      {
        upsertAudit: async () => {
          await new Promise((r) => setTimeout(r, 5_000));
          return { created: true };
        },
        upsertThreat: async () => ({ created: false }),
        upsertDeadLetter: async () => {},
        upsertQuarantine: async () => {},
        lookupProjectWebhooks: async () => null,
        dispatchWebhook: async () => {}
      }
    );
    (rt as any).lifecycleState = 'accepting';
    const fakeChannel: any = { ack: () => { acked = true; }, nack: () => {}, cancel: async () => ({}) };
    const fakeMsg: any = { content: Buffer.from(JSON.stringify(makeEvent(crypto.randomUUID()))) };
    (rt as any).batch.push({ msg: fakeMsg, channel: fakeChannel, generation: 0, acked: false });

    const started = Date.now();
    const res = await rt.stop(150, false);
    const elapsed = Date.now() - started;

    assert.equal(res.drained, false, 'Stalled persistence must report drained=false');
    assert.equal(res.ok, false);
    assert.equal(acked, false, 'Unfinished delivery must NEVER be ACKed before persistence completes');
    assert.ok(elapsed < 1_000, `Shutdown deadline must be bounded (took ${elapsed}ms)`);
    console.log(`  ✅ 3. Stalled shutdown respects deadline (${elapsed}ms) and leaves delivery unacked`);
  }

  // 4. Task C: Stalled DLQ bridge expires stop() deadline -> late completion produces ZERO late ACKs,
  //    generation is invalidated, connection closure is initiated, rejected close sets ok=false,
  //    and start() after stop() is permanently rejected.
  {
    let releaseBridge!: () => void;
    let bridgeAcked = false;
    let connCloseCalled = false;
    let rejectClose = false;

    const rt = new AuditWorkerRuntime(
      { retryDelaysMs: [10] },
      {
        upsertAudit: async () => ({ created: true }),
        upsertThreat: async () => ({ created: false }),
        upsertDeadLetter: async () => {},
        upsertQuarantine: async () => {
          await new Promise<void>((resolve) => { releaseBridge = resolve; });
        },
        lookupProjectWebhooks: async () => null,
        dispatchWebhook: async () => {}
      }
    );
    (rt as any).lifecycleState = 'accepting';
    const initialGen = rt.getCurrentGeneration();
    (rt as any).conn = {
      close: async () => {
        connCloseCalled = true;
        if (rejectClose) throw new Error('close_failed');
      }
    };
    const fakeChan: any = { ack: () => { bridgeAcked = true; }, nack: () => {}, cancel: async () => ({}) };
    const bridgePromise = rt.handleBridgeMessage({ content: Buffer.from('bad-json') } as any, fakeChan, initialGen);
    await new Promise((r) => setTimeout(r, 20));

    const stopRes = await rt.stop(120, false);
    assert.equal(stopRes.drained, false);
    assert.equal(stopRes.ok, false);
    assert.notEqual(rt.getCurrentGeneration(), initialGen, 'Generation must be invalidated on terminal stop');
    assert.equal(connCloseCalled, true, 'Connection closure must be initiated even after drain deadline');

    // Now release the stalled bridge persistence AFTER stop() returned -> must NOT ACK!
    releaseBridge();
    await bridgePromise;
    assert.equal(bridgeAcked, false, 'Zero late ACKs allowed after terminal shutdown');

    // start() after stop() is permanently rejected
    await assert.rejects(() => rt.start(false), /permanently stopped/i);
    assert.equal(rt.getLifecycleState(), 'stopped');

    // Rejected broker close reports ok=false truthfully
    rejectClose = true;
    const rt2 = new AuditWorkerRuntime({ retryDelaysMs: [10] });
    (rt2 as any).lifecycleState = 'accepting';
    (rt2 as any).conn = { close: async () => { throw new Error('close_rejected'); } };
    const res2 = await rt2.stop(500, false);
    assert.equal(res2.ok, false, 'Rejected connection close must set ok=false');
    console.log('  ✅ 4. Task C terminal stop: zero late ACKs, invalidated gen, close initiated, rejected close ok=false, restart blocked');
  }

  // 5. Closeout Task 2: stalled channel close MUST NOT block remaining channel / connection closures
  {
    let connCloseInitiated = false;
    let bridgeCloseInitiated = false;
    const rt = new AuditWorkerRuntime({ retryDelaysMs: [10] });
    (rt as any).lifecycleState = 'accepting';
    (rt as any).mainChan = {
      close: () => new Promise<void>(() => { /* never resolves */ }),
      cancel: async () => ({})
    };
    (rt as any).bridgeChan = {
      close: async () => { bridgeCloseInitiated = true; },
      cancel: async () => ({})
    };
    (rt as any).conn = {
      close: async () => { connCloseInitiated = true; }
    };

    const t0 = Date.now();
    const res = await rt.stop(250, false);
    const elapsed = Date.now() - t0;

    assert.equal(bridgeCloseInitiated, true, 'bridgeChan.close must still be initiated when mainChan.close stalls');
    assert.equal(connCloseInitiated, true, 'conn.close must still be initiated when mainChan.close stalls');
    assert.equal(res.ok, false, 'Stalled channel close must report ok=false');
    assert.ok(elapsed < 1_000, `Shutdown must stay bounded by deadline (took ${elapsed}ms)`);
    console.log(`  ✅ 5. Closeout Task 2: stalled channel close does not block conn/bridge close (${elapsed}ms, ok=false)`);
  }

  // 6. R60: stalled setup cleanup in connectBroker() MUST release connecting and reconnect with fresh resources
  {
    const origConnect = amqplib.connect;
    let attempts = 0;
    let stalledCloseCalls = 0;
    let reconnectSucceeded = false;

    const makeHealthyConn = () => {
      const makeChan = (isConfirm = false) => ({
        on: () => {},
        off: () => {},
        removeListener: () => {},
        assertExchange: async () => ({}),
        assertQueue: async (q: string) => ({ queue: q, messageCount: 0, consumerCount: 0 }),
        bindQueue: async () => ({}),
        prefetch: async () => ({}),
        consume: async (_q: string, _cb: any) => ({ consumerTag: `ctag-${isConfirm ? 'c' : 'n'}-${attempts}` }),
        cancel: async () => ({}),
        close: async () => {}
      });
      return {
        on: () => {},
        off: () => {},
        createConfirmChannel: async () => makeChan(true),
        createChannel: async () => makeChan(false),
        close: async () => {}
      };
    };

    (amqplib as any).connect = async () => {
      attempts += 1;
      if (attempts === 1) {
        return {
          on: () => {},
          off: () => {},
          createConfirmChannel: async () => { throw new Error('confirm_channel_setup_failed'); },
          close: () => {
            stalledCloseCalls += 1;
            return new Promise<void>(() => { /* never resolves */ });
          }
        };
      }
      reconnectSucceeded = true;
      return makeHealthyConn();
    };

    try {
      const rt = new AuditWorkerRuntime({
        rabbitUrl: 'amqp://unused:unused@127.0.0.1:1',
        reconnectBaseMs: 50,
        reconnectMaxMs: 200,
        retryDelaysMs: [10]
      });

      const t0 = Date.now();
      const firstOk = await rt.connectBroker();
      const elapsed = Date.now() - t0;

      assert.equal(firstOk, false, 'First connectBroker must return false on createConfirmChannel failure');
      assert.equal(stalledCloseCalls, 1, 'Stalled close must have been invoked');
      assert.equal((rt as any).connecting, false, 'connecting flag must be released even when close() never resolves');
      assert.ok(elapsed < 1_800, `connectBroker must settle within bounded cleanup timeout (took ${elapsed}ms)`);

      // Wait for automatic reconnect to attempt 2 with fresh resources
      const deadline = Date.now() + 2_000;
      while (!reconnectSucceeded && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.equal(attempts >= 2 && reconnectSucceeded, true, `Expected automatic reconnect attempt 2 (attempts=${attempts})`);
      assert.ok((rt as any).conn !== null, 'Worker must hold fresh healthy connection after reconnect');

      // Stop must terminate cleanly and block future reconnect/restart
      const stopRes = await rt.stop(500, false);
      assert.equal(stopRes.ok, true);
      const countAfterStop = attempts;
      await new Promise((r) => setTimeout(r, 150));
      assert.equal(attempts, countAfterStop, 'Worker must not reconnect after terminal stop()');
      console.log(`  ✅ 6. R60: stalled setup cleanup settles (${elapsed}ms), releases connecting, reconnects cleanly, stops permanently`);
    } finally {
      (amqplib as any).connect = origConnect;
    }
  }

  console.log('\n🎉 Phase 7B Worker Lifecycle Tests: 7 passed, 0 failed');
  process.exit(0);
}

main().catch((err) => {
  console.error('❌ Phase 7B Worker Lifecycle Tests FAILED:', err);
  process.exit(1);
});
