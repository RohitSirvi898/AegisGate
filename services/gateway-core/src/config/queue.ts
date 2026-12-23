import amqplib from 'amqplib';

import { sanitizePayload } from '../utils/piiScrubber.js';

const RABBITMQ_URL = process.env.RABBITMQ_URL || 'amqp://localhost:5672';
export const AUDIT_EXCHANGE = 'aegis_security_bus';
export const AUDIT_QUEUE = 'aegis.audit';
export const AUDIT_ROUTING_KEY = 'aegis.telemetry';

export const DLX_EXCHANGE = 'aegis_dlx';
export const DLX_QUEUE = 'aegis.audit.dlq';
export const DLX_ROUTING_KEY = 'dead_letter';

export const AUDIT_QUEUE_MAX_LENGTH = Number(process.env.AUDIT_QUEUE_MAX_LENGTH) || 100000;

let connection: amqplib.ChannelModel | null = null;
let channel: amqplib.Channel | null = null;

const pendingMessages: Array<object> = [];

export function getRabbitChannel(): amqplib.Channel | null {
  return channel;
}

export function getRabbitConnection(): amqplib.ChannelModel | null {
  return connection;
}

// Connects to RabbitMQ, configures DLX/bounded queue (drop-head), and retries on failure
export const connectRabbitMQ = async (): Promise<void> => {
  try {
    const conn = await amqplib.connect(RABBITMQ_URL);
    connection = conn;

    const chan = await conn.createChannel();
    channel = chan;

    await chan.assertExchange(AUDIT_EXCHANGE, 'topic', { durable: true });

    await chan.assertExchange(DLX_EXCHANGE, 'direct', { durable: true });
    await chan.assertQueue(DLX_QUEUE, { durable: true });
    await chan.bindQueue(DLX_QUEUE, DLX_EXCHANGE, DLX_ROUTING_KEY);

    await chan.assertQueue(AUDIT_QUEUE, {
      durable: true,
      arguments: {
        'x-max-length': AUDIT_QUEUE_MAX_LENGTH,
        'x-overflow': 'drop-head',
        'x-dead-letter-exchange': DLX_EXCHANGE,
        'x-dead-letter-routing-key': DLX_ROUTING_KEY
      }
    });
    await chan.bindQueue(AUDIT_QUEUE, AUDIT_EXCHANGE, AUDIT_ROUTING_KEY);
    await chan.bindQueue(AUDIT_QUEUE, AUDIT_EXCHANGE, 'threat.blocked');

    await chan.assertQueue('blocked_threats_queue', {
      durable: true,
      arguments: {
        'x-dead-letter-exchange': DLX_EXCHANGE,
        'x-dead-letter-routing-key': DLX_ROUTING_KEY
      }
    });
    await chan.bindQueue('blocked_threats_queue', AUDIT_EXCHANGE, 'threat.blocked');

    console.log('🐇 [Aegis Message Bus] Successfully connected to RabbitMQ (aegis.audit queue active with DLX)!');

    conn.on('error', (err) => {
      console.error('🐇 [Aegis Message Bus Error] Connection error encountered:', err.message);
      handleReconnection();
    });

    conn.on('close', () => {
      console.warn('🐇 [Aegis Message Bus Notice] Connection closed. Triggering reconnection...');
      handleReconnection();
    });

    await drainPendingMessages();
  } catch (error: any) {
    console.warn('[Aegis Message Bus] RabbitMQ not ready yet. Retrying in 5 seconds...');
    setTimeout(() => connectRabbitMQ(), 5000);
  }
};

const handleReconnection = (): void => {
  connection = null;
  channel = null;
  setTimeout(() => {
    connectRabbitMQ();
  }, 5000);
};

export const initQueue = async (): Promise<void> => {
  connectRabbitMQ().catch((error) => {
    console.error('🐇 [Aegis Message Bus Boot Failure] Critical startup exception:', error.message);
  });
};

const drainPendingMessages = async (): Promise<void> => {
  if (!channel || pendingMessages.length === 0) return;

  console.log(`🐇 [Aegis Message Bus] Draining ${pendingMessages.length} pending threat logs from cache...`);
  const messagesToProcess = [...pendingMessages];
  pendingMessages.length = 0;

  for (const payload of messagesToProcess) {
    try {
      await publishThreatLog(payload);
    } catch (error: any) {
      console.error('🐇 [Aegis Message Bus Cache Drain Error] Failed to publish pending log:', error.message);
      pendingMessages.push(payload);
    }
  }
};

// Publishes threat payload to exchange with fail-open fallback to in-memory buffer if broker is down.
// R26: NEVER buffer or publish unsanitized payloads after an error.
export const publishThreatLog = async (payload: object): Promise<void> => {
  let sanitizedPayload: any;
  try {
    sanitizedPayload = sanitizePayload(payload);
  } catch {
    console.error('🐇 [Aegis Message Bus] Failed to sanitize telemetry payload; dropping to prevent secret leak.');
    return;
  }

  try {
    const chan = channel;
    if (!chan) {
      pendingMessages.push(sanitizedPayload);
      return;
    }

    const messageBuffer = Buffer.from(JSON.stringify(sanitizedPayload));
    const published = chan.publish(AUDIT_EXCHANGE, 'threat.blocked', messageBuffer, {
      persistent: true
    });

    if (!published) {
      pendingMessages.push(sanitizedPayload);
    }
  } catch {
    pendingMessages.push(sanitizedPayload);
  }
};

export function getPendingMessagesForTest(): ReadonlyArray<object> {
  return pendingMessages;
}

export function clearPendingMessagesForTest(): void {
  pendingMessages.length = 0;
}
