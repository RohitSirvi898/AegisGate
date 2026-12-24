import { startWorker, stopWorker } from './worker.js';

function validateWorkerProdConfig(): void {
  const isProd = (process.env.NODE_ENV || 'development').trim().toLowerCase() === 'production';
  const checkUrl = (name: string, protocols: string[]) => {
    const raw = (process.env[name] || '').trim();
    if (!raw) {
      if (isProd) throw new Error(`FATAL: ${name} is required in production.`);
      return;
    }
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error(`FATAL: ${name} is not a valid URL.`);
    }
    if (!protocols.includes(parsed.protocol) || !parsed.hostname) {
      throw new Error(`FATAL: ${name} must use one of: ${protocols.join(', ')}.`);
    }
  };
  checkUrl('MONGO_URI', ['mongodb:', 'mongodb+srv:']);
  checkUrl('RABBITMQ_URL', ['amqp:', 'amqps:']);
}

let shuttingDown = false;

const handleShutdown = (signal: string) => {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}; draining audit worker...`);
  const fallbackTimer = setTimeout(() => {
    console.error('Worker shutdown deadline exceeded.');
    process.exit(1);
  }, 8_000);
  fallbackTimer.unref?.();

  void stopWorker()
    .then((res) => {
      clearTimeout(fallbackTimer);
      process.exit(res.ok ? 0 : 1);
    })
    .catch(() => {
      clearTimeout(fallbackTimer);
      process.exit(1);
    });
};

process.once('SIGTERM', () => handleShutdown('SIGTERM'));
process.once('SIGINT', () => handleShutdown('SIGINT'));

try {
  validateWorkerProdConfig();
} catch (err: any) {
  console.error(err?.message || 'FATAL: Worker configuration invalid.');
  process.exit(1);
}

startWorker().catch((err: any) => {
  console.error('Worker boot failure:', err?.name || 'Error');
  process.exit(1);
});
