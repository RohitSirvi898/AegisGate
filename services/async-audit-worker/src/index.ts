import { startWorker, stopWorker } from './worker.js';

let shuttingDown = false;

const handleShutdown = () => {
  if (shuttingDown) return;
  shuttingDown = true;
  void stopWorker()
    .catch(() => {})
    .finally(() => {
      process.exit(0);
    });
  setTimeout(() => process.exit(1), 7_000).unref();
};

process.once('SIGTERM', handleShutdown);
process.once('SIGINT', handleShutdown);

startWorker().catch((err: any) => {
  console.error('Worker boot failure:', err?.name || 'Error');
  process.exit(1);
});
