/**
 * Repeatable disposable Docker Compose integration & isolation rehearsal.
 * Usage: node scripts/test-compose-isolation.mjs
 *
 * Uses a clean minimal env (no inherited app env vars), unique Compose project
 * name, stripped container_name fields, random URL-safe credentials, isolated
 * temp .env, and dynamic 127.0.0.1 ports. Never reads repository .env and never
 * touches existing AegisGate resources.
 */
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const repoRoot = path.resolve(path.dirname(__filename), '..');

// Clean minimal environment so inherited app variables can never override synthetic config
const cleanChildEnv = {};
for (const key of [
  'PATH', 'Path', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'COMSPEC',
  'TEMP', 'TMP', 'USERPROFILE', 'HOME', 'LOCALAPPDATA', 'APPDATA',
  'ProgramData', 'ProgramFiles', 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'
]) {
  if (process.env[key] !== undefined) {
    cleanChildEnv[key] = process.env[key];
  }
}

function docker(args, opts = {}) {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: opts.timeout ?? 180_000,
    cwd: opts.cwd ?? repoRoot,
    env: cleanChildEnv
  }).trim();
}

// 1. Confirm Docker daemon availability
try {
  const version = docker(['info', '--format', '{{.ServerVersion}}'], { timeout: 10_000 });
  console.log(`Docker daemon operational: v${version}`);
} catch (err) {
  console.error('Docker daemon unavailable. Cannot run Compose isolation rehearsal.');
  console.error(err?.stderr || err?.message || err);
  process.exit(1);
}

const runId = crypto.randomBytes(5).toString('hex');
const projectName = `aegis-rehearsal-${runId}`;
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-compose-${runId}-`));
const tempComposePath = path.join(tempDir, 'docker-compose.rehearsal.yml');
const tempEnvPath = path.join(tempDir, '.env.rehearsal');

const mongoUser = `it_mongo_${runId}`;
const mongoPass = crypto.randomBytes(12).toString('hex');
const redisPass = crypto.randomBytes(12).toString('hex');
const rmqUser = `it_rmq_${runId}`;
const rmqPass = crypto.randomBytes(12).toString('hex');
const jwtSecret = `rehearsal_jwt_${crypto.randomBytes(24).toString('hex')}`;
const mongoUri = `mongodb://${mongoUser}:${mongoPass}@aegis-db:27017/aegis_gate_rehearsal?authSource=admin`;

const sourceCompose = fs.readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8');
const derivedCompose = sourceCompose
  .replace(/^\s*container_name:.*\r?\n/gm, '')
  .replace(/context:\s*\.\/services\//g, `context: ${repoRoot.replace(/\\/g, '/')}/services/`)
  .replace(/"127\.0\.0\.1:8080:8080"/g, '"127.0.0.1::8080"')
  .replace(/"127\.0\.0\.1:5173:8080"/g, '"127.0.0.1::8080"');

fs.writeFileSync(tempComposePath, derivedCompose, 'utf8');
fs.writeFileSync(
  tempEnvPath,
  [
    `NODE_ENV=development`,
    `JWT_SECRET=${jwtSecret}`,
    `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    `MONGO_URI=${mongoUri}`,
    `REDIS_PASSWORD=${redisPass}`,
    `RABBITMQ_USER=${rmqUser}`,
    `RABBITMQ_PASSWORD=${rmqPass}`,
    `VITE_GATEWAY_URL=http://localhost:8080`,
    `CORS_ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173`,
    `TRUSTED_PROXY_CIDRS=`
  ].join('\n') + '\n',
  'utf8'
);

const composeArgs = ['-p', projectName, '-f', tempComposePath, '--env-file', tempEnvPath];

const preContainers = docker(['ps', '-a', '--format', '{{.Names}}']).split(/\r?\n/).filter(Boolean).sort();
const preVolumes = docker(['volume', 'ls', '--format', '{{.Name}}']).split(/\r?\n/).filter(Boolean).sort();

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`  FAIL: ${name}`);
    console.error(`    ${err?.message || err}`);
    failed++;
  }
}

try {
  console.log(`\nStarting disposable Compose stack '${projectName}'...`);
  docker(['compose', ...composeArgs, 'up', '-d', '--wait', '--wait-timeout', '180'], { timeout: 240_000 });
  console.log('Disposable Compose stack started.\n');

  const getServiceCid = (svc) => docker(['compose', ...composeArgs, 'ps', '-q', svc]);

  await check('dependency services (aegis-cache, aegis-queue, aegis-db) are healthy and have NO published host ports', () => {
    for (const svc of ['aegis-cache', 'aegis-queue', 'aegis-db']) {
      const cid = getServiceCid(svc);
      assert.ok(cid, `Missing container for ${svc}`);
      const health = docker(['inspect', cid, '--format', '{{.State.Health.Status}}']);
      assert.equal(health, 'healthy', `${svc} health is ${health}`);
      const ports = docker(['port', cid]);
      assert.equal(ports, '', `${svc} must have zero published ports, got: ${ports}`);
    }
  });

  await check('gateway-core and admin-dashboard bind ONLY to loopback (127.0.0.1)', async () => {
    const gwCid = getServiceCid('gateway-core');
    const dashCid = getServiceCid('admin-dashboard');
    const gwPortOut = docker(['port', gwCid, '8080/tcp']);
    const dashPortOut = docker(['port', dashCid, '8080/tcp']);
    assert.match(gwPortOut, /^127\.0\.0\.1:\d+$/);
    assert.match(dashPortOut, /^127\.0\.0\.1:\d+$/);

    const gwPort = Number(gwPortOut.split(':')[1]);
    const dashPort = Number(dashPortOut.split(':')[1]);

    const liveRes = await fetch(`http://127.0.0.1:${gwPort}/livez`, { signal: AbortSignal.timeout(3000) });
    assert.equal(liveRes.status, 200);
    assert.equal(liveRes.headers.get('cache-control'), 'no-store');

    const readyRes = await fetch(`http://127.0.0.1:${gwPort}/readyz`, { signal: AbortSignal.timeout(3000) });
    assert.equal(readyRes.status, 200);
    assert.equal(readyRes.headers.get('cache-control'), 'no-store');

    let gwStatus = 0;
    for (let i = 0; i < 15; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${gwPort}/api/v1/admin/jail`, { signal: AbortSignal.timeout(2000) });
        gwStatus = res.status;
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    assert.equal(gwStatus, 401, `Expected gateway 401 on anonymous admin route, got ${gwStatus}`);

    const dashRes = await fetch(`http://127.0.0.1:${dashPort}/`, { signal: AbortSignal.timeout(3000) });
    assert.equal(dashRes.status, 200);
    const dashHealth = await fetch(`http://127.0.0.1:${dashPort}/healthz`, { signal: AbortSignal.timeout(3000) });
    assert.equal(dashHealth.status, 200);
  });

  await check('all application containers are healthy and run as non-root UIDs', () => {
    for (const svc of ['gateway-core', 'async-audit-worker', 'admin-dashboard']) {
      const cid = getServiceCid(svc);
      const health = docker(['inspect', cid, '--format', '{{.State.Health.Status}}']);
      assert.equal(health, 'healthy', `${svc} health is ${health}`);
      const uid = Number(docker(['exec', cid, 'id', '-u']));
      assert.ok(Number.isInteger(uid) && uid > 0, `${svc} must run as non-root UID, got ${uid}`);
      console.log(`    (${svc} uid=${uid}, health=${health})`);
    }
  });

  await check('Redis authentication enforced (auth PING=PONG, unauth PING rejected with NOAUTH)', () => {
    const cacheCid = getServiceCid('aegis-cache');
    const authPing = docker(['exec', '-e', `REDISCLI_AUTH=${redisPass}`, cacheCid, 'redis-cli', 'ping']);
    assert.equal(authPing, 'PONG');

    const unauthPing = docker(['exec', cacheCid, 'redis-cli', 'ping']);
    assert.match(unauthPing, /NOAUTH|Authentication required/i);
  });

  await check('MongoDB authentication enforced (auth ping=1, unauth rejected)', () => {
    const dbCid = getServiceCid('aegis-db');
    const authPing = docker([
      'exec', dbCid, 'mongosh', '--quiet',
      '--username', mongoUser, '--password', mongoPass,
      '--authenticationDatabase', 'admin',
      '--eval', 'db.adminCommand("ping").ok'
    ]);
    assert.equal(authPing, '1');

    let unauthRejected = false;
    try {
      docker(['exec', dbCid, 'mongosh', '--quiet', '--eval', 'db.adminCommand("listDatabases")']);
    } catch {
      unauthRejected = true;
    }
    assert.equal(unauthRejected, true, 'Unauthenticated MongoDB listDatabases must be rejected');
  });

  await check('RabbitMQ authentication enforced (valid user accepted, wrong/guest credentials rejected)', () => {
    const rmqCid = getServiceCid('aegis-queue');
    const validOut = docker(['exec', rmqCid, 'rabbitmqctl', 'authenticate_user', rmqUser, rmqPass]);
    assert.match(validOut, /Success/i);

    let wrongRejected = false;
    try {
      docker(['exec', rmqCid, 'rabbitmqctl', 'authenticate_user', rmqUser, 'wrong_password']);
    } catch {
      wrongRejected = true;
    }
    assert.equal(wrongRejected, true, 'Wrong RabbitMQ password must be rejected');

    let guestRejected = false;
    try {
      docker(['exec', rmqCid, 'rabbitmqctl', 'authenticate_user', 'guest', 'guest']);
    } catch {
      guestRejected = true;
    }
    assert.equal(guestRejected, true, 'Default guest/guest RabbitMQ credentials must be rejected');
  });

  await check('async-audit-worker is running and connected to MongoDB and RabbitMQ', async () => {
    const wkCid = getServiceCid('async-audit-worker');
    assert.ok(wkCid);
    const state = docker(['inspect', wkCid, '--format', '{{.State.Status}}']);
    assert.equal(state, 'running');

    let connected = false;
    for (let i = 0; i < 15; i++) {
      const logs = docker(['logs', '--tail', '100', wkCid]);
      if (/Connected to MongoDB/i.test(logs) && /Subscribed to|fully online/i.test(logs)) {
        connected = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    assert.equal(connected, true, 'Audit worker logs must confirm MongoDB and RabbitMQ connectivity');
  });

  await check('named-volume persistence survives container recreation for Redis, MongoDB, and RabbitMQ', () => {
    const sentinel = `p7b_persist_${runId}`;
    const cacheCid = getServiceCid('aegis-cache');
    const dbCid = getServiceCid('aegis-db');
    // Write sentinel values
    docker(['exec', '-e', `REDISCLI_AUTH=${redisPass}`, cacheCid, 'redis-cli', 'SET', 'p7b:sentinel', sentinel]);
    docker([
      'exec', dbCid, 'mongosh', '--quiet',
      '--username', mongoUser, '--password', mongoPass,
      '--authenticationDatabase', 'admin',
      'aegis_gate_rehearsal',
      '--eval', `db.p7b_persist.insertOne({ key: "sentinel", value: "${sentinel}" })`
    ]);

    const workerCid = getServiceCid('async-audit-worker');
    const persistQueue = `p7b.persist.${runId}`;
    // Publish a durable persistent message using amqplib inside the disposable worker container
    // (works on both rabbitmq:3.12-management-alpine and rabbitmq:4.4.2-alpine with no management plugin).
    const pubScript = `
      import('amqplib').then(async ({ default: amqplib }) => {
        const conn = await amqplib.connect(process.env.RABBITMQ_URL);
        try {
          const ch = await conn.createConfirmChannel();
          await ch.assertQueue(${JSON.stringify(persistQueue)}, { durable: true });
          await new Promise((resolve, reject) => {
            ch.sendToQueue(${JSON.stringify(persistQueue)}, Buffer.from(${JSON.stringify(sentinel)}), { persistent: true, mandatory: true }, (err) => err ? reject(err) : resolve());
          });
          await ch.close();
          console.log('PUBLISHED_OK');
        } finally {
          await conn.close();
        }
      }).catch((e) => { console.error(e?.message || e); process.exit(1); });
    `;
    const pubOut = docker(['exec', workerCid, 'node', '-e', pubScript], { timeout: 30_000 });
    assert.ok(pubOut.includes('PUBLISHED_OK'), `RabbitMQ amqplib persistent publish failed: ${pubOut}`);

    // Recreate all three dependency containers while preserving named volumes
    docker(['compose', ...composeArgs, 'up', '-d', '--force-recreate', '--wait', '--wait-timeout', '120', 'aegis-cache', 'aegis-queue', 'aegis-db'], { timeout: 180_000 });

    const newCacheCid = getServiceCid('aegis-cache');
    const newDbCid = getServiceCid('aegis-db');
    const newRmqCid = getServiceCid('aegis-queue');

    const redisVal = docker(['exec', '-e', `REDISCLI_AUTH=${redisPass}`, newCacheCid, 'redis-cli', 'GET', 'p7b:sentinel']);
    assert.equal(redisVal, sentinel, `Redis sentinel did not persist (got "${redisVal}")`);

    const mongoVal = docker([
      'exec', newDbCid, 'mongosh', '--quiet',
      '--username', mongoUser, '--password', mongoPass,
      '--authenticationDatabase', 'admin',
      'aegis_gate_rehearsal',
      '--eval', 'db.p7b_persist.findOne({ key: "sentinel" })?.value'
    ]);
    assert.equal(mongoVal, sentinel, `MongoDB sentinel did not persist (got "${mongoVal}")`);

    const rmqQueues = docker(['exec', newRmqCid, 'rabbitmqctl', 'list_queues', 'name', 'durable']);
    assert.ok(rmqQueues.includes(persistQueue), 'Durable RabbitMQ queue did not persist across recreation');
    const getScript = `
      import('amqplib').then(async ({ default: amqplib }) => {
        const conn = await amqplib.connect(process.env.RABBITMQ_URL);
        try {
          const ch = await conn.createChannel();
          const msg = await ch.get(${JSON.stringify(persistQueue)}, { noAck: false });
          if (!msg) throw new Error('no message recovered from durable queue');
          const payload = msg.content.toString('utf8');
          ch.ack(msg, false);
          await ch.close();
          console.log(payload);
        } finally {
          await conn.close();
        }
      }).catch((e) => { console.error(e?.message || e); process.exit(1); });
    `;
    const rmqMsg = docker(['exec', workerCid, 'node', '-e', getScript], { timeout: 30_000 });
    assert.equal(rmqMsg.trim(), sentinel, `Persistent RabbitMQ message did not survive container recreation (got "${rmqMsg}")`);
  });

  await check('dependency outage flips gateway /readyz to 503 and recovers to 200 automatically', async () => {
    const getGwPort = () => {
      const cid = getServiceCid('gateway-core');
      return Number(docker(['port', cid, '8080/tcp']).split(':')[1]);
    };

    // Wait briefly in case the preceding recreation test restarted gateway-core
    for (let i = 0; i < 10; i++) {
      try {
        const r = await fetch(`http://127.0.0.1:${getGwPort()}/readyz`, { signal: AbortSignal.timeout(3000) });
        if (r.status === 200) break;
      } catch {
        // retry while gateway settles
      }
      await new Promise((res) => setTimeout(res, 1000));
    }

    // Stop Redis briefly to simulate a real dependency outage
    docker(['compose', ...composeArgs, 'stop', 'aegis-cache'], { timeout: 30_000 });
    let saw503 = false;
    for (let i = 0; i < 12; i++) {
      try {
        const r = await fetch(`http://127.0.0.1:${getGwPort()}/readyz`, { signal: AbortSignal.timeout(3000) });
        if (r.status === 503) { saw503 = true; break; }
      } catch {
        // retry on transient connection reset
      }
      await new Promise((res) => setTimeout(res, 1000));
    }
    assert.equal(saw503, true, 'Gateway /readyz must return 503 during Redis outage');

    // Restart Redis and confirm automatic recovery without restarting gateway
    docker(['compose', ...composeArgs, 'up', '-d', '--wait', '--wait-timeout', '60', 'aegis-cache'], { timeout: 90_000 });
    let recovered = false;
    for (let i = 0; i < 15; i++) {
      try {
        const r = await fetch(`http://127.0.0.1:${getGwPort()}/readyz`, { signal: AbortSignal.timeout(3000) });
        if (r.status === 200) { recovered = true; break; }
      } catch {
        // retry while recovering
      }
      await new Promise((res) => setTimeout(res, 1000));
    }
    assert.equal(recovered, true, 'Gateway /readyz must recover to 200 after Redis returns');
  });

  await check('built dashboard bundle embeds the configured VITE_GATEWAY_URL origin', () => {
    const dashCid = getServiceCid('admin-dashboard');
    const bundleMatches = docker(['exec', dashCid, 'sh', '-c', 'grep -rl "http://localhost:8080" /usr/share/nginx/html/assets/ | head -n 1']);
    assert.ok(bundleMatches.length > 0, 'Built dashboard bundle must contain configured VITE_GATEWAY_URL');
  });

  await check('dev-ports override maps dependencies strictly to 127.0.0.1 and prod config validates', () => {
    const rendered = docker([
      'compose',
      '-f', path.join(repoRoot, 'docker-compose.yml'),
      '-f', path.join(repoRoot, 'docker-compose.dev-ports.yml'),
      '--env-file', tempEnvPath,
      'config'
    ]);
    assert.equal(/0\.0\.0\.0/.test(rendered), false, 'dev-ports must never publish 0.0.0.0');
    assert.equal(/host_ip:\s*127\.0\.0\.1/.test(rendered), true, 'dev-ports must bind 127.0.0.1');

    const prodRendered = docker([
      'compose',
      '-f', path.join(repoRoot, 'docker-compose.prod.yml'),
      '--env-file', tempEnvPath,
      'config'
    ]);
    assert.ok(prodRendered.includes('aegis_prod_redis_data'), 'prod compose must define Redis named volume');
    assert.ok(prodRendered.includes('aegis_prod_rabbitmq_data'), 'prod compose must define RabbitMQ named volume');
    assert.ok(prodRendered.includes('aegis_prod_mongo_data'), 'prod compose must define MongoDB named volume');
    assert.ok(prodRendered.includes('aegis-cache'), 'prod compose must use stable aegis-cache DNS');
    assert.ok(prodRendered.includes('aegis-queue'), 'prod compose must use stable aegis-queue DNS');
    assert.ok(prodRendered.includes('aegis-db'), 'prod compose must use stable aegis-db DNS');
  });

  console.log(`\n==================================================`);
  console.log(`Compose Isolation Rehearsal: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  console.log(`Cleaning up ONLY disposable Compose project '${projectName}'...`);
  try {
    docker(['compose', ...composeArgs, 'down', '-v', '--remove-orphans'], { timeout: 60_000 });
  } catch (err) {
    console.error('Cleanup failed:', err?.message || err);
    process.exitCode = 1;
  }

  try {
    fs.rmSync(tempDir, { recursive: true, force: true });
  } catch (err) {
    console.error('Temp dir cleanup failed:', err?.message || err);
    process.exitCode = 1;
  }

  // Verify NO disposable project containers, networks, or volumes remain
  try {
    const remainingContainers = docker(['ps', '-a', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Names}}']);
    const remainingNetworks = docker(['network', 'ls', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Name}}']);
    const remainingVolumes = docker(['volume', 'ls', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Name}}']);
    if (remainingContainers || remainingNetworks || remainingVolumes) {
      console.error(`Disposable resources still remain for ${projectName}:`, { remainingContainers, remainingNetworks, remainingVolumes });
      process.exitCode = 1;
    } else {
      console.log(`Confirmed zero remaining resources for '${projectName}'.`);
    }
  } catch (err) {
    console.error('Failed to verify disposable resource cleanup:', err?.message || err);
    process.exitCode = 1;
  }

  // Verify pre-existing AegisGate containers and volumes are untouched
  try {
    const postContainers = docker(['ps', '-a', '--format', '{{.Names}}']).split(/\r?\n/).filter(Boolean).sort();
    const postVolumes = docker(['volume', 'ls', '--format', '{{.Name}}']).split(/\r?\n/).filter(Boolean).sort();
    for (const c of preContainers) {
      if (!postContainers.includes(c)) {
        console.error(`WARNING: pre-existing container missing after cleanup: ${c}`);
        process.exitCode = 1;
      }
    }
    for (const v of preVolumes) {
      if (!postVolumes.includes(v)) {
        console.error(`WARNING: pre-existing volume missing after cleanup: ${v}`);
        process.exitCode = 1;
      }
    }
    console.log('Pre-existing containers and volumes confirmed untouched.');
  } catch (err) {
    console.error('Failed to verify pre-existing resource integrity:', err?.message || err);
    process.exitCode = 1;
  }
}
