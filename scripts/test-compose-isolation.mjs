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
  .replace(/"127\.0\.0\.1:5173:80"/g, '"127.0.0.1::80"');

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
    const dashPortOut = docker(['port', dashCid, '80/tcp']);
    assert.match(gwPortOut, /^127\.0\.0\.1:\d+$/);
    assert.match(dashPortOut, /^127\.0\.0\.1:\d+$/);

    const gwPort = Number(gwPortOut.split(':')[1]);
    const dashPort = Number(dashPortOut.split(':')[1]);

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

  await check('dev-ports override maps dependencies strictly to 127.0.0.1', () => {
    const rendered = docker([
      'compose',
      '-f', path.join(repoRoot, 'docker-compose.yml'),
      '-f', path.join(repoRoot, 'docker-compose.dev-ports.yml'),
      '--env-file', tempEnvPath,
      'config'
    ]);
    assert.equal(/0\.0\.0\.0/.test(rendered), false, 'dev-ports must never publish 0.0.0.0');
    assert.equal(/host_ip:\s*127\.0\.0\.1/.test(rendered), true, 'dev-ports must bind 127.0.0.1');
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
