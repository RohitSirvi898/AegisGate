/**
 * Phase 8 Task D — Disposable Production Compose E2E Rehearsal.
 * Usage:
 *   node scripts/test-prod-compose.mjs
 *   PHASE8_RABBITMQ_IMAGE=rabbitmq:4.4.2-alpine node scripts/test-prod-compose.mjs
 *
 * Executes the real docker-compose.prod.yml with:
 * - isolated temp .env and unique Compose project name
 * - dynamically allocated distinct 127.0.0.1 host ports
 * - matching VITE_GATEWAY_URL and CORS_ALLOWED_ORIGINS
 * - zero dependency host ports published
 * - Redis/Mongo/RabbitMQ outage & recovery WITHOUT unintended gateway restart
 * - browser-equivalent CORS + RBAC checks
 * - clean teardown of ONLY this rehearsal's resources
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const repoRoot = path.resolve(path.dirname(__filename), '..');

const cleanChildEnv = {};
for (const key of [
  'PATH', 'Path', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'COMSPEC',
  'TEMP', 'TMP', 'USERPROFILE', 'HOME', 'LOCALAPPDATA', 'APPDATA',
  'ProgramData', 'ProgramFiles', 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'
]) {
  if (process.env[key] !== undefined) cleanChildEnv[key] = process.env[key];
}

function docker(args, opts = {}) {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: opts.timeout ?? 240_000,
    cwd: opts.cwd ?? repoRoot,
    env: cleanChildEnv
  }).trim();
}

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForStatus(url, expectedStatus, timeoutMs = 45_000, label = url) {
  const deadline = Date.now() + timeoutMs;
  let last = 'no response';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2_500) });
      last = String(res.status);
      if (res.status === expectedStatus) return res;
    } catch (err) {
      last = err?.message || String(err);
    }
    await new Promise((r) => setTimeout(r, 600));
  }
  throw new Error(`Timed out waiting for ${label} -> HTTP ${expectedStatus} (last=${last})`);
}

// Confirm Docker daemon
const dockerVersion = docker(['info', '--format', '{{.ServerVersion}}'], { timeout: 10_000 });
console.log(`Docker daemon operational: v${dockerVersion}`);

const rabbitImage = (process.env.PHASE8_RABBITMQ_IMAGE || '').trim();
const runId = crypto.randomBytes(5).toString('hex');
const projectName = `aegis-prod-p8-${runId}`;
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-prod-${runId}-`));
const tempComposePath = path.join(tempDir, 'docker-compose.prod.rehearsal.yml');
const tempEnvPath = path.join(tempDir, '.env.prod');

const gwHostPort = await pickFreePort();
let dashHostPort = await pickFreePort();
while (dashHostPort === gwHostPort) dashHostPort = await pickFreePort();

const gwOrigin = `http://127.0.0.1:${gwHostPort}`;
const dashOrigin = `http://127.0.0.1:${dashHostPort}`;

const mongoUser = `p8_mongo_${runId}`;
const mongoPass = crypto.randomBytes(12).toString('hex');
const redisPass = crypto.randomBytes(12).toString('hex');
const rmqUser = `p8_rmq_${runId}`;
const rmqPass = crypto.randomBytes(12).toString('hex');
const jwtSecret = `p8_prod_jwt_${crypto.randomBytes(24).toString('hex')}`;
const mongoUri = `mongodb://${mongoUser}:${mongoPass}@aegis-db:27017/aegis_prod_rehearsal?authSource=admin`;

let composeSrc = fs.readFileSync(path.join(repoRoot, 'docker-compose.prod.yml'), 'utf8');
composeSrc = composeSrc
  .replace(/^\s*container_name:.*\r?\n/gm, '')
  .replace(/context:\s*\.\/services\//g, `context: ${repoRoot.replace(/\\/g, '/')}/services/`)
  .replace(/"127\.0\.0\.1:8080:8080"/g, `"127.0.0.1:${gwHostPort}:8080"`)
  .replace(/"127\.0\.0\.1:5173:8080"/g, `"127.0.0.1:${dashHostPort}:8080"`);

if (rabbitImage) {
  composeSrc = composeSrc.replace(
    /image:\s*rabbitmq:[^\r\n]+/,
    `image: ${rabbitImage}`
  );
}

fs.writeFileSync(tempComposePath, composeSrc, 'utf8');
fs.writeFileSync(
  tempEnvPath,
  [
    `NODE_ENV=production`,
    `JWT_SECRET=${jwtSecret}`,
    `MONGO_INITDB_ROOT_USERNAME=${mongoUser}`,
    `MONGO_INITDB_ROOT_PASSWORD=${mongoPass}`,
    `MONGO_URI=${mongoUri}`,
    `REDIS_PASSWORD=${redisPass}`,
    `RABBITMQ_USER=${rmqUser}`,
    `RABBITMQ_PASSWORD=${rmqPass}`,
    `VITE_GATEWAY_URL=${gwOrigin}`,
    `CORS_ALLOWED_ORIGINS=${dashOrigin}`,
    `TRUSTED_PROXY_CIDRS=`
  ].join('\n') + '\n',
  'utf8'
);

const composeArgs = ['-p', projectName, '-f', tempComposePath, '--env-file', tempEnvPath];
const getServiceCid = (svc) => docker(['compose', ...composeArgs, 'ps', '-q', svc]);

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

console.log(`\nStarting disposable PROD Compose stack '${projectName}' (gw=${gwOrigin}, dash=${dashOrigin}, rabbit=${rabbitImage || 'compose-default'})...`);

try {
  docker(['compose', ...composeArgs, 'up', '-d', '--build', '--wait', '--wait-timeout', '240'], { timeout: 300_000 });
  console.log('Disposable PROD Compose stack healthy.\n');

  const gwCid = getServiceCid('gateway-core');
  const workerCid = getServiceCid('async-audit-worker');
  const dashCid = getServiceCid('admin-dashboard');
  const getState = (cid) => JSON.parse(docker(['inspect', cid, '--format', '{"id":"{{.Id}}","startedAt":"{{.State.StartedAt}}","restartCount":{{.RestartCount}}}']));
  const initialGwState = getState(gwCid);
  const initialWorkerState = getState(workerCid);

  await check('all 6 services healthy, non-root app UIDs, security_opt/cap_drop, zero dependency host ports', () => {
    for (const svc of ['aegis-cache', 'aegis-queue', 'aegis-db']) {
      const cid = getServiceCid(svc);
      assert.equal(docker(['inspect', cid, '--format', '{{.State.Health.Status}}']), 'healthy');
      assert.equal(docker(['port', cid]), '', `${svc} must publish zero host ports`);
    }
    for (const svc of ['gateway-core', 'async-audit-worker', 'admin-dashboard']) {
      const cid = getServiceCid(svc);
      assert.equal(docker(['inspect', cid, '--format', '{{.State.Health.Status}}']), 'healthy');
      const uid = Number(docker(['exec', cid, 'id', '-u']));
      assert.ok(Number.isInteger(uid) && uid > 0, `${svc} must run non-root (got ${uid})`);
      const secOpts = docker(['inspect', cid, '--format', '{{json .HostConfig.SecurityOpt}}']);
      assert.match(secOpts, /no-new-privileges:true/, `${svc} must set no-new-privileges:true`);
      const capDrop = docker(['inspect', cid, '--format', '{{json .HostConfig.CapDrop}}']);
      assert.match(capDrop, /ALL/i, `${svc} must drop ALL capabilities`);
      console.log(`    (${svc} uid=${uid}, no-new-privileges, cap_drop=ALL)`);
    }
  });

  await check('dashboard bundle matches dynamic gateway origin, CORS & RBAC checks', async () => {
    const dashRes = await fetch(`${dashOrigin}/`, { signal: AbortSignal.timeout(3_000) });
    assert.equal(dashRes.status, 200);
    const html = await dashRes.text();
    const scriptMatch = html.match(/src="(\/assets\/[^"]+\.js)"/);
    assert.ok(scriptMatch, 'Dashboard index.html must reference built JS bundle');
    const jsRes = await fetch(`${dashOrigin}${scriptMatch[1]}`, { signal: AbortSignal.timeout(5_000) });
    assert.equal(jsRes.status, 200);
    const jsText = await jsRes.text();
    assert.ok(jsText.includes(gwOrigin), `Built dashboard bundle must embed allocated gateway origin ${gwOrigin}`);
    // Least-privilege secret-leakage checks: never log marker values
    assert.equal(jsText.includes(jwtSecret), false, 'JWT_SECRET must NEVER appear in dashboard bundle');
    assert.equal(jsText.includes(mongoPass), false, 'MONGO password must NEVER appear in dashboard bundle');
    assert.equal(jsText.includes(redisPass), false, 'REDIS_PASSWORD must NEVER appear in dashboard bundle');
    assert.equal(jsText.includes(rmqPass), false, 'RABBITMQ_PASSWORD must NEVER appear in dashboard bundle');

    // Container env allowlist isolation checks (names & forbidden secret absence only)
    const workerEnv = docker(['exec', workerCid, 'env']);
    assert.equal(workerEnv.includes('JWT_SECRET='), false, 'worker must NOT receive JWT_SECRET');
    assert.equal(workerEnv.includes('REDIS_URL='), false, 'worker must NOT receive REDIS_URL');
    assert.equal(workerEnv.includes('REDIS_PASSWORD='), false, 'worker must NOT receive REDIS_PASSWORD');
    assert.equal(workerEnv.includes(jwtSecret), false, 'worker env must NOT contain JWT secret value');
    assert.equal(workerEnv.includes(redisPass), false, 'worker env must NOT contain Redis secret value');

    const dashEnv = docker(['exec', dashCid, 'env']);
    for (const forbidden of ['JWT_SECRET=', 'MONGO_URI=', 'REDIS_URL=', 'REDIS_PASSWORD=', 'RABBITMQ_URL=', 'RABBITMQ_PASSWORD=']) {
      assert.equal(dashEnv.includes(forbidden), false, `dashboard container must NOT receive ${forbidden}`);
    }
    for (const secretVal of [jwtSecret, mongoPass, redisPass, rmqPass]) {
      assert.equal(dashEnv.includes(secretVal), false, 'dashboard container env must NOT contain backend secret values');
    }

    const gwEnv = docker(['exec', gwCid, 'env']);
    assert.equal(gwEnv.includes('JWT_ISSUER='), true, 'gateway must receive JWT_ISSUER');
    assert.equal(gwEnv.includes('JWT_AUDIENCE='), true, 'gateway must receive JWT_AUDIENCE');

    const dashHealth = await fetch(`${dashOrigin}/healthz`, { signal: AbortSignal.timeout(3_000) });
    assert.equal(dashHealth.status, 200);

    // Allowed CORS preflight
    const okPreflight = await fetch(`${gwOrigin}/api/v1/auth/login`, {
      method: 'OPTIONS',
      headers: {
        Origin: dashOrigin,
        'Access-Control-Request-Method': 'POST'
      },
      signal: AbortSignal.timeout(3_000)
    });
    assert.equal(okPreflight.headers.get('access-control-allow-origin'), dashOrigin);

    // Disallowed CORS origin rejected
    const badPreflight = await fetch(`${gwOrigin}/api/v1/auth/login`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://evil.example.test',
        'Access-Control-Request-Method': 'POST'
      },
      signal: AbortSignal.timeout(3_000)
    });
    assert.equal(badPreflight.headers.get('access-control-allow-origin'), null);

    // Anonymous operator endpoint rejected
    const anonAdmin = await fetch(`${gwOrigin}/api/v1/admin/metrics`, { signal: AbortSignal.timeout(3_000) });
    assert.equal(anonAdmin.status, 401);

    // Health endpoints return 200 with no-store
    const live = await fetch(`${gwOrigin}/livez`, { signal: AbortSignal.timeout(3_000) });
    assert.equal(live.status, 200);
    assert.equal(live.headers.get('cache-control'), 'no-store');
    const ready = await fetch(`${gwOrigin}/readyz`, { signal: AbortSignal.timeout(3_000) });
    assert.equal(ready.status, 200);
    assert.equal(ready.headers.get('cache-control'), 'no-store');
  });

  // Outage & recovery cycles WITHOUT unintended gateway restart
  for (const dep of ['aegis-cache', 'aegis-queue', 'aegis-db']) {
    await check(`${dep} outage/recovery: /readyz 200 -> 503 -> 200 with NO gateway restart`, async () => {
      const pre = await fetch(`${gwOrigin}/readyz`, { signal: AbortSignal.timeout(3_000) });
      assert.equal(pre.status, 200, `Expected 200 before ${dep} stop`);

      docker(['compose', ...composeArgs, 'stop', dep], { timeout: 30_000 });
      await waitForStatus(`${gwOrigin}/readyz`, 503, 30_000, `/readyz during ${dep} outage`);

      const liveDuring = await fetch(`${gwOrigin}/livez`, { signal: AbortSignal.timeout(3_000) });
      assert.equal(liveDuring.status, 200, `/livez must remain 200 during ${dep} outage`);

      docker(['compose', ...composeArgs, 'start', dep], { timeout: 30_000 });
      await waitForStatus(`${gwOrigin}/readyz`, 200, 60_000, `/readyz after ${dep} recovery`);

      const afterGwState = getState(gwCid);
      const afterWorkerState = getState(workerCid);
      assert.equal(afterGwState.startedAt, initialGwState.startedAt, `Gateway restarted during ${dep} outage!`);
      assert.equal(afterGwState.restartCount, initialGwState.restartCount, `Gateway restartCount changed during ${dep} outage!`);
      assert.equal(afterWorkerState.startedAt, initialWorkerState.startedAt, `Worker restarted during ${dep} outage!`);
      assert.equal(afterWorkerState.restartCount, initialWorkerState.restartCount, `Worker restartCount changed during ${dep} outage!`);
    });
  }

  console.log(`\nPROD Compose Rehearsal summary: ${passed} passed, ${failed} failed (project=${projectName})`);
  if (failed > 0) process.exitCode = 1;
} catch (err) {
  console.error('PROD Compose Rehearsal FAILED:', err?.stderr || err?.message || err);
  process.exitCode = 1;
} finally {
  try {
    docker(['compose', ...composeArgs, 'down', '-v', '--remove-orphans'], { timeout: 120_000 });
    const leftC = docker(['ps', '-a', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Names}}']);
    const leftN = docker(['network', 'ls', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Name}}']);
    const leftV = docker(['volume', 'ls', '--filter', `label=com.docker.compose.project=${projectName}`, '--format', '{{.Name}}']);
    if (leftC || leftN || leftV) {
      console.error(`Cleanup warning: leftover resources containers=[${leftC}] networks=[${leftN}] volumes=[${leftV}]`);
      process.exitCode = 1;
    } else {
      console.log(`Cleanup verified: zero containers, networks, or volumes remain for '${projectName}'.`);
    }
  } catch (cleanupErr) {
    console.error('Cleanup error:', cleanupErr?.message || cleanupErr);
    process.exitCode = 1;
  }
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
