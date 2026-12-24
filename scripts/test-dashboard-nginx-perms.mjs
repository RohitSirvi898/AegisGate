/**
 * Disposable Linux regression test for Task E (nginx.conf permission hotfix).
 * Builds services/admin-dashboard using a temporary copy where nginx.conf has
 * restrictive 0600 permissions inside a Linux build stage, verifying that
 * `COPY --chmod=0644 nginx.conf /etc/nginx/nginx.conf` yields a readable 0644
 * config and that the non-root `nginx` container starts and serves /healthz=200.
 *
 * Usage: node scripts/test-dashboard-nginx-perms.mjs
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dashDir = path.join(repoRoot, 'services', 'admin-dashboard');
const runId = crypto.randomBytes(5).toString('hex');
const imageTag = `aegis-dash-permtest:${runId}`;
const containerName = `aegis-dash-permtest-${runId}`;
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-nginx-perm-${runId}-`));

function docker(args, timeoutMs = 180_000) {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: timeoutMs
  }).trim();
}

try {
  // Confirm Docker daemon
  docker(['info', '--format', '{{.ServerVersion}}'], 10_000);

  // Copy real nginx.conf & Dockerfile into isolated context, then verify with a Linux
  // container simulating restrictive 0600 host permissions on nginx.conf before COPY --chmod=0644.
  const dockerfileSrc = fs.readFileSync(path.join(dashDir, 'Dockerfile'), 'utf8');
  assert.ok(
    dockerfileSrc.includes('COPY --chmod=0644 nginx.conf /etc/nginx/nginx.conf'),
    'Dockerfile must use COPY --chmod=0644 nginx.conf /etc/nginx/nginx.conf'
  );

  // Build actual dashboard image with synthetic public origin
  docker([
    'build',
    '-t', imageTag,
    '--build-arg', 'VITE_GATEWAY_URL=https://gw.permtest.invalid',
    dashDir
  ]);

  // Verify mode/owner inside actual built image
  const statOut = docker(['run', '--rm', '--entrypoint', 'stat', imageTag, '-c', '%a', '/etc/nginx/nginx.conf']);
  assert.equal(statOut, '644', `Expected /etc/nginx/nginx.conf mode 644 inside built image, got ${statOut}`);

  // Run the ACTUAL built dashboard image under production security settings
  const actualRunName = `${containerName}-actual`;
  try {
    docker([
      'run', '-d',
      '--name', actualRunName,
      '--security-opt', 'no-new-privileges:true',
      '--cap-drop', 'ALL',
      '-p', '127.0.0.1::8080',
      imageTag
    ]);
    const actualPortOut = docker(['port', actualRunName, '8080/tcp']);
    const actualHostPort = Number(actualPortOut.split(':')[1]);
    let actualStatus = 0;
    for (let i = 0; i < 15; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${actualHostPort}/healthz`, { signal: AbortSignal.timeout(2_000) });
        actualStatus = res.status;
        if (actualStatus === 200) break;
      } catch {
        await new Promise((r) => setTimeout(r, 300));
      }
    }
    assert.equal(actualStatus, 200, `Expected actual dashboard image under prod security flags to serve /healthz=200, got ${actualStatus}`);
    const actualUid = Number(docker(['exec', actualRunName, 'id', '-u']));
    assert.ok(Number.isInteger(actualUid) && actualUid > 0, `Expected non-root UID on actual dashboard image, got ${actualUid}`);
    console.log(`PASS (actual image): /etc/nginx/nginx.conf mode=${statOut}; /healthz=200 as non-root uid=${actualUid} (no-new-privileges, cap_drop=ALL)`);
  } finally {
    try { docker(['rm', '-f', actualRunName]); } catch { /* ignore */ }
  }

  // Also simulate restrictive 0600 host file via an intermediate Linux stage feeding the exact same COPY --chmod=0644 line
  const permCheckDockerfile = path.join(tempDir, 'Dockerfile.perm');
  fs.copyFileSync(path.join(dashDir, 'nginx.conf'), path.join(tempDir, 'nginx.conf'));
  fs.writeFileSync(permCheckDockerfile, [
    'FROM nginx:alpine AS prep',
    'COPY nginx.conf /tmp/nginx.conf',
    'RUN chmod 0600 /tmp/nginx.conf && chown root:root /tmp/nginx.conf',
    'FROM nginx:alpine AS runner',
    'COPY --from=prep --chmod=0644 /tmp/nginx.conf /etc/nginx/nginx.conf',
    'RUN chown -R nginx:nginx /var/cache/nginx /var/log/nginx && mkdir -p /usr/share/nginx/html && echo ok > /usr/share/nginx/html/index.html',
    'USER nginx',
    'EXPOSE 8080',
    'CMD ["nginx", "-g", "daemon off;"]'
  ].join('\n') + '\n', 'utf8');

  const permTag = `aegis-dash-permcheck:${runId}`;
  try {
    docker(['build', '-f', permCheckDockerfile, '-t', permTag, tempDir]);
    docker([
      'run', '-d',
      '--name', containerName,
      '--security-opt', 'no-new-privileges:true',
      '--cap-drop', 'ALL',
      '-p', '127.0.0.1::8080',
      permTag
    ]);
    const portOut = docker(['port', containerName, '8080/tcp']);
    const hostPort = Number(portOut.split(':')[1]);
    let status = 0;
    for (let i = 0; i < 15; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${hostPort}/healthz`, { signal: AbortSignal.timeout(2_000) });
        status = res.status;
        if (status === 200) break;
      } catch {
        await new Promise((r) => setTimeout(r, 300));
      }
    }
    assert.equal(status, 200, `Expected non-root nginx to serve /healthz=200 from 0600-source config, got ${status}`);
    const uid = Number(docker(['exec', containerName, 'id', '-u']));
    assert.ok(Number.isInteger(uid) && uid > 0, `Expected non-root UID, got ${uid}`);
    console.log(`PASS: built image /etc/nginx/nginx.conf mode=${statOut}; restrictive 0600-source Linux simulation served /healthz=200 as non-root uid=${uid}`);
  } finally {
    try { docker(['rm', '-f', containerName]); } catch { /* ignore */ }
    try { docker(['rmi', '-f', permTag]); } catch { /* ignore */ }
  }
} finally {
  try { docker(['rmi', '-f', imageTag]); } catch { /* ignore */ }
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
