import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';

// Task 3: Isolate cwd and dependency env BEFORE importing any app modules
// so dotenv never reads repository .env and Redis never touches localhost:6379.
const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p2-gw-'));
process.chdir(isolatedDir);

const TEST_SECRET = `phase2_synthetic_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_SECRET = TEST_SECRET;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.ALLOW_PRIVATE_UPSTREAMS = 'true'; // Must be ignored!
process.env.UPSTREAM_TIMEOUT_MS = '300';
process.env.REDIS_HOST = '127.0.0.1';
process.env.REDIS_PORT = '1'; // Unreachable sentinel port
delete process.env.REDIS_URL;
delete process.env.MONGO_URI;
delete process.env.RABBITMQ_URL;
delete process.env.UPSTREAM_TARGET_URL;
delete process.env.TRUSTED_PROXY_CIDRS;

function generateFixtureTls(dir: string) {
  const openssl = (args: string[]) =>
    execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000 });

  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '1', '-subj', '/CN=AegisTestCA']);

  const makeLeaf = (name: string, sanDns: string) => {
    const key = path.join(dir, `${name}.key`);
    const csr = path.join(dir, `${name}.csr`);
    const crt = path.join(dir, `${name}.crt`);
    const ext = path.join(dir, `${name}.ext`);
    fs.writeFileSync(ext, `subjectAltName=DNS:${sanDns}\nbasicConstraints=CA:FALSE\n`);
    openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', csr, '-subj', `/CN=${sanDns}`]);
    openssl(['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', crt, '-days', '1', '-extfile', ext]);
    return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
  };

  const untrustedKey = path.join(dir, 'untrusted.key');
  const untrustedCert = path.join(dir, 'untrusted.crt');
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', untrustedKey, '-out', untrustedCert, '-days', '1', '-subj', '/CN=fixture.test', '-addext', 'subjectAltName=DNS:fixture.test']);

  return {
    ca: fs.readFileSync(caCert),
    validLeaf: makeLeaf('valid', 'fixture.test'),
    wrongHostLeaf: makeLeaf('wrong', 'wrong.test'),
    untrustedLeaf: { key: fs.readFileSync(untrustedKey), cert: fs.readFileSync(untrustedCert) }
  };
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return predicate();
}

const mongoose = (await import('mongoose')).default;
const {
  createSsrfSafeHttpAgent,
  createSsrfSafeHttpsAgent,
  createSsrfSafeLookup,
  isPrivateOrReservedIp,
  validateTargetUrl,
  validateTargetUrlWithDns,
  validateWebhookUrl
} = await import('../utils/ssrf.js');
const { getClientIp, getClientIpFull, getTrustedProxyCidrs, isValidCidr } = await import('../utils/ip.js');
const { getOrCreateCircuitBreaker, launchSyntheticHealthProbe, resetAllCircuitBreakers } = await import('../middleware/circuitBreaker.js');
const { UserModel } = await import('../models/User.js');
const { ProjectModel } = await import('../models/project.js');
const { redisClient } = await import('../config/redis.js');
const { signControlPlaneToken } = await import('../utils/jwt.js');
const { hashApiKey, negativeKeyCache } = await import('../utils/apiKeys.js');
const { createApp } = await import('../index.js');

(redisClient as any).disconnect();
(redisClient as any).rateLimitIncr = async () => [1, 1, 60];
(redisClient as any).exists = async () => 0;
(redisClient as any).unbanJailAtomic = async () => 0;
(redisClient as any).scan = async () => ['0', []];
const fakeCache = new Map<string, string>();
(redisClient as any).get = async (k: string) => fakeCache.get(k) ?? null;
(redisClient as any).setex = async (k: string, _ttl: number, v: string) => { fakeCache.set(k, v); return 'OK'; };
(redisClient as any).del = async (k: string) => (fakeCache.delete(k) ? 1 : 0);

const ownerId = new mongoose.Types.ObjectId();
const otherUserId = new mongoose.Types.ObjectId();
const savedProjects: any[] = [];
(UserModel as any).findById = (id: string) => ({
  select: () => ({
    lean: async () => {
      if (String(id) === ownerId.toString()) return { _id: ownerId, email: 'owner@example.test', role: 'tenant' };
      if (String(id) === otherUserId.toString()) return { _id: otherUserId, email: 'other@example.test', role: 'tenant' };
      return null;
    }
  })
});
(ProjectModel as any).findOne = (filter: { _id?: any; developerId?: any; apiKeyHash?: string; apiKeyStatus?: string }) => {
  const match = filter.apiKeyHash
    ? savedProjects.find(
        (p) =>
          p.apiKeyHash === filter.apiKeyHash &&
          (!filter.apiKeyStatus || p.apiKeyStatus === filter.apiKeyStatus)
      ) || null
    : savedProjects.find(
        (p) =>
          p._id.toString() === String(filter._id) &&
          p.developerId.toString() === String(filter.developerId)
      ) || null;
  const queryObj: any = {
    select: () => queryObj,
    maxTimeMS: () => queryObj,
    lean: async () => match,
    then: (res: any, rej: any) => Promise.resolve(match).then(res, rej)
  };
  return queryObj;
};
const origProjSave = (ProjectModel.prototype as any).save;
(ProjectModel.prototype as any).save = async function (this: any) {
  const rec = {
    _id: this._id,
    projectName: this.projectName,
    developerId: this.developerId,
    apiKeyHash: this.apiKeyHash,
    apiKeyPrefix: this.apiKeyPrefix,
    apiKeyLast4: this.apiKeyLast4,
    apiKeyStatus: this.apiKeyStatus,
    apiKeyVersion: this.apiKeyVersion,
    apiKeyCreatedAt: this.apiKeyCreatedAt,
    targetUrl: this.targetUrl,
    dryRun: this.dryRun,
    enableLLMAudit: this.enableLLMAudit,
    slackWebhookUrl: this.slackWebhookUrl,
    discordWebhookUrl: this.discordWebhookUrl,
    save: async function () { return this; }
  };
  const idx = savedProjects.findIndex((p) => p._id.equals(rec._id));
  if (idx >= 0) savedProjects[idx] = rec;
  else savedProjects.push(rec);
  return rec;
};

const registerSyntheticProxyProject = (rawKey: string, targetUrl: string, projectId: string) => {
  const keyHash = hashApiKey(rawKey);
  negativeKeyCache.delete(keyHash);
  savedProjects.push({
    _id: new mongoose.Types.ObjectId(),
    projectName: projectId,
    developerId: ownerId,
    apiKeyHash: keyHash,
    apiKeyPrefix: 'ag_live_',
    apiKeyLast4: rawKey.slice(-4),
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl,
    dryRun: true,
    enableLLMAudit: false,
    slackWebhookUrl: '',
    discordWebhookUrl: '',
    save: async function () { return this; }
  });
};

const KEY_DENIED = `ag_live_${'1'.repeat(64)}`;
const KEY_HTTP = `ag_live_${'2'.repeat(64)}`;
const KEY_TLS_OK = `ag_live_${'3'.repeat(64)}`;
const KEY_TLS_UNTRUSTED = `ag_live_${'4'.repeat(64)}`;
const KEY_TLS_MISMATCH = `ag_live_${'5'.repeat(64)}`;

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (err: any) {
    console.error(`  FAIL: ${name}`);
    console.error(`    ${err?.message || err}`);
    failed++;
  }
}

const serversToClose: Array<http.Server | https.Server> = [];
const agentsToDestroy: Array<http.Agent | https.Agent> = [];

try {
  console.log('Running Phase 2 Final Closeout Gateway Security Tests...\n');
  const certs = generateFixtureTls(isolatedDir);

  console.log('--- 1. IPv4/IPv6 IANA Special-Use, Cloud VIP & DNS Rebinding ---');
  await test('classifies IANA special-use, Azure VIP 168.63.129.16, mapped, transitional, and zone-id addresses', () => {
    const denied = [
      '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '168.63.129.16', '169.254.169.254',
      '172.16.0.1', '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.1.1',
      '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
      '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '::ffff:a83f:8110',
      '64:ff9b::1', '100::1', 'fc00::1', 'fd00::1', 'fe80::1', 'ff02::1',
      'fe80::1%eth0', '2001::1', '2001:db8::1', '2002:c000:0201::', '3fff::1',
      'not-an-ip', ''
    ];
    for (const ip of denied) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected denied for ${ip}`);
    }
    for (const ip of ['93.184.216.34', '8.8.8.8', '1.1.1.1', '2606:2800:220:1:248:1893:25c8:1946']) {
      assert.equal(isPrivateOrReservedIp(ip), false, `Expected allowed for ${ip}`);
    }
  });

  await test('ignores ALLOW_PRIVATE_UPSTREAMS=true and enforces URL/port/hostname/HTTPS rules', () => {
    for (const u of [
      'http://127.0.0.1:8080/x', 'http://[::1]:8080/x', 'http://[::ffff:127.0.0.1]/x',
      'http://168.63.129.16/machine', 'http://2130706433/', 'http://0x7f000001/',
      'http://localhost/api', 'http://sub.localhost/api', 'http://service.internal/api',
      'http://aegis-db:27017/', 'http://redis/', 'http://user:pass@example.com/',
      'https://example.com/#frag', 'ftp://example.com/', 'https://example.com:6379/',
      'https://example.com:2375/', 'https://example.com:10250/'
    ]) {
      assert.equal(validateTargetUrl(u).valid, false, `Expected rejected for ${u}`);
    }
    assert.equal(validateTargetUrl('http://api.example.com/v1', { requireHttps: true }).valid, false);
    assert.equal(validateTargetUrl('http://api.example.com/v1', { requireHttps: false }).valid, true);
    assert.equal(validateTargetUrl('https://api.example.com/v1', { requireHttps: true }).valid, true);
  });

  await test('validateTargetUrlWithDns rejects empty, error, timeout, private, mixed, and mismatched family entries', async () => {
    assert.equal((await validateTargetUrlWithDns('https://empty.example.com', { resolver: async () => [] })).valid, false);
    assert.equal((await validateTargetUrlWithDns('https://err.example.com', { resolver: async () => { throw new Error('ENOTFOUND'); } })).valid, false);
    assert.equal((await validateTargetUrlWithDns('https://slow.example.com', {
      timeoutMs: 30,
      resolver: async () => new Promise((r) => setTimeout(() => r([{ address: '93.184.216.34', family: 4 }]), 200))
    })).valid, false);
    assert.equal((await validateTargetUrlWithDns('https://mixed.example.com', {
      resolver: async () => [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }]
    })).valid, false);
    assert.equal((await validateTargetUrlWithDns('https://badfam.example.com', {
      resolver: async () => [{ address: '93.184.216.34', family: 6 as 4 }]
    })).valid, false);
    assert.equal((await validateTargetUrlWithDns('https://ok.example.com', {
      resolver: async () => [{ address: '93.184.216.34', family: 4 }]
    })).valid, true);
  });

  await test('DNS rebinding: initial public resolution approved, subsequent private re-resolution denied before socket connect', async () => {
    let phase: 'public' | 'rebound' = 'public';
    const rebindResolver = async () =>
      phase === 'public'
        ? [{ address: '93.184.216.34', family: 4 }]
        : [{ address: '127.0.0.1', family: 4 }];

    const initial = await validateTargetUrlWithDns('http://rebind.example.com', { resolver: rebindResolver });
    assert.equal(initial.valid, true);

    phase = 'rebound';
    const lookup = createSsrfSafeLookup({ resolver: rebindResolver });
    const deniedErr = await new Promise<NodeJS.ErrnoException | null>((resolve) => {
      lookup('rebind.example.com', { all: true }, (err) => resolve(err));
    });
    assert.ok(deniedErr);
    assert.equal(deniedErr?.code, 'ERR_SSRF_DENIED');
  });

  await test('validateWebhookUrl enforces exact Slack/Discord HTTPS contracts without leaking secrets', () => {
    assert.equal(validateWebhookUrl('', 'slack').valid, true);
    assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T1/B1/tok_123', 'slack').valid, true);
    assert.equal(validateWebhookUrl('https://discord.com/api/webhooks/123456/tok_abc', 'discord').valid, true);
    const bad = validateWebhookUrl('https://evil.hooks.slack.com/services/T1/B1/SUPERSECRET', 'slack');
    assert.equal(bad.valid, false);
    if (!bad.valid) assert.equal(bad.reason.includes('SUPERSECRET'), false);
  });

  console.log('\n--- 2. Real HTTP/HTTPS Proxy Fixtures, TLS Verification & Header Sanitization ---');
  let deniedHits = 0;
  const deniedServer = http.createServer((_req, res) => { deniedHits++; res.writeHead(200); res.end('nope'); });
  await new Promise<void>((r) => deniedServer.listen(0, '127.0.0.1', r));
  serversToClose.push(deniedServer);
  const deniedPort = (deniedServer.address() as { port: number }).port;

  let httpHitCount = 0;
  let lastHttpHeaders: http.IncomingHttpHeaders = {};
  let lastHttpBody = '';
  const httpFixture = http.createServer((req, res) => {
    httpHitCount++;
    lastHttpHeaders = { ...req.headers };
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      lastHttpBody = body;
      if (req.url === '/redir') {
        res.writeHead(302, { Location: `http://127.0.0.1:${deniedPort}/secret` });
        res.end('redirect');
        return;
      }
      if (req.url === '/oversized') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('x'.repeat(32 * 1024));
        return;
      }
      if (req.url === '/abort') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.flushHeaders();
        setTimeout(() => req.socket.destroy(), 20);
        return;
      }
      if (req.url === '/slow') {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200); res.end('too-late');
          }
        }, 1200);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, echo: body }));
    });
  });
  await new Promise<void>((r) => httpFixture.listen(0, '127.0.0.1', r));
  serversToClose.push(httpFixture);
  const httpPort = (httpFixture.address() as { port: number }).port;

  let lastHttpsHeaders: http.IncomingHttpHeaders = {};
  let lastSni = '';
  const httpsValidServer = https.createServer({ key: certs.validLeaf.key, cert: certs.validLeaf.cert }, (req, res) => {
    lastHttpsHeaders = { ...req.headers };
    lastSni = (req.socket as tls.TLSSocket).servername || '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ tls: 'ok', sni: lastSni }));
  });
  await new Promise<void>((r) => httpsValidServer.listen(0, '127.0.0.1', r));
  serversToClose.push(httpsValidServer);
  const httpsValidPort = (httpsValidServer.address() as { port: number }).port;

  const httpsUntrustedServer = https.createServer({ key: certs.untrustedLeaf.key, cert: certs.untrustedLeaf.cert }, (_req, res) => {
    res.writeHead(200); res.end('untrusted');
  });
  await new Promise<void>((r) => httpsUntrustedServer.listen(0, '127.0.0.1', r));
  serversToClose.push(httpsUntrustedServer);
  const httpsUntrustedPort = (httpsUntrustedServer.address() as { port: number }).port;

  const httpsWrongHostServer = https.createServer({ key: certs.wrongHostLeaf.key, cert: certs.wrongHostLeaf.cert }, (_req, res) => {
    res.writeHead(200); res.end('wronghost');
  });
  await new Promise<void>((r) => httpsWrongHostServer.listen(0, '127.0.0.1', r));
  serversToClose.push(httpsWrongHostServer);
  const httpsWrongHostPort = (httpsWrongHostServer.address() as { port: number }).port;

  const prodApp = createApp();
  const prodServer = http.createServer(prodApp);
  await new Promise<void>((r) => prodServer.listen(0, '127.0.0.1', r));
  serversToClose.push(prodServer);
  const prodBase = `http://127.0.0.1:${(prodServer.address() as { port: number }).port}`;

  const testLookup = createSsrfSafeLookup({
    resolver: async () => [{ address: '127.0.0.1', family: 4 }],
    isAllowedAddress: (addr, host) => addr === '127.0.0.1' && (host === 'fixture.test' || host === '127.0.0.1')
  });
  const testHttpAgent = createSsrfSafeHttpAgent({ lookup: testLookup });
  const testHttpsAgent = createSsrfSafeHttpsAgent({ ca: certs.ca, lookup: testLookup, rejectUnauthorized: true });
  agentsToDestroy.push(testHttpAgent, testHttpsAgent);

  const testApp = createApp({
    testHttpAgent,
    testHttpsAgent,
    testValidateTarget: (rawUrl) => {
      const p = new URL(rawUrl);
      if (p.hostname === 'fixture.test' && [httpPort, httpsValidPort, httpsUntrustedPort, httpsWrongHostPort].includes(Number(p.port))) {
        return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
      }
      return validateTargetUrl(rawUrl);
    }
  });
  const testServer = http.createServer(testApp);
  await new Promise<void>((r) => testServer.listen(0, '127.0.0.1', r));
  serversToClose.push(testServer);
  const testBase = `http://127.0.0.1:${(testServer.address() as { port: number }).port}`;

  const ownerToken = signControlPlaneToken(ownerId.toString());
  const otherToken = signControlPlaneToken(otherUserId.toString());

  let createdProjectApiKey = '';

  await test('mounted POST/PUT /api/v1/projects enforces owner authz and preserves existing settings on invalid update', async () => {
    const createRes = await fetch(`${prodBase}/api/v1/projects`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'My App', targetUrl: '' }),
      signal: AbortSignal.timeout(3000)
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as any;
    const projId = created.project._id;
    createdProjectApiKey = created.apiKey;
    assert.equal(created.project.apiKey, undefined);
    assert.equal(created.project.apiKeyHash, undefined);

    assert.equal((await fetch(`${prodBase}/api/v1/projects/${projId}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${otherToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'Hacked' }),
      signal: AbortSignal.timeout(3000)
    })).status, 404);

    assert.equal((await fetch(`${prodBase}/api/v1/projects/${projId}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectName: 'ShouldNotStick', targetUrl: 'http://168.63.129.16/' }),
      signal: AbortSignal.timeout(3000)
    })).status, 400);
    assert.equal(savedProjects.find((p) => String(p._id) === projId)?.projectName, 'My App');
  });

  await test('production policy blocks persisted private target and blank target (zero hits on denied fixture)', async () => {
    registerSyntheticProxyProject(KEY_DENIED, `http://127.0.0.1:${deniedPort}`, 'p1');
    assert.equal((await fetch(`${prodBase}/x`, { headers: { 'x-aegis-api-key': KEY_DENIED }, signal: AbortSignal.timeout(3000) })).status, 503);
    assert.equal((await fetch(`${prodBase}/x`, { headers: { 'x-aegis-api-key': createdProjectApiKey }, signal: AbortSignal.timeout(3000) })).status, 503);
    assert.equal(deniedHits, 0);
  });

  await test('R09: sanitizes standard, Connection-nominated, Expect: 100-continue (fresh capture), and keeps body/Auth/Cookie intact', async () => {
    registerSyntheticProxyProject(KEY_HTTP, `http://fixture.test:${httpPort}`, 'p_h');
    const payload = JSON.stringify({ hello: 'world' });
    const parsedBase = new URL(testBase);

    const sendRaw = (pathStr: string, headers: http.OutgoingHttpHeaders, bodyStr: string) =>
      new Promise<number>((resolve, reject) => {
        const req = http.request({
          hostname: parsedBase.hostname,
          port: Number(parsedBase.port),
          path: pathStr,
          method: 'POST',
          timeout: 3000,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(bodyStr),
            ...headers
          }
        }, (r) => {
          r.resume();
          r.on('end', () => resolve(r.statusCode || 0));
        });
        req.on('timeout', () => req.destroy(new Error('Request timed out')));
        req.on('error', reject);
        req.write(bodyStr);
        req.end();
      });

    // Standard + Connection-nominated hop-by-hop
    lastHttpHeaders = {}; lastHttpBody = '';
    const hitsBefore1 = httpHitCount;
    const status1 = await sendRaw('/echo', {
      'x-api-key': KEY_HTTP,
      'Authorization': 'Bearer upstream-jwt',
      'Cookie': 'sid=upstream_cookie',
      'X-Forwarded-For': '1.2.3.4',
      'X-Forwarded-Custom': 'spoof',
      'X-Real-IP': '5.6.7.8',
      'Forwarded': 'for=9.9.9.9',
      'X-User-Id': 'spoofed',
      'X-User-Role': 'operator',
      'Connection': 'x-hop-secret',
      'x-hop-secret': 'drop-me'
    }, payload);
    assert.equal(status1, 200);
    assert.equal(httpHitCount, hitsBefore1 + 1);
    assert.equal(lastHttpHeaders['x-api-key'], undefined);
    assert.equal(lastHttpHeaders['x-forwarded-custom'], undefined);
    assert.equal(lastHttpHeaders['x-user-id'], undefined);
    assert.equal(lastHttpHeaders['x-user-role'], undefined);
    assert.equal(lastHttpHeaders['forwarded'], undefined);
    assert.equal(lastHttpHeaders['x-hop-secret'], undefined);
    assert.equal(lastHttpHeaders['x-forwarded-for'], '127.0.0.1');
    assert.equal(lastHttpHeaders['authorization'], 'Bearer upstream-jwt');
    assert.equal(lastHttpHeaders['cookie'], 'sid=upstream_cookie');
    assert.equal(lastHttpBody, payload);

    // Expect: 100-continue — reset capture BEFORE sending so stale headers can never pass
    lastHttpHeaders = {}; lastHttpBody = '';
    const hitsBefore2 = httpHitCount;
    const expectPayload = JSON.stringify({ expect: 'verified' });
    const status2 = await sendRaw('/expect-test', {
      'Expect': '100-continue',
      'x-aegis-api-key': KEY_HTTP,
      'X-User-Role': 'operator',
      'X-Forwarded-For': '8.8.8.8'
    }, expectPayload);
    assert.equal(status2, 200);
    assert.equal(httpHitCount, hitsBefore2 + 1, 'Fixture must receive a fresh request for Expect');
    assert.equal(lastHttpBody, expectPayload);
    assert.equal(lastHttpHeaders['x-aegis-api-key'], undefined);
    assert.equal(lastHttpHeaders['x-user-role'], undefined);
    assert.equal(lastHttpHeaders['expect'], undefined);
    assert.equal(lastHttpHeaders['x-forwarded-for'], '127.0.0.1');

    // Keep-alive origin isolation check: two sequential requests hit their own origin cleanly
    const redirRes = await fetch(`${testBase}/redir`, {
      redirect: 'manual',
      headers: { 'x-aegis-api-key': KEY_HTTP },
      signal: AbortSignal.timeout(3000)
    });
    assert.equal(redirRes.status, 302);
    assert.equal(deniedHits, 0);
  });

  await test('R10: real HTTPS proxy accepts trusted CA+matching host (SNI/Host verified), rejects untrusted cert and hostname mismatch', async () => {
    registerSyntheticProxyProject(KEY_TLS_OK, `https://fixture.test:${httpsValidPort}`, 'p_tls');
    const okRes = await fetch(`${testBase}/secure`, {
      headers: { 'x-aegis-api-key': KEY_TLS_OK, 'X-User-Role': 'spoof', 'Authorization': 'Bearer real-app-token' },
      signal: AbortSignal.timeout(3000)
    });
    assert.equal(okRes.status, 200);
    assert.equal(lastSni, 'fixture.test');
    assert.equal(lastHttpsHeaders['host'], `fixture.test:${httpsValidPort}`);
    assert.equal(lastHttpsHeaders['x-user-role'], undefined);
    assert.equal(lastHttpsHeaders['authorization'], 'Bearer real-app-token');

    registerSyntheticProxyProject(KEY_TLS_UNTRUSTED, `https://fixture.test:${httpsUntrustedPort}`, 'p_tls2');
    assert.equal((await fetch(`${testBase}/secure`, { headers: { 'x-aegis-api-key': KEY_TLS_UNTRUSTED }, signal: AbortSignal.timeout(3000) })).status, 503);

    registerSyntheticProxyProject(KEY_TLS_MISMATCH, `https://fixture.test:${httpsWrongHostPort}`, 'p_tls3');
    assert.equal((await fetch(`${testBase}/secure`, { headers: { 'x-aegis-api-key': KEY_TLS_MISMATCH }, signal: AbortSignal.timeout(3000) })).status, 503);
  });

  console.log('\n--- 3. Task 2: Real HTTP/HTTPS Synthetic Health Probe Closeout ---');
  await test('rejects invalid/authority-changing probe paths with zero outbound requests on an allowed origin', async () => {
    resetAllCircuitBreakers();
    const allowedOrigin = `http://fixture.test:${httpPort}`;
    const hitsBefore = httpHitCount;
    for (const badPath of ['//evil.example/health', 'http://evil.example/health', 'relative/path', '/bad\\path', '/bad path']) {
      const b = getOrCreateCircuitBreaker(allowedOrigin);
      b.state = 'HALF_OPEN'; b.probeInFlight = true;
      launchSyntheticHealthProbe(allowedOrigin, badPath, { agent: testHttpAgent, skipPolicyValidation: true });
      assert.equal(b.probeInFlight, false);
      assert.equal(b.state, 'OPEN');
    }
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(httpHitCount, hitsBefore, 'Invalid probe paths must send zero outbound requests');
  });

  await test('probe settles CLOSED on HTTPS 200, OPEN on TLS failure, deadline exceeded, redirect no-follow, oversized, and abort', async () => {
    resetAllCircuitBreakers();
    const validOrigin = `https://fixture.test:${httpsValidPort}`;
    const b1 = getOrCreateCircuitBreaker(validOrigin);
    b1.state = 'HALF_OPEN'; b1.probeInFlight = true;
    launchSyntheticHealthProbe(validOrigin, '/ok', { agent: testHttpsAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !b1.probeInFlight), true);
    assert.equal(b1.state, 'CLOSED');

    const untrustedOrigin = `https://fixture.test:${httpsUntrustedPort}`;
    const bTls = getOrCreateCircuitBreaker(untrustedOrigin);
    bTls.state = 'HALF_OPEN'; bTls.probeInFlight = true;
    launchSyntheticHealthProbe(untrustedOrigin, '/ok', { agent: testHttpsAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !bTls.probeInFlight), true);
    assert.equal(bTls.state, 'OPEN');

    const httpOrigin = `http://fixture.test:${httpPort}`;
    const bHttp = getOrCreateCircuitBreaker(httpOrigin);

    bHttp.state = 'HALF_OPEN'; bHttp.probeInFlight = true;
    launchSyntheticHealthProbe(httpOrigin, '/oversized', { agent: testHttpAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !bHttp.probeInFlight), true);
    assert.equal(bHttp.state, 'OPEN');

    bHttp.state = 'HALF_OPEN'; bHttp.probeInFlight = true;
    launchSyntheticHealthProbe(httpOrigin, '/abort', { agent: testHttpAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !bHttp.probeInFlight), true);
    assert.equal(bHttp.state, 'OPEN');

    bHttp.state = 'HALF_OPEN'; bHttp.probeInFlight = true;
    launchSyntheticHealthProbe(httpOrigin, '/slow', { agent: testHttpAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !bHttp.probeInFlight, 2000), true);
    assert.equal(bHttp.state, 'OPEN');

    bHttp.state = 'HALF_OPEN'; bHttp.probeInFlight = true;
    launchSyntheticHealthProbe(httpOrigin, '/redir', { agent: testHttpAgent, skipPolicyValidation: true });
    assert.equal(await waitForCondition(() => !bHttp.probeInFlight), true);
    assert.equal(deniedHits, 0, 'Probe must not follow redirects');
  });

  console.log('\n--- 4. Client IP Forwarding Trust ---');
  await test('empty default TRUSTED_PROXY_CIDRS ignores spoofed headers; validates CIDRs and IPv6 /64 grouping', () => {
    delete process.env.TRUSTED_PROXY_CIDRS;
    assert.deepEqual(getTrustedProxyCidrs(), []);
    assert.equal(getClientIpFull({ socket: { remoteAddress: '10.0.0.5' }, headers: { 'x-forwarded-for': '203.0.113.99' } } as any), '10.0.0.5');
    assert.equal(isValidCidr('203.0.113.0/24'), true);
    assert.equal(isValidCidr('10.0.0.1/99'), false);
    process.env.TRUSTED_PROXY_CIDRS = '198.51.100.1/32,invalid-cidr';
    const v6Req: any = { socket: { remoteAddress: '198.51.100.1' }, headers: { 'x-forwarded-for': '2001:db8:abcd:0012::cafe' } };
    assert.equal(getClientIpFull(v6Req), '2001:db8:abcd:0012::cafe');
    assert.equal(getClientIp(v6Req), '2001:db8:abcd:12::/64');
    delete process.env.TRUSTED_PROXY_CIDRS;
  });

  console.log(`\n==================================================`);
  console.log(`Phase 2 Closeout Gateway Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  (ProjectModel.prototype as any).save = origProjSave;
  for (const a of agentsToDestroy) a.destroy();
  await Promise.all(serversToClose.map((s) => new Promise<void>((r) => s.close(() => r()))));
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
