import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

// Isolate cwd & dependency env BEFORE importing any app modules.
const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p3-unit-'));
process.chdir(isolatedDir);

process.env.JWT_SECRET = `phase3_synthetic_${crypto.randomBytes(24).toString('hex')}`;
process.env.JWT_ISSUER = 'aegisgate-control-plane';
process.env.JWT_AUDIENCE = 'aegisgate-dashboard';
process.env.CORS_ALLOWED_ORIGINS = 'https://admin.example.test,http://localhost:5173';
process.env.REDIS_HOST = '127.0.0.1';
process.env.REDIS_PORT = '1';
process.env.PREAUTH_DATA_RATE_LIMIT = '10';
process.env.DATA_PLANE_RATE_LIMIT = '3';
process.env.CONTROL_AUTH_RATE_LIMIT = '20';
delete process.env.REDIS_URL;
delete process.env.MONGO_URI;
delete process.env.RABBITMQ_URL;

const mongoose = (await import('mongoose')).default;
const {
  API_KEY_REGEX,
  NegativeKeyCache,
  extractSingleApiKey,
  formatMaskedKeyId,
  generateApiKey,
  hashApiKey,
  isValidApiKeyFormat,
  negativeKeyCache
} = await import('../utils/apiKeys.js');
const {
  MAX_INGRESS_BODY_BYTES,
  getActiveBodyReaderCount,
  getRetainedBodyBytes,
  parseBodyReadTimeoutMs
} = await import('../middleware/ingressBody.js');
const { sanitizePayload } = await import('../utils/piiScrubber.js');
const {
  clearPendingMessagesForTest,
  getPendingMessagesForTest,
  publishThreatLog
} = await import('../config/queue.js');
const { isSafeRequestId } = await import('../utils/errors.js');
const { isAmbiguousPath, isReservedNamespacePath } = await import('../utils/routes.js');
const {
  clearLocalFallbackCountersForTest,
  getLocalFallbackSizeForTest,
  incrementLocalFallback
} = await import('../middleware/rateLimiter.js');
const {
  createSsrfSafeHttpAgent,
  createSsrfSafeHttpsAgent,
  createSsrfSafeLookup,
  validateTargetUrl
} = await import('../utils/ssrf.js');
const { ProjectModel } = await import('../models/project.js');
const { UserModel } = await import('../models/User.js');
const { redisClient } = await import('../config/redis.js');
const { createApp } = await import('../index.js');

(redisClient as any).disconnect();
const rateCounts = new Map<string, number>();
let simulateRedisDown = false;
let simulateJailed = false;
(redisClient as any).rateLimitIncr = async (key: string, expiry: number, maxLimit: number) => {
  if (simulateRedisDown) throw new Error('Redis down (simulated)');
  const next = (rateCounts.get(key) ?? 0) + 1;
  rateCounts.set(key, next);
  return [next <= maxLimit ? 1 : 0, next, Math.max(1, Math.min(expiry, 42))];
};
(redisClient as any).exists = async () => {
  if (simulateRedisDown) throw new Error('Redis down (simulated)');
  return simulateJailed ? 1 : 0;
};
(redisClient as any).eval = async () => [1, 0];
(redisClient as any).unbanJailAtomic = async () => 0;
(redisClient as any).scan = async () => ['0', []];

const ownerId = new mongoose.Types.ObjectId();
const keyObj = generateApiKey();
const legacyKey = `ag_live_${'a'.repeat(48)}`;
const legacyHash = hashApiKey(legacyKey);
let echoPort = 0;

const fakeProjects: any[] = [];
(ProjectModel as any).findOne = (filter: any) => {
  const match = filter.apiKeyHash
    ? fakeProjects.find(
        (p) => p.apiKeyHash === filter.apiKeyHash && (!filter.apiKeyStatus || p.apiKeyStatus === filter.apiKeyStatus)
      ) || null
    : null;
  const q: any = {
    select: () => q,
    maxTimeMS: () => q,
    lean: async () => match,
    then: (res: any, rej: any) => Promise.resolve(match).then(res, rej)
  };
  return q;
};
(UserModel as any).findOne = () => {
  const q: any = {
    select: () => q,
    lean: async () => null,
    then: (res: any, rej: any) => Promise.resolve(null).then(res, rej)
  };
  return q;
};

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

const servers: Array<http.Server | https.Server> = [];
const agents: Array<http.Agent | https.Agent> = [];

function generateFixtureTls(dir: string) {
  const openssl = (args: string[]) =>
    execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000 });
  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '1', '-subj', '/CN=AegisP3TestCA']);
  const key = path.join(dir, 'leaf.key');
  const csr = path.join(dir, 'leaf.csr');
  const crt = path.join(dir, 'leaf.crt');
  const ext = path.join(dir, 'leaf.ext');
  fs.writeFileSync(ext, 'subjectAltName=DNS:fixture.test\nbasicConstraints=CA:FALSE\n');
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', csr, '-subj', '/CN=fixture.test']);
  openssl(['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', crt, '-days', '1', '-extfile', ext]);
  return { ca: fs.readFileSync(caCert), key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
}

try {
  console.log('Running Phase 3 Ingress, API-Key & Rate-Limit Unit/Socket Tests...\n');

  let lastEchoBuffer = Buffer.alloc(0);
  let lastEchoUrl = '';
  let lastEchoContentType = '';
  const echoServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      lastEchoBuffer = Buffer.concat(chunks);
      lastEchoUrl = req.url || '';
      lastEchoContentType = req.headers['content-type'] || '';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ bytes: lastEchoBuffer.length, sha256: crypto.createHash('sha256').update(lastEchoBuffer).digest('hex') }));
    });
  });
  await new Promise<void>((r) => echoServer.listen(0, '127.0.0.1', r));
  servers.push(echoServer);
  echoPort = (echoServer.address() as { port: number }).port;

  fakeProjects.push({
    _id: new mongoose.Types.ObjectId(),
    projectName: 'Echo Tenant',
    developerId: ownerId,
    apiKeyHash: keyObj.keyHash,
    apiKeyPrefix: keyObj.keyPrefix,
    apiKeyLast4: keyObj.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://fixture.test:${echoPort}`,
    dryRun: false,
    enableLLMAudit: false,
    slackWebhookUrl: '',
    discordWebhookUrl: ''
  });
  fakeProjects.push({
    _id: new mongoose.Types.ObjectId(),
    projectName: 'Legacy Tenant',
    developerId: ownerId,
    apiKeyHash: legacyHash,
    apiKeyPrefix: 'ag_live_aaaa',
    apiKeyLast4: 'aaaa',
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `http://fixture.test:${echoPort}`,
    dryRun: false,
    enableLLMAudit: false,
    slackWebhookUrl: '',
    discordWebhookUrl: ''
  });

  const certs = generateFixtureTls(isolatedDir);
  let lastHttpsEchoBuffer = Buffer.alloc(0);
  const httpsEchoServer = https.createServer({ key: certs.key, cert: certs.cert }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      lastHttpsEchoBuffer = Buffer.concat(chunks);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ bytes: lastHttpsEchoBuffer.length }));
    });
  });
  await new Promise<void>((r) => httpsEchoServer.listen(0, '127.0.0.1', r));
  servers.push(httpsEchoServer);
  const httpsEchoPort = (httpsEchoServer.address() as { port: number }).port;

  const httpsKeyObj = generateApiKey();
  fakeProjects.push({
    _id: new mongoose.Types.ObjectId(),
    projectName: 'HTTPS Echo Tenant',
    developerId: ownerId,
    apiKeyHash: httpsKeyObj.keyHash,
    apiKeyPrefix: httpsKeyObj.keyPrefix,
    apiKeyLast4: httpsKeyObj.keyLast4,
    apiKeyStatus: 'active',
    apiKeyVersion: 1,
    targetUrl: `https://fixture.test:${httpsEchoPort}`,
    dryRun: false,
    enableLLMAudit: false,
    slackWebhookUrl: '',
    discordWebhookUrl: ''
  });

  const testLookup = createSsrfSafeLookup({
    resolver: async () => [{ address: '127.0.0.1', family: 4 }],
    isAllowedAddress: (addr, host) => addr === '127.0.0.1' && host === 'fixture.test'
  });
  const testHttpAgent = createSsrfSafeHttpAgent({
    lookup: testLookup,
    keepAlive: true,
    maxSockets: 1 // R24: restricted socket pool to exercise queued & reused outbound sockets
  });
  const testHttpsAgent = createSsrfSafeHttpsAgent({
    ca: certs.ca,
    lookup: testLookup,
    rejectUnauthorized: true,
    keepAlive: true,
    maxSockets: 1
  });
  agents.push(testHttpAgent, testHttpsAgent);

  const app = createApp({
    testHttpAgent,
    testHttpsAgent,
    testValidateTarget: (rawUrl) => {
      const p = new URL(rawUrl);
      if (p.hostname === 'fixture.test' && (Number(p.port) === echoPort || Number(p.port) === httpsEchoPort)) {
        return { valid: true, canonicalUrl: p.toString(), protocol: p.protocol, hostname: p.hostname, port: Number(p.port) };
      }
      return validateTargetUrl(rawUrl);
    }
  });
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  await test('API-key generation, legacy 48-hex acceptance, masking, strict single-header extraction, and digest-only negative cache', () => {
    const k = generateApiKey();
    assert.ok(API_KEY_REGEX.test(k.rawKey));
    assert.equal(k.rawKey.length, 72); // ag_live_ (8) + 64 hex
    assert.equal(isValidApiKeyFormat(legacyKey), true);
    assert.equal(isValidApiKeyFormat(`ag_live_${'A'.repeat(64)}`), false);
    assert.equal(isValidApiKeyFormat(`ag_live_${'a'.repeat(32)}`), false);
    assert.equal(formatMaskedKeyId(k.keyPrefix, k.keyLast4).includes(k.rawKey), false);

    assert.equal(extractSingleApiKey({ rawHeaders: ['X-Aegis-Api-Key', k.rawKey], headers: {} }).ok, true);
    assert.equal(extractSingleApiKey({ rawHeaders: ['X-Api-Key', legacyKey], headers: {} }).ok, true);
    assert.equal(extractSingleApiKey({ rawHeaders: ['X-Aegis-Api-Key', k.rawKey, 'X-Api-Key', k.rawKey], headers: {} }).ok, false);
    assert.equal(extractSingleApiKey({ rawHeaders: ['X-Aegis-Api-Key', k.rawKey, 'x-aegis-api-key', k.rawKey], headers: {} }).ok, false);

    const nc = new NegativeKeyCache(2, 5000);
    nc.add('d1');
    nc.add('d2');
    nc.add('d3');
    assert.equal(nc.size(), 2);
    assert.equal(nc.has('d1'), false);
    assert.equal(nc.has('d3'), true);
  });

  await test('reserved namespaces and ambiguous paths are enforced', () => {
    assert.equal(isReservedNamespacePath('/api/v1/users/profile'), true);
    assert.equal(isReservedNamespacePath('/api/v1/payments/checkout'), true);
    assert.equal(isAmbiguousPath('/api/v1/admin/../users'), true);
    assert.equal(isAmbiguousPath('/api/v1/admin%2fusers'), true);
    assert.equal(isAmbiguousPath('/api/v1/normal/path'), false);
    assert.equal(isSafeRequestId('req_123-abc.ok'), true);
    assert.equal(isSafeRequestId('bad\r\nid'), false);
    assert.equal(isSafeRequestId('a'.repeat(129)), false);
  });

  await test('CORS exact allowlist applies to control-plane routes and stays separate from data plane', async () => {
    const allowed = await fetch(`${baseUrl}/api/v1/users`, {
      headers: { Origin: 'https://admin.example.test' }
    });
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://admin.example.test');
    assert.equal(allowed.headers.get('access-control-allow-credentials'), 'true');

    const denied = await fetch(`${baseUrl}/api/v1/users`, {
      headers: { Origin: 'https://evil.example.test' }
    });
    assert.equal(denied.headers.get('access-control-allow-origin'), null);

    // Data-plane proxy does NOT receive the dashboard's credentialed CORS allowlist.
    const dataRes = await fetch(`${baseUrl}/data-cors-check`, {
      headers: { Origin: 'https://admin.example.test', 'x-aegis-api-key': keyObj.rawKey }
    });
    assert.equal(dataRes.headers.get('access-control-allow-credentials'), null);
  });

  await test('X-Request-Id sanitization replaces invalid or oversized IDs', async () => {
    const okRes = await fetch(`${baseUrl}/api/v1/users`, {
      headers: { 'X-Request-Id': 'trace-ok_1.2' }
    });
    assert.equal(okRes.headers.get('x-request-id'), 'trace-ok_1.2');

    const badRes = await fetch(`${baseUrl}/api/v1/users`, {
      headers: { 'X-Request-Id': 'x'.repeat(200) }
    });
    const echoed = badRes.headers.get('x-request-id') || '';
    assert.notEqual(echoed, 'x'.repeat(200));
    assert.ok(isSafeRequestId(echoed));
  });

  await test('ingress body bounds: exact 102400 bytes allowed, 102401 bytes rejected 413, non-identity Content-Encoding rejected 415', async () => {
    rateCounts.clear();
    const exactPayload = Buffer.alloc(MAX_INGRESS_BODY_BYTES, 0x41);
    const okRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/octet-stream' },
      body: exactPayload
    });
    assert.equal(okRes.status, 200);
    assert.equal(lastEchoBuffer.length, MAX_INGRESS_BODY_BYTES);
    assert.equal(lastEchoContentType, 'application/octet-stream');

    const overPayload = Buffer.alloc(MAX_INGRESS_BODY_BYTES + 1, 0x42);
    const overRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/octet-stream' },
      body: overPayload
    });
    assert.equal(overRes.status, 413);

    const gzipRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
      body: Buffer.from([0x1f, 0x8b, 0x08, 0x00])
    });
    assert.equal(gzipRes.status, 415);
  });

  await test('raw HTTP socket: conflicting Content-Length + Transfer-Encoding returns 400 and control-plane JSON primitive returns 400', async () => {
    rateCounts.clear();
    const status = await new Promise<number>((resolve, reject) => {
      const sock = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/smuggle',
        method: 'POST',
        headers: { 'Content-Length': '4', 'Transfer-Encoding': 'chunked' }
      }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode || 0)); });
      sock.on('error', reject);
      sock.write('0\r\n\r\n');
      sock.end();
    });
    assert.equal(status, 400);

    const primRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '"just-a-string"'
    });
    assert.equal(primRes.status, 400);
  });

  await test('tripwire scans path/query/body independently and allows bare double-dash', async () => {
    rateCounts.clear();
    const okDash = await fetch(`${baseUrl}/items?note=foo--bar`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'abc--123' })
    });
    assert.equal(okDash.status, 200);
    assert.ok(lastEchoUrl.includes('foo--bar'));

    // Benign body must NOT mask a malicious query string
    const blockedQuery = await fetch(`${baseUrl}/items?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: true })
    });
    assert.equal(blockedQuery.status, 403);
  });

  await test('auth validation enforces password min length (12) and max UTF-8 byte length (72)', async () => {
    rateCounts.clear();
    const shortReg = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'new@example.test', password: 'short' })
    });
    assert.equal(shortReg.status, 400);

    // 25 3-byte UTF-8 characters = 75 bytes (> 72 byte bcrypt cap)
    const multibyte75 = '€'.repeat(25);
    assert.equal(Buffer.byteLength(multibyte75, 'utf8'), 75);
    const overByteReg = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'new2@example.test', password: multibyte75 })
    });
    assert.equal(overByteReg.status, 400);

    const overByteLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'new2@example.test', password: multibyte75 })
    });
    assert.equal(overByteLogin.status, 400);
  });

  await test('dual-tier rate limiting returns dynamic Retry-After and degrades to bounded local fallback on Redis outage', async () => {
    rateCounts.clear();
    clearLocalFallbackCountersForTest();
    negativeKeyCache.clear();

    // Tenant+IP limit is 3 in this test.
    const statuses: number[] = [];
    let retryAfter = '';
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${baseUrl}/ping`, { headers: { 'x-aegis-api-key': keyObj.rawKey } });
      statuses.push(r.status);
      if (r.status === 429) retryAfter = r.headers.get('retry-after') || '';
    }
    assert.deepEqual(statuses, [200, 200, 200, 429]);
    const raNum = Number(retryAfter);
    assert.ok(raNum >= 1 && raNum <= 42, `expected Retry-After in [1,42], got ${retryAfter}`);

    // Redis outage: data plane uses bounded local fallback with degraded header, auth stays 503.
    simulateRedisDown = true;
    const degradedRes = await fetch(`${baseUrl}/ping`, { headers: { 'x-aegis-api-key': legacyKey } });
    assert.equal(degradedRes.status, 200);
    assert.equal(degradedRes.headers.get('x-aegis-limiter-degraded'), 'true');
    assert.equal(degradedRes.headers.get('x-aegis-jail-degraded'), 'true');

    const authDown = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'x@example.test', password: 'password12345' })
    });
    assert.equal(authDown.status, 503);
    simulateRedisDown = false;
  });

  await test('R17: bounded local fallback retains active counters, rejects new keys at capacity, and prunes only expired entries', () => {
    clearLocalFallbackCountersForTest();
    const now = 1_000_000;
    const windowEnd = now + 60_000;

    // Fill capacity of 2
    assert.equal(incrementLocalFallback('k1', 2, now, windowEnd, 2).allowed, true);
    assert.equal(incrementLocalFallback('k2', 2, now, windowEnd, 2).allowed, true);
    assert.equal(getLocalFallbackSizeForTest(), 2);

    // Existing counter continues tracking and enforcing its own limit (not evicted!)
    assert.equal(incrementLocalFallback('k1', 2, now + 100, windowEnd, 2).allowed, true);
    assert.equal(incrementLocalFallback('k1', 2, now + 200, windowEnd, 2).allowed, false);

    // New identity is rejected when all slots are active
    const rejectedNew = incrementLocalFallback('k3', 2, now + 300, windowEnd, 2);
    assert.equal(rejectedNew.allowed, false);
    assert.equal(rejectedNew.capacityExceeded, true);
    assert.equal(getLocalFallbackSizeForTest(), 2);

    // After expiration, expired entries are pruned and new identity is admitted
    const afterExpiry = incrementLocalFallback('k3', 2, windowEnd + 1, windowEnd + 60_001, 2);
    assert.equal(afterExpiry.allowed, true);
    assert.equal(afterExpiry.capacityExceeded, false);
    assert.equal(getLocalFallbackSizeForTest(), 1);
    clearLocalFallbackCountersForTest();
  });

  await test('R18: IP jail enforced on POST telemetry ingest; invalid telemetry rejected with 400; admin recovery stays exempt', async () => {
    rateCounts.clear();
    simulateJailed = true;
    try {
      const jailedTelemetry = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
        method: 'POST',
        headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ endpoint: '/x', method: 'POST' })
      });
      assert.equal(jailedTelemetry.status, 403);

      // Admin route remains reachable by IP jail (returns 401 for unauthenticated, NOT 403 ip_jailed)
      const adminUnauth = await fetch(`${baseUrl}/api/v1/admin/jail`);
      assert.equal(adminUnauth.status, 401);
    } finally {
      simulateJailed = false;
    }

    // Invalid telemetry payloads rejected before queue publication
    const badMethod = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ method: 'INVALID METHOD 123!' })
    });
    assert.equal(badMethod.status, 400);

    const badEndpoint = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint: 'x'.repeat(600) })
    });
    assert.equal(badEndpoint.status, 400);

    const badArray = await fetch(`${baseUrl}/api/v1/analytics/telemetry`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: JSON.stringify(['not', 'an', 'object'])
    });
    assert.equal(badArray.status, 400);
  });

  await test('R19: chunked, UTF-8 multibyte, JSON whitespace, form, multipart, binary, and abort cleanup preserve exact bytes', async () => {
    rateCounts.clear();

    // JSON whitespace preservation
    const spacedJson = '{  "a" :  1 ,  "emoji" : "🛡️"  }';
    const jsonRes = await fetch(`${baseUrl}/ws-json`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/json' },
      body: spacedJson
    });
    assert.equal(jsonRes.status, 200);
    assert.equal(lastEchoBuffer.toString('utf8'), spacedJson);

    // Chunked transfer (no Content-Length header)
    const chunkedBody = 'chunk-one-🛡️-chunk-two';
    const chunkedStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/chunked',
        method: 'POST',
        headers: {
          'x-aegis-api-key': keyObj.rawKey,
          'Content-Type': 'text/plain; charset=utf-8',
          'Transfer-Encoding': 'chunked'
        }
      }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode || 0)); });
      req.on('error', reject);
      req.write('chunk-one-');
      req.write('🛡️-');
      req.end('chunk-two');
    });
    assert.equal(chunkedStatus, 200);
    assert.equal(lastEchoBuffer.toString('utf8'), chunkedBody);

    // Form-urlencoded
    const formPayload = 'a=1&b=hello+world';
    const formRes = await fetch(`${baseUrl}/form`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formPayload
    });
    assert.equal(formRes.status, 200);
    assert.equal(lastEchoBuffer.toString('utf8'), formPayload);

    // Multipart binary (clear rateCounts since DATA_PLANE_RATE_LIMIT=3 in this test suite)
    rateCounts.clear();
    const mpBoundary = '----AegisTestBoundary';
    const mpPayload = `--${mpBoundary}\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\nRAWDATA\r\n--${mpBoundary}--\r\n`;
    const mpRes = await fetch(`${baseUrl}/mp`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': `multipart/form-data; boundary=${mpBoundary}` },
      body: mpPayload
    });
    assert.equal(mpRes.status, 200);
    assert.equal(lastEchoBuffer.toString('utf8'), mpPayload);

    // Reader & retained buffer accounting returns to 0 after completion
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(getActiveBodyReaderCount(), 0);
    assert.equal(getRetainedBodyBytes(), 0);
  });

  await test('R24: queued maxSockets=1 concurrent payloads, chunked >100KiB, slow-body timeout, client abort, and control-plane array rejection', async () => {
    rateCounts.clear();
    assert.throws(() => parseBodyReadTimeoutMs('0'));
    assert.throws(() => parseBodyReadTimeoutMs('abc'));
    assert.throws(() => parseBodyReadTimeoutMs('999999'));
    assert.equal(parseBodyReadTimeoutMs('250'), 250);

    // Control-plane JSON endpoint rejects JSON array
    const arrRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ email: 'a@b.test' }])
    });
    assert.equal(arrRes.status, 400);

    // Concurrent requests through restricted maxSockets=1 pool preserve distinct exact bodies
    const bodies = ['payload-one-alpha', 'payload-two-beta', 'payload-three-gamma'];
    const concurrentResults = await Promise.all(
      bodies.map(async (b, idx) => {
        const res = await fetch(`${baseUrl}/conc-${idx}`, {
          method: 'POST',
          headers: { 'x-aegis-api-key': keyObj.rawKey, 'Content-Type': 'text/plain' },
          body: b
        });
        assert.equal(res.status, 200);
        const json = (await res.json()) as { bytes: number; sha256: string };
        return {
          bytes: json.bytes,
          sha256: json.sha256,
          expectedSha: crypto.createHash('sha256').update(Buffer.from(b, 'utf8')).digest('hex')
        };
      })
    );
    for (const r of concurrentResults) {
      assert.equal(r.sha256, r.expectedSha);
    }

    // Chunked payload exceeding 100 KiB rejected with ACTUAL HTTP 413 (no socket error masking!)
    rateCounts.clear();
    const prevEcho = lastEchoUrl;
    const overChunkStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/over-chunked',
        method: 'POST',
        headers: {
          'x-aegis-api-key': keyObj.rawKey,
          'Content-Type': 'application/octet-stream',
          'Transfer-Encoding': 'chunked'
        }
      }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode || 0)); });
      req.on('error', reject);
      req.write(Buffer.alloc(MAX_INGRESS_BODY_BYTES + 64, 0x58));
      req.end();
    });
    assert.equal(overChunkStatus, 413);
    assert.equal(lastEchoUrl, prevEcho);

    // Explicit premature client disconnection leaves zero upstream hits & zero leaked counters
    rateCounts.clear();
    await new Promise<void>((resolve) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/client-abort',
        method: 'POST',
        headers: {
          'x-aegis-api-key': keyObj.rawKey,
          'Content-Type': 'text/plain',
          'Content-Length': '500'
        }
      });
      req.on('error', () => { /* expected ECONNRESET after client destroy */ });
      req.write('partial-before-disconnect');
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 30);
    });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(lastEchoUrl, prevEcho);
    assert.equal(getActiveBodyReaderCount(), 0);
    assert.equal(getRetainedBodyBytes(), 0);

    // HTTPS body forwarding preserves exact request body bytes
    rateCounts.clear();
    const httpsPayload = '{  "tls": "exact-body", "utf8": "🛡️"  }';
    const httpsRes = await fetch(`${baseUrl}/https-echo`, {
      method: 'POST',
      headers: { 'x-aegis-api-key': httpsKeyObj.rawKey, 'Content-Type': 'application/json' },
      body: httpsPayload
    });
    assert.equal(httpsRes.status, 200);
    assert.equal(lastHttpsEchoBuffer.toString('utf8'), httpsPayload);

    // Slow-body timeout releases counters and never reaches upstream
    rateCounts.clear();
    process.env.BODY_READ_TIMEOUT_MS = '150';
    try {
      const slowStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port,
          path: '/slow-body',
          method: 'POST',
          headers: {
            'x-aegis-api-key': keyObj.rawKey,
            'Content-Type': 'text/plain',
            'Content-Length': '100'
          }
        }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode || 0)); });
        req.on('error', reject);
        req.write('partial');
      });
      assert.equal(slowStatus, 400);
      assert.equal(lastEchoUrl, prevEcho);
    } finally {
      delete process.env.BODY_READ_TIMEOUT_MS;
    }

    await new Promise((r) => setTimeout(r, 40));
    assert.equal(getActiveBodyReaderCount(), 0);
    assert.equal(getRetainedBodyBytes(), 0);
  });

  await test('R26: telemetry redacts AegisGate API keys & key fields (including property names & adjacent chars) and never buffers unsanitized payloads on error', async () => {
    const newKey = `ag_live_${'a'.repeat(48)}${'1234567890abcdef'}`;
    const oldKey = `ag_live_${'b'.repeat(32)}${'fedcba0987654321'}`;

    const scrubbed = sanitizePayload({
      apiKey: newKey,
      api_key: oldKey,
      [`prefix_${newKey}_suffix`]: 'user-key-name-test',
      headers: {
        'x-api-key': newKey,
        'x-aegis-api-key': oldKey
      },
      nested: JSON.stringify({ [`k_${oldKey}`]: `val_${newKey}_end`, path: `/x?api_key=${oldKey}` }),
      plain: `xx${newKey}yy and zz${oldKey}ww`
    });
    const serialized = JSON.stringify(scrubbed);
    assert.equal(serialized.includes(newKey), false);
    assert.equal(serialized.includes(oldKey), false);
    assert.equal(serialized.includes('1234567890abcdef'), false, 'Trailing 16 hex chars of 64-hex key must be redacted');
    assert.equal(serialized.includes('fedcba0987654321'), false, 'Trailing 16 hex chars of 48-hex key must be redacted');
    assert.equal(scrubbed.plain, 'xx[REDACTED_API_KEY]yy and zz[REDACTED_API_KEY]ww');

    // Broker down -> buffers SANITIZED payload only
    clearPendingMessagesForTest();
    await publishThreatLog({ rawBody: `secret ${newKey}`, apiKey: oldKey });
    assert.equal(getPendingMessagesForTest().length, 1);
    const bufferedJson = JSON.stringify(getPendingMessagesForTest());
    assert.equal(bufferedJson.includes(newKey), false);
    assert.equal(bufferedJson.includes(oldKey), false);

    // Unserializable/throwing cyclic object -> dropped rather than buffering unsanitized
    clearPendingMessagesForTest();
    const cyclic: any = { secret: newKey };
    cyclic.self = cyclic;
    await publishThreatLog(cyclic);
    assert.equal(getPendingMessagesForTest().length, 0);
  });

  console.log(`\n==================================================`);
  console.log(`Phase 3 Unit/Socket Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  for (const a of agents) a.destroy();
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
