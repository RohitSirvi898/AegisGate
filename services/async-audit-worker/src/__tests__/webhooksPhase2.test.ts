import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

// Isolate cwd and dependency env BEFORE importing any app modules
const originalCwd = process.cwd();
const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-p2-wk-'));
process.chdir(isolatedDir);
delete process.env.REDIS_HOST;
delete process.env.REDIS_PORT;
delete process.env.REDIS_URL;
delete process.env.MONGO_URI;
delete process.env.RABBITMQ_URL;

function generateFixtureTls(dir: string) {
  const openssl = (args: string[]) =>
    execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000 });

  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '1', '-subj', '/CN=WorkerTestCA']);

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
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', untrustedKey, '-out', untrustedCert, '-days', '1', '-subj', '/CN=webhook.test', '-addext', 'subjectAltName=DNS:webhook.test']);

  return {
    ca: fs.readFileSync(caCert),
    validLeaf: makeLeaf('valid', 'webhook.test'),
    wrongHostLeaf: makeLeaf('wrong', 'wrong.test'),
    untrustedLeaf: { key: fs.readFileSync(untrustedKey), cert: fs.readFileSync(untrustedCert) }
  };
}

const {
  clearWebhookRateLimits,
  createSafeWebhookLookup,
  isNonPublicIp,
  sendWebhookAlerts,
  validateWebhookUrl
} = await import('../utils/webhooks.js');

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
const agents: https.Agent[] = [];

try {
  console.log('Running Phase 2 Final Closeout Worker Webhook Security Tests...\n');
  const certs = generateFixtureTls(isolatedDir);

  let proxyTrapHits = 0;
  const proxyTrap = http.createServer((_req, res) => { proxyTrapHits++; res.writeHead(200); res.end('trap'); });
  await new Promise<void>((r) => proxyTrap.listen(0, '127.0.0.1', r));
  servers.push(proxyTrap);
  const proxyPort = (proxyTrap.address() as { port: number }).port;
  process.env.HTTP_PROXY = `http://127.0.0.1:${proxyPort}`;
  process.env.HTTPS_PROXY = `http://127.0.0.1:${proxyPort}`;

  let validHits = 0;
  let redirectServerHits = 0;
  let redirectTargetHits = 0;
  let untrustedHits = 0;
  let mismatchHits = 0;

  const redirectTarget = http.createServer((_req, res) => { redirectTargetHits++; res.writeHead(200); res.end('nope'); });
  await new Promise<void>((r) => redirectTarget.listen(0, '127.0.0.1', r));
  servers.push(redirectTarget);
  const redirectTargetPort = (redirectTarget.address() as { port: number }).port;

  const validServer = https.createServer({ key: certs.validLeaf.key, cert: certs.validLeaf.cert }, (req, res) => {
    req.resume();
    req.on('end', () => {
      if (req.url?.includes('/redirect')) {
        redirectServerHits++;
        res.writeHead(302, { Location: `http://127.0.0.1:${redirectTargetPort}/leak` });
        res.end('redirect');
        return;
      }
      if (req.url?.includes('/oversized')) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('z'.repeat(128 * 1024));
        return;
      }
      validHits++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => validServer.listen(0, '127.0.0.1', r));
  servers.push(validServer);
  const validPort = (validServer.address() as { port: number }).port;

  const untrustedServer = https.createServer({ key: certs.untrustedLeaf.key, cert: certs.untrustedLeaf.cert }, (_req, res) => {
    untrustedHits++; res.writeHead(200); res.end('untrusted');
  });
  await new Promise<void>((r) => untrustedServer.listen(0, '127.0.0.1', r));
  servers.push(untrustedServer);
  const untrustedPort = (untrustedServer.address() as { port: number }).port;

  const mismatchServer = https.createServer({ key: certs.wrongHostLeaf.key, cert: certs.wrongHostLeaf.cert }, (_req, res) => {
    mismatchHits++; res.writeHead(200); res.end('mismatch');
  });
  await new Promise<void>((r) => mismatchServer.listen(0, '127.0.0.1', r));
  servers.push(mismatchServer);
  const mismatchPort = (mismatchServer.address() as { port: number }).port;

  const testAgent = new https.Agent({
    ca: certs.ca,
    rejectUnauthorized: true,
    lookup: createSafeWebhookLookup(
      async () => [{ address: '127.0.0.1', family: 4 }],
      (addr) => addr === '127.0.0.1'
    )
  });
  agents.push(testAgent);

  const mixedDnsAgent = new https.Agent({
    ca: certs.ca,
    rejectUnauthorized: true,
    lookup: createSafeWebhookLookup(async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 }
    ])
  });
  agents.push(mixedDnsAgent);

  await test('isNonPublicIp blocks IANA special-use, Azure VIP 168.63.129.16, mapped, transitional, and zone-id addresses', () => {
    for (const ip of [
      '127.0.0.1', '10.0.0.1', '168.63.129.16', '169.254.169.254', '172.16.0.1', '192.168.1.1',
      '100.64.0.1', '192.0.2.1', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1',
      'fc00::1', 'fe80::1', 'fe80::1%eth0', '2001:db8::1', '2002::1', '3fff::1'
    ]) {
      assert.equal(isNonPublicIp(ip), true, `Expected non-public: ${ip}`);
    }
    assert.equal(isNonPublicIp('93.184.216.34'), false);
    assert.equal(isNonPublicIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  });

  await test('validateWebhookUrl enforces exact Slack/Discord HTTPS contracts and redacts secrets', () => {
    const secret = 'SUPER_SECRET_TOKEN_XYZ';
    assert.equal(validateWebhookUrl('', 'slack').valid, true);
    assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T1/B1/tok_abc', 'slack').valid, true);
    assert.equal(validateWebhookUrl('https://discord.com/api/webhooks/123456/tok_xyz', 'discord').valid, true);
    for (const bad of [
      `http://hooks.slack.com/services/T1/B1/${secret}`,
      `https://hooks.slack.com:8443/services/T1/B1/${secret}`,
      `https://hooks.slack.com/services/T1/B1/${secret}?a=1`,
      `https://hooks.slack.com/services/T1/B1/${secret}#frag`,
      `https://user:pass@hooks.slack.com/services/T1/B1/${secret}`,
      `https://evil.com/services/T1/B1/${secret}`,
      `https://hooks.slack.com/services/T1/B1/%2f${secret}`
    ]) {
      const res = validateWebhookUrl(bad, 'slack');
      assert.equal(res.valid, false);
      if (!res.valid) assert.equal(res.reason.includes(secret), false);
    }
  });

  await test('sendWebhookAlerts enforces TLS (zero hits on untrusted/mismatch), no redirect follow, mixed DNS denial, oversized bound, proxy bypass, and log redaction', async () => {
    clearWebhookRateLimits();
    const secret = 'DO_NOT_LOG_WEBHOOK_TOKEN';
    const logged: string[] = [];
    const origWarn = console.warn;
    const origErr = console.error;
    console.warn = (...a: any[]) => logged.push(a.join(' '));
    console.error = (...a: any[]) => logged.push(a.join(' '));

    try {
      // 1. Valid HTTPS fixture
      await sendWebhookAlerts({
        projectId: 'wk_ok', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${validPort}/services/T1/B1/${secret}`
      }, { testHttpsAgent: testAgent, testSkipUrlValidation: true });
      assert.equal(validHits, 1);

      // 2. Untrusted cert rejected — server must receive 0 HTTP requests
      await sendWebhookAlerts({
        projectId: 'wk_untrusted', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${untrustedPort}/services/T1/B1/${secret}`
      }, { testHttpsAgent: testAgent, testSkipUrlValidation: true });
      assert.equal(untrustedHits, 0);

      // 3. Hostname mismatch rejected — server must receive 0 HTTP requests
      await sendWebhookAlerts({
        projectId: 'wk_mismatch', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${mismatchPort}/services/T1/B1/${secret}`
      }, { testHttpsAgent: testAgent, testSkipUrlValidation: true });
      assert.equal(mismatchHits, 0);

      // 4. Redirect fixture IS reached, redirect target is NOT reached
      await sendWebhookAlerts({
        projectId: 'wk_redir', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${validPort}/redirect/${secret}`
      }, { testHttpsAgent: testAgent, testSkipUrlValidation: true });
      assert.equal(redirectServerHits, 1);
      assert.equal(redirectTargetHits, 0);

      // 5. Mixed DNS denial through actual dispatch
      await sendWebhookAlerts({
        projectId: 'wk_mixed', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${validPort}/services/T1/B1/${secret}`
      }, { testHttpsAgent: mixedDnsAgent, testSkipUrlValidation: true });
      assert.equal(validHits, 1, 'Mixed DNS dispatch must not reach server');

      // 6. Oversized response (>64 KB) rejected cleanly without hanging
      await sendWebhookAlerts({
        projectId: 'wk_over', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
        slackWebhookUrl: `https://webhook.test:${validPort}/oversized/${secret}`
      }, { testHttpsAgent: testAgent, testSkipUrlValidation: true });

      assert.equal(proxyTrapHits, 0, 'HTTP_PROXY/HTTPS_PROXY must never divert webhook dispatch');
      assert.equal(logged.some((l) => l.includes(secret)), false, 'Secret token must never be logged');
      assert.equal(logged.some((l) => l.includes('tls_verification_failed')), true);
      assert.equal(logged.some((l) => l.includes('blocked_by_ssrf_policy')), true);
    } finally {
      console.warn = origWarn;
      console.error = origErr;
    }
  });

  await test('disabled or invalid destination makes zero outbound calls', async () => {
    clearWebhookRateLimits();
    const before = validHits;
    await sendWebhookAlerts({
      projectId: 'wk_invalid', clientIp: '198.51.100.5', path: '/a', method: 'POST', status: 403, rule: 'request_blocked',
      slackWebhookUrl: `http://127.0.0.1:${redirectTargetPort}/services/T/B/tok`,
      discordWebhookUrl: ''
    });
    assert.equal(validHits, before);
    assert.equal(redirectTargetHits, 0);
  });

  console.log(`\n==================================================`);
  console.log(`Worker Webhook Phase 2 Closeout Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exitCode = 1;
} finally {
  delete process.env.HTTP_PROXY;
  delete process.env.HTTPS_PROXY;
  for (const a of agents) a.destroy();
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
  try { process.chdir(originalCwd); } catch { /* ignore */ }
  try { fs.rmSync(isolatedDir, { recursive: true, force: true }); } catch { /* ignore */ }
}
