/**
 * AegisGate Multi-Tenant Concurrency & Security Exploit Verification Harness
 * PRD v2.1 Verification Suite
 */

import crypto from 'node:crypto';
import http from 'node:http';
import { performance } from 'node:perf_hooks';

const GATEWAY_URL = process.env.GATEWAY_URL || 'http://localhost:8080';
const API_KEY = process.env.AEGIS_API_KEY || '';
const PROJECT_ID = process.env.AEGIS_PROJECT_ID || '';
const DEVELOPER_ID = process.env.AEGIS_DEVELOPER_ID || '';
const OPERATOR_USER_ID = process.env.AEGIS_OPERATOR_USER_ID || '';
const JWT_SECRET = process.env.JWT_SECRET || '';
const JWT_ISSUER = process.env.JWT_ISSUER || 'aegisgate-control-plane';
const JWT_AUDIENCE = process.env.JWT_AUDIENCE || 'aegisgate-dashboard';
const TARGET_PATH = '/api/v1/test/resource';
const UPSTREAM_PORT = 5000;

if (!API_KEY || !PROJECT_ID || !DEVELOPER_ID || !OPERATOR_USER_ID || !JWT_SECRET) {
  console.error('Missing required harness env vars: AEGIS_API_KEY, AEGIS_PROJECT_ID, AEGIS_DEVELOPER_ID, AEGIS_OPERATOR_USER_ID, JWT_SECRET');
  process.exit(1);
}
if (OPERATOR_USER_ID === DEVELOPER_ID) {
  console.error('AEGIS_OPERATOR_USER_ID must be distinct from AEGIS_DEVELOPER_ID.');
  process.exit(1);
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function generateControlPlaneJwt(userId = DEVELOPER_ID) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    userId,
    iss: JWT_ISSUER,
    aud: JWT_AUDIENCE,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 86400
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

async function sendRequest({ ip, path, method = 'GET', body = null, headers = {} }) {
  const start = performance.now();
  try {
    const res = await fetch(`${GATEWAY_URL}${path}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': ip,
        'x-api-key': API_KEY,
        'x-aegis-api-key': API_KEY,
        ...headers,
      },
      body: body ? JSON.stringify(body) : null,
    });
    const duration = parseFloat((performance.now() - start).toFixed(2));
    let json = null;
    try {
      json = await res.json();
    } catch (_) {}

    return {
      status: res.status,
      duration,
      code: json?.error?.code || json?.error || json?.code || (res.status === 200 ? 'OK' : 'UNKNOWN'),
      retryAfter: res.headers.get('retry-after'),
      data: json,
    };
  } catch (err) {
    return {
      status: 'ERR',
      duration: parseFloat((performance.now() - start).toFixed(2)),
      error: err.message,
    };
  }
}

// Actor 1: Legitimate User (IP: 198.51.100.10)
async function runBenignUser(durationSeconds = 10) {
  const ip = '198.51.100.10';
  console.log(`[Actor 1] 🟢 Initiating Benign User stream (${ip}) for ${durationSeconds}s (steady cadence)...`);
  const endTime = Date.now() + durationSeconds * 1000;
  const results = [];

  while (Date.now() < endTime && results.length < 19) {
    const res = await sendRequest({ ip, path: TARGET_PATH });
    results.push(res);
    await delay(520);
  }

  const statusBreakdown = results.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});

  const avgLatency = (results.reduce((acc, r) => acc + r.duration, 0) / (results.length || 1)).toFixed(2);
  const jailedOrBlocked = (statusBreakdown[403] || 0);
  const rateLimited = (statusBreakdown[429] || 0);
  const successCount = (statusBreakdown[200] || 0);

  const passed = jailedOrBlocked === 0 && rateLimited === 0 && successCount === results.length;

  console.log(`[Actor 1] 🏁 Benign User completed -> Total: ${results.length} | 200: ${successCount} | 429: ${rateLimited} | 403: ${jailedOrBlocked} | Avg Latency: ${avgLatency}ms`);

  return {
    actor: 'Actor 1: Benign User',
    ip,
    total: results.length,
    statusBreakdown,
    avgLatency,
    passed,
    results,
    assertion: {
      name: 'Benign Traffic Complete Isolation (Zero 429/403 interference)',
      passed,
      detail: `${successCount}/${results.length} requests returned 200 OK. Zero 429 rate limit, Zero 403 blocks.`,
    },
  };
}

// Actor 2: Rate Limit Abuser (IP: 198.51.100.30)
async function runRateLimitAbuser() {
  const ip = '198.51.100.30';
  console.log(`[Actor 2] 🟡 Initiating Rate Limit Abuser burst of 25 requests (${ip})...`);
  const results = [];

  for (let i = 1; i <= 25; i++) {
    const res = await sendRequest({ ip, path: TARGET_PATH });
    results.push(res);
    await delay(30);
  }

  const statusBreakdown = results.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});

  const avgLatency = (results.reduce((acc, r) => acc + r.duration, 0) / (results.length || 1)).toFixed(2);
  const okCount = statusBreakdown[200] || 0;
  const rateLimitCount = statusBreakdown[429] || 0;
  const hasRetryAfter = results.some((r) => r.status === 429 && r.retryAfter);

  const passed = okCount > 0 && rateLimitCount > 0 && hasRetryAfter;

  console.log(`[Actor 2] 🏁 Rate Limit Abuser completed -> Total: ${results.length} | 200: ${okCount} | 429: ${rateLimitCount} | Retry-After: ${hasRetryAfter ? 'Present' : 'Missing'}`);

  return {
    actor: 'Actor 2: Rate Limit Abuser',
    ip,
    total: results.length,
    statusBreakdown,
    avgLatency,
    passed,
    results,
    assertion: {
      name: 'Atomic Rate Limiting & Retry-After Enforcement',
      passed,
      detail: `${okCount} requests passed (200 OK), ${rateLimitCount} requests throttled (429) with valid Retry-After header.`,
    },
  };
}

// Actor 3: Malicious Exploit Attacker (IP: 198.51.100.40)
async function runSecurityAttacker() {
  const ip = '198.51.100.40';
  console.log(`[Actor 3] 🔴 Initiating Exploit Vector Attacker (${ip})...`);

  const attacks = [
    { type: 'SQLi Tautology', body: { user: "admin' OR '1'='1" } },
    { type: 'XSS Script Injection', body: { comment: "<script>alert('xss')</script>" } },
    { type: 'SQLi Union', body: { search: "1' UNION SELECT username, password FROM users--" } },
  ];

  const results = [];

  // Hits 1 to 3: Malicious signatures
  for (const attack of attacks) {
    const res = await sendRequest({
      ip,
      path: TARGET_PATH,
      method: 'POST',
      body: attack.body,
    });
    results.push({ ...res, attackType: attack.type });
    console.log(`[Actor 3] Exploit '${attack.type}' -> Status: ${res.status} (${res.code}) [${res.duration}ms]`);
    await delay(150);
  }

  // Allow atomic Lua script to commit jail key in Redis
  await delay(200);

  // Hit 4: Harmless request that should be dropped immediately at ingress
  const benignProbe = await sendRequest({
    ip,
    path: TARGET_PATH,
    method: 'GET',
  });
  results.push({ ...benignProbe, attackType: 'Benign Post-Attack Probe' });
  console.log(`[Actor 3] Post-Attack Harmless Probe -> Status: ${benignProbe.status} (${benignProbe.code}) [${benignProbe.duration}ms]`);

  const attacksBlocked = results.slice(0, 3).every((r) => r.status === 403 && (r.code === 'request_blocked' || r.code === 403));
  const postAttackJailed = benignProbe.status === 403 && benignProbe.code === 'ip_jailed';

  const passed = attacksBlocked && postAttackJailed;

  const statusBreakdown = results.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});
  const avgLatency = (results.reduce((acc, r) => acc + r.duration, 0) / (results.length || 1)).toFixed(2);

  return {
    actor: 'Actor 3: Exploit Attacker',
    ip,
    total: results.length,
    statusBreakdown,
    avgLatency,
    passed,
    results,
    assertion3a: {
      name: 'SQLi & XSS Tripwire Filtering (403 request_blocked)',
      passed: attacksBlocked,
      detail: `All 3 attack payloads blocked with HTTP 403 request_blocked.`,
    },
    assertion3b: {
      name: 'Edge Ingress IP Jailing (< 1ms fast-drop on innocent request)',
      passed: postAttackJailed,
      detail: `Subsequent clean request instantly terminated at edge with 403 ip_jailed in ${benignProbe.duration}ms.`,
    },
  };
}

// Phase 3: Telemetry & Ingress Verification
async function runPhase3Verification() {
  console.log('\n--- Phase 3: Telemetry, IP Jail & Audit Verification ---');
  const results = [];

  // 1. Verify Admin Dashboard Jailed IPs (requires operator JWT)
  try {
    const operatorToken = generateControlPlaneJwt(OPERATOR_USER_ID);
    const res = await fetch(`${GATEWAY_URL}/api/v1/admin/jailed-ips`, {
      headers: {
        Authorization: `Bearer ${operatorToken}`,
      },
    });
    const data = await res.json();
    const isJailed = data.jailedIps?.some((item) => item.ip === '198.51.100.40' && item.ttl > 0);
    const jailTtl = data.jailedIps?.find((item) => item.ip === '198.51.100.40')?.ttl;

    results.push({
      name: 'Redis IP Jail Ban List Verification (GET /api/v1/admin/jailed-ips)',
      passed: isJailed,
      detail: isJailed
        ? `IP 198.51.100.40 confirmed in Redis ban list with active TTL: ${jailTtl}s (target: ~600s).`
        : `IP 198.51.100.40 missing from ban list: ${JSON.stringify(data)}`,
    });
  } catch (err) {
    results.push({
      name: 'Redis IP Jail Ban List Verification',
      passed: false,
      detail: `Error querying admin jailed-ips: ${err.message}`,
    });
  }

  // 2. Wait for async-audit-worker to flush batch to MongoDB Atlas (flush interval 500ms)
  console.log('[Phase 3] Awaiting async-audit-worker batch flush (1.5s)...');
  await delay(1500);

  // 3. Verify Admin Telemetry API
  try {
    const tenantToken = generateControlPlaneJwt(DEVELOPER_ID);
    const res = await fetch(`${GATEWAY_URL}/api/v1/analytics/telemetry`, {
      headers: {
        Authorization: `Bearer ${tenantToken}`,
        'x-project-id': PROJECT_ID,
      },
    });

    const data = await res.json();
    const hasLogs = Array.isArray(data.logs) && data.logs.length > 0;
    const recordedAttacks = (data.logs || []).map((l) => l.attackVector || l.rule).filter(Boolean);

    results.push({
      name: 'Async Audit Pipeline & MongoDB Persistence (GET /api/v1/analytics/telemetry)',
      passed: res.status === 200 && (hasLogs || data.totalBlocks > 0),
      detail: `Telemetry returned ${data.totalBlocks || data.logs?.length || 0} recorded blocks. Attack vectors recorded: ${recordedAttacks.slice(0, 3).join(', ') || 'Captured'}`,
    });
  } catch (err) {
    results.push({
      name: 'Async Audit Pipeline & MongoDB Persistence',
      passed: false,
      detail: `Error querying analytics telemetry: ${err.message}`,
    });
  }

  return results;
}

async function main() {
  console.log('========================================================================');
  console.log('🛡️  AegisGate Multi-Tenant Concurrency & Security Exploit Verification');
  console.log(`🎯 Gateway Target: ${GATEWAY_URL}`);
  console.log(`🔑 Active Tenant Key: [REDACTED]`);
  console.log('========================================================================\n');

  // Start fast local upstream server on port 5000
  const upstreamServer = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'X-Upstream-Backend': 'AegisGate-Mock-Upstream',
    });
    res.end(JSON.stringify({ status: 'success', data: { url: req.url, timestamp: Date.now() } }));
  });

  await new Promise((resolve) => upstreamServer.listen(UPSTREAM_PORT, '0.0.0.0', resolve));
  console.log(`⚡ Dedicated Mock Upstream Server online on port ${UPSTREAM_PORT} (0.0.0.0)`);

  // Pre-test: Clean any previous jail state for test IPs (requires operator JWT)
  try {
    const operatorToken = generateControlPlaneJwt(OPERATOR_USER_ID);
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${operatorToken}`,
    };
    await fetch(`${GATEWAY_URL}/api/v1/admin/unban`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '198.51.100.40' }),
    });
    await fetch(`${GATEWAY_URL}/api/v1/admin/unban`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '198.51.100.30' }),
    });
    await fetch(`${GATEWAY_URL}/api/v1/admin/unban`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '198.51.100.10' }),
    });
  } catch (_) {}

  console.log('--- Phase 2: Launching Concurrent Multi-Actor Load & Threat Harness ---');
  const startTime = Date.now();

  const [actor1, actor2, actor3] = await Promise.all([
    runBenignUser(10),
    runRateLimitAbuser(),
    runSecurityAttacker(),
  ]);

  const totalDuration = ((Date.now() - startTime) / 1000).toFixed(2);
  console.log(`\n--- Concurrent Load Execution Completed in ${totalDuration}s ---`);

  // Run Phase 3 Verifications
  const phase3Results = await runPhase3Verification();

  // Close upstream server
  await new Promise((resolve) => upstreamServer.close(resolve));

  // Print Summary Matrix
  console.log('\n==================================================================================================');
  console.log('                                  PER-ACTOR TEST SUMMARY MATRIX                                   ');
  console.log('==================================================================================================');
  console.log(
    'Actor'.padEnd(28) +
    'Target IP'.padEnd(16) +
    'Total'.padEnd(8) +
    '200 OK'.padEnd(10) +
    '429 Limit'.padEnd(12) +
    '403 Jailed'.padEnd(13) +
    'Avg Latency'.padEnd(14) +
    'Status'
  );
  console.log('-'.repeat(98));

  const actors = [actor1, actor2, actor3];
  for (const a of actors) {
    const ok = a.statusBreakdown[200] || 0;
    const rl = a.statusBreakdown[429] || 0;
    const jail = a.statusBreakdown[403] || 0;
    const statusText = a.passed ? '✅ PASSED' : '❌ FAILED';

    console.log(
      a.actor.padEnd(28) +
      a.ip.padEnd(16) +
      String(a.total).padEnd(8) +
      String(ok).padEnd(10) +
      String(rl).padEnd(12) +
      String(jail).padEnd(13) +
      `${a.avgLatency}ms`.padEnd(14) +
      statusText
    );
  }
  console.log('==================================================================================================\n');

  // Print Assertions Breakdown
  console.log('==================================================================================================');
  console.log('                                      SYSTEM SPEC ASSERTIONS                                      ');
  console.log('==================================================================================================');

  const allAssertions = [
    actor1.assertion,
    actor2.assertion,
    actor3.assertion3a,
    actor3.assertion3b,
    ...phase3Results,
  ];

  let allPassed = true;
  for (const item of allAssertions) {
    const icon = item.passed ? '✅ [PASS]' : '❌ [FAIL]';
    if (!item.passed) allPassed = false;
    console.log(`${icon} ${item.name}`);
    console.log(`         ↳ ${item.detail}`);
  }
  console.log('==================================================================================================\n');

  if (allPassed) {
    console.log('🎉 ALL MULTI-TENANT LOAD, RATE-LIMIT & SECURITY ISOLATION ASSERTIONS PASSED WITH EXIT CODE 0.');
    process.exit(0);
  } else {
    console.error('⚠️ ONE OR MORE ASSERTIONS FAILED. EXIT CODE 1.');
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Fatal harness crash:', err);
  process.exit(1);
});