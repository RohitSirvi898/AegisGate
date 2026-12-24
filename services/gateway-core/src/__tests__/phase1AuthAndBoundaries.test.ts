import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

// Set a strong synthetic secret strictly for this isolated test run (never a production secret).
const TEST_SECRET = `test_synthetic_${crypto.randomBytes(24).toString('hex')}`;
const TEST_ISSUER = 'aegisgate-control-plane';
const TEST_AUDIENCE = 'aegisgate-dashboard';

process.env.JWT_SECRET = TEST_SECRET;
process.env.JWT_ISSUER = TEST_ISSUER;
process.env.JWT_AUDIENCE = TEST_AUDIENCE;

const { resetEnvCacheForTests, validateJwtSecret } = await import('../config/env.js');
const { signControlPlaneToken, verifyControlPlaneToken } = await import('../utils/jwt.js');
const { isAdminPath, isAnalyticsPath, isControlPlanePath, isTelemetryIngestPath, matchesRoutePrefix, sanitizeAuditPath } = await import('../utils/routes.js');
const { parsePositiveIntEnv, selectRatePolicy } = await import('../middleware/rateLimiter.js');
const { validateJailIpIdentity, unbanIpStrict } = await import('../middleware/ipJail.js');
const { UserModel } = await import('../models/User.js');
const { ProjectModel } = await import('../models/project.js');
const { DeadLetterModel } = await import('../models/deadLetter.js');
const { redisClient } = await import('../config/redis.js');
const { createApp } = await import('../index.js');

// Stub Redis operations in-memory so tests run isolated without external dependencies
const fakeRedisKeys = new Map<string, { value: string; ttl: number }>();
(redisClient as any).disconnect();
(redisClient as any).rateLimitIncr = async () => [1, 1, 60];
(redisClient as any).exists = async (key: string) => (fakeRedisKeys.has(key) ? 1 : 0);
(redisClient as any).keys = async (pattern: string) => {
  const prefix = pattern.replace(/\*$/, '');
  return [...fakeRedisKeys.keys()].filter((k) => k.startsWith(prefix));
};
(redisClient as any).ttl = async (key: string) => fakeRedisKeys.get(key)?.ttl ?? -2;
(redisClient as any).del = async (...keys: string[]) => {
  let removed = 0;
  for (const k of keys) {
    if (fakeRedisKeys.delete(k)) removed++;
  }
  return removed;
};
(redisClient as any).unbanJailAtomic = async (jailKey: string, abuseKey: string) => {
  const deleted = fakeRedisKeys.delete(jailKey) ? 1 : 0;
  if (deleted > 0) {
    fakeRedisKeys.delete(abuseKey);
  }
  return deleted;
};
(redisClient as any).scan = async (_cursor: string, _matchFlag: string, pattern: string) => {
  const prefix = pattern.replace(/\*$/, '');
  return ['0', [...fakeRedisKeys.keys()].filter((k) => k.startsWith(prefix))];
};
(redisClient as any).pipeline = () => {
  const ops: string[] = [];
  const pipe: any = {
    ttl: (key: string) => {
      ops.push(key);
      return pipe;
    },
    exec: async () => ops.map((k) => [null, fakeRedisKeys.get(k)?.ttl ?? -2])
  };
  return pipe;
};

// In-memory fixture stores for MongoDB models
interface FakeUser {
  _id: mongoose.Types.ObjectId;
  email: string;
  password: string;
  role?: 'tenant' | 'operator';
  save?: () => Promise<FakeUser>;
}
interface FakeProject {
  _id: mongoose.Types.ObjectId;
  developerId: mongoose.Types.ObjectId;
  projectName: string;
  apiKey: string;
}
interface FakeDlq {
  _id: mongoose.Types.ObjectId;
  projectId: string;
  clientIp: string;
  endpoint: string;
  method: string;
  timestamp: Date;
  rawBody: string;
  errorReason: string;
  retryCount: number;
}

const tenantAId = new mongoose.Types.ObjectId();
const tenantBId = new mongoose.Types.ObjectId();
const operatorId = new mongoose.Types.ObjectId();
const projectAId = new mongoose.Types.ObjectId();
const projectBId = new mongoose.Types.ObjectId();
const dlqAId = new mongoose.Types.ObjectId();
const dlqBId = new mongoose.Types.ObjectId();

const fakeUsers: FakeUser[] = [
  { _id: tenantAId, email: 'tenant-a@example.test', password: bcrypt.hashSync('Password!A123', 4), role: 'tenant' },
  { _id: tenantBId, email: 'tenant-b@example.test', password: bcrypt.hashSync('Password!B123', 4) /* legacy user missing role => tenant */ },
  { _id: operatorId, email: 'operator@example.test', password: bcrypt.hashSync('Password!Op123', 4), role: 'operator' }
];
const fakeProjects: FakeProject[] = [
  { _id: projectAId, developerId: tenantAId, projectName: 'Tenant A App', apiKey: 'ag_test_a' },
  { _id: projectBId, developerId: tenantBId, projectName: 'Tenant B App', apiKey: 'ag_test_b' }
];
let fakeDlq: FakeDlq[] = [];

const resetDlqFixtures = () => {
  fakeDlq = [
    {
      _id: dlqAId,
      projectId: projectAId.toString(),
      clientIp: '198.51.100.10',
      endpoint: '/a/orders',
      method: 'POST',
      timestamp: new Date(),
      rawBody: '{"a":1}',
      errorReason: 'Test failure A',
      retryCount: 3
    },
    {
      _id: dlqBId,
      projectId: projectBId.toString(),
      clientIp: '198.51.100.20',
      endpoint: '/b/invoices',
      method: 'POST',
      timestamp: new Date(),
      rawBody: '{"b":2}',
      errorReason: 'Test failure B',
      retryCount: 3
    }
  ];
};
resetDlqFixtures();

// Patch Mongoose model methods for isolated in-process tests
const makeLeanQuery = <T>(val: T) => {
  const query: any = {
    select: () => query,
    sort: () => query,
    limit: () => query,
    maxTimeMS: () => query,
    lean: async () => val,
    then: (resolve: (v: T) => unknown, reject?: (e: unknown) => unknown) => Promise.resolve(val).then(resolve, reject)
  };
  return query;
};

(UserModel as any).findById = (id: string) => {
  const user = fakeUsers.find((u) => u._id.toString() === String(id)) || null;
  return makeLeanQuery(user);
};
(UserModel as any).findOne = (filter: { email?: string }) => {
  const user = fakeUsers.find((u) => u.email === filter.email) || null;
  return makeLeanQuery(user);
};
const origUserSave = (UserModel.prototype as any).save;
(UserModel.prototype as any).save = async function (this: any) {
  const created: FakeUser = {
    _id: this._id,
    email: this.email,
    password: this.password,
    role: this.role
  };
  fakeUsers.push(created);
  return created;
};

(ProjectModel as any).findOne = (filter: { _id?: any; developerId?: any }) => {
  const match =
    fakeProjects.find(
      (p) =>
        p._id.toString() === String(filter._id) &&
        p.developerId.toString() === String(filter.developerId)
    ) || null;
  return makeLeanQuery(match);
};

(DeadLetterModel as any).find = (filter: { projectId?: string }) => {
  const list = fakeDlq.filter((d) => d.projectId === String(filter.projectId));
  return makeLeanQuery(list);
};
(DeadLetterModel as any).findOne = (filter: { _id?: any; projectId?: string }) => {
  const match =
    fakeDlq.find(
      (d) =>
        d._id.toString() === String(filter._id) &&
        d.projectId === String(filter.projectId)
    ) || null;
  return makeLeanQuery(match);
};
(DeadLetterModel as any).findOneAndDelete = async (filter: { _id?: any; projectId?: string }) => {
  const idx = fakeDlq.findIndex(
    (d) =>
      d._id.toString() === String(filter._id) &&
      d.projectId === String(filter.projectId)
  );
  if (idx === -1) return null;
  const [removed] = fakeDlq.splice(idx, 1);
  return removed;
};

// Track DLQ publish calls via model/delete spies (retry only executes after findOne succeeds)
let dlqLookupCalls = 0;
let dlqDeleteCalls = 0;
const origFindOne = (DeadLetterModel as any).findOne;
(DeadLetterModel as any).findOne = (filter: { _id?: any; projectId?: string }) => {
  dlqLookupCalls++;
  return origFindOne(filter);
};
const origFindOneAndDelete = (DeadLetterModel as any).findOneAndDelete;
(DeadLetterModel as any).findOneAndDelete = async (filter: { _id?: any; projectId?: string }) => {
  dlqDeleteCalls++;
  return origFindOneAndDelete(filter);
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

async function main() {
  console.log('Running Phase 1 Auth, RBAC, DLQ Isolation & Route Boundary Tests...\n');

  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    console.log('--- 1. Configuration & JWT Validation ---');
    await test('rejects missing, short, and known default JWT secrets', () => {
      assert.throws(() => validateJwtSecret(undefined), /missing or empty/i);
      assert.throws(() => validateJwtSecret(''), /missing or empty/i);
      assert.throws(() => validateJwtSecret('short-secret'), /at least 32/i);
      assert.throws(() => validateJwtSecret('aegis_fallback_jwt_secret_key_123'), /default/i);
      assert.throws(() => validateJwtSecret('aegisgate_fallback_deep_signing_secret_key'), /default/i);
      assert.equal(validateJwtSecret(TEST_SECRET), TEST_SECRET);
      resetEnvCacheForTests();
    });

    await test('validates HS256, issuer, audience, expiry, and userId claim', () => {
      const valid = signControlPlaneToken(tenantAId.toString());
      const claims = verifyControlPlaneToken(valid);
      assert.equal(claims.userId, tenantAId.toString());

      const wrongIssuer = jwt.sign({ userId: tenantAId.toString() }, TEST_SECRET, {
        algorithm: 'HS256',
        issuer: 'wrong-issuer',
        audience: TEST_AUDIENCE,
        expiresIn: '1h'
      });
      assert.throws(() => verifyControlPlaneToken(wrongIssuer));

      const wrongAudience = jwt.sign({ userId: tenantAId.toString() }, TEST_SECRET, {
        algorithm: 'HS256',
        issuer: TEST_ISSUER,
        audience: 'wrong-aud',
        expiresIn: '1h'
      });
      assert.throws(() => verifyControlPlaneToken(wrongAudience));

      const noExp = jwt.sign({ userId: tenantAId.toString() }, TEST_SECRET, {
        algorithm: 'HS256',
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE
      });
      assert.throws(() => verifyControlPlaneToken(noExp));

      const badUserId = jwt.sign({ userId: 'not-an-object-id' }, TEST_SECRET, {
        algorithm: 'HS256',
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        expiresIn: '1h'
      });
      assert.throws(() => verifyControlPlaneToken(badUserId));

      const expired = jwt.sign({ userId: tenantAId.toString() }, TEST_SECRET, {
        algorithm: 'HS256',
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        expiresIn: '-10s'
      });
      assert.throws(() => verifyControlPlaneToken(expired));

      const wrongAlg = jwt.sign({ userId: tenantAId.toString() }, TEST_SECRET, {
        algorithm: 'HS512',
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        expiresIn: '1h'
      });
      assert.throws(() => verifyControlPlaneToken(wrongAlg));

      const oldDefault = jwt.sign({ userId: tenantAId.toString() }, 'aegis_fallback_jwt_secret_key_123', {
        algorithm: 'HS256',
        issuer: TEST_ISSUER,
        audience: TEST_AUDIENCE,
        expiresIn: '1h'
      });
      assert.throws(() => verifyControlPlaneToken(oldDefault));
    });

    await test('startup fails fast in isolated child process (fresh compile, no .env, bounded timeout)', async () => {
      const { execFileSync } = await import('node:child_process');
      const __filename = fileURLToPath(import.meta.url);
      const serviceRoot = path.resolve(path.dirname(__filename), '../..');
      const isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-startup-test-'));
      const tscBin = path.join(serviceRoot, 'node_modules', 'typescript', 'bin', 'tsc');
      // Compile fresh from src into dist so startup test never runs stale code,
      // while executing child process with isolated empty cwd (no .env loaded).
      execFileSync(process.execPath, [tscBin, '--project', path.join(serviceRoot, 'tsconfig.json')], {
        cwd: serviceRoot,
        stdio: 'pipe',
        timeout: 30_000
      });
      const freshEntryPath = path.join(serviceRoot, 'dist', 'index.js');

      const runChild = (secretValue: string | undefined) =>
        new Promise<{ code: number | null; stderr: string; timedOut: boolean }>((resolve) => {
          const env: Record<string, string> = {
            PATH: process.env.PATH || '',
            NODE_ENV: 'test',
            PORT: '0'
          };
          if (secretValue !== undefined) env.JWT_SECRET = secretValue;
          const child = spawn(process.execPath, [freshEntryPath], {
            cwd: isolatedCwd,
            env
          });
          let stderr = '';
          let timedOut = false;
          const timer = setTimeout(() => {
            timedOut = true;
            child.kill('SIGKILL');
          }, 15_000);
          child.stderr.on('data', (d) => { stderr += d.toString(); });
          child.on('close', (code) => {
            clearTimeout(timer);
            resolve({ code, stderr, timedOut });
          });
        });

      try {
        const missingRes = await runChild(undefined);
        assert.equal(missingRes.timedOut, false);
        assert.notEqual(missingRes.code, 0);
        assert.match(missingRes.stderr, /JWT_SECRET/i);

        const defaultRes = await runChild('aegis_fallback_jwt_secret_key_123');
        assert.equal(defaultRes.timedOut, false);
        assert.notEqual(defaultRes.code, 0);
        assert.match(defaultRes.stderr, /insecure default/i);
        assert.equal(defaultRes.stderr.includes('aegis_fallback_jwt_secret_key_123'), false);
      } finally {
        fs.rmSync(isolatedCwd, { recursive: true, force: true });
      }
    });

    console.log('\n--- 2. Admin RBAC Matrix & Jail IP Validation ---');
    const tenantToken = signControlPlaneToken(tenantAId.toString());
    const legacyTenantToken = signControlPlaneToken(tenantBId.toString());
    const operatorToken = signControlPlaneToken(operatorId.toString());
    const ghostUserToken = signControlPlaneToken(new mongoose.Types.ObjectId().toString());

    const adminEndpoints: Array<{ method: string; path: string; body?: object }> = [
      { method: 'GET', path: '/api/v1/admin/jailed-ips' },
      { method: 'GET', path: '/api/v1/admin/jail' },
      { method: 'POST', path: '/api/v1/admin/unban', body: { ip: '198.51.100.40' } },
      { method: 'DELETE', path: '/api/v1/admin/jail/198.51.100.40' },
      { method: 'GET', path: '/api/v1/admin/circuit-breakers' }
    ];

    for (const ep of adminEndpoints) {
      await test(`anonymous ${ep.method} ${ep.path} -> 401`, async () => {
        const res = await fetch(`${baseUrl}${ep.path}`, {
          method: ep.method,
          headers: ep.body ? { 'Content-Type': 'application/json' } : {},
          body: ep.body ? JSON.stringify(ep.body) : null
        });
        assert.equal(res.status, 401);
      });

      await test(`tenant ${ep.method} ${ep.path} -> 403 (ignores spoofed header)`, async () => {
        const res = await fetch(`${baseUrl}${ep.path}`, {
          method: ep.method,
          headers: {
            Authorization: `Bearer ${tenantToken}`,
            'x-user-role': 'operator',
            ...(ep.body ? { 'Content-Type': 'application/json' } : {})
          },
          body: ep.body ? JSON.stringify(ep.body) : null
        });
        assert.equal(res.status, 403);
      });
    }

    await test('unknown DB user gets 401 on admin endpoint', async () => {
      const res = await fetch(`${baseUrl}/api/v1/admin/jailed-ips`, {
        headers: { Authorization: `Bearer ${ghostUserToken}` }
      });
      assert.equal(res.status, 401);
    });

    await test('operator can list jailed IPs, unban normalized IPv4 and IPv6 /64, and gets 400/404 properly', async () => {
      fakeRedisKeys.set('jail:198.51.100.40', { value: 'banned', ttl: 500 });
      fakeRedisKeys.set('jail:2001:db8:abcd:12::/64', { value: 'banned', ttl: 400 });

      const listRes = await fetch(`${baseUrl}/api/v1/admin/jailed-ips`, {
        headers: { Authorization: `Bearer ${operatorToken}` }
      });
      assert.equal(listRes.status, 200);
      const listJson = (await listRes.json()) as any;
      assert.equal(listJson.jailedIps.length, 2);

      const badIpRes = await fetch(`${baseUrl}/api/v1/admin/unban`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: 'not-an-ip!!' })
      });
      assert.equal(badIpRes.status, 400);

      const notFoundRes = await fetch(`${baseUrl}/api/v1/admin/unban`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '203.0.113.99' })
      });
      assert.equal(notFoundRes.status, 404);

      const unbanV4 = await fetch(`${baseUrl}/api/v1/admin/unban`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '198.51.100.40' })
      });
      assert.equal(unbanV4.status, 200);
      assert.equal(fakeRedisKeys.has('jail:198.51.100.40'), false);

      const unbanV6 = await fetch(`${baseUrl}/api/v1/admin/unban`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${operatorToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '2001:db8:abcd:0012:0000:0000:0000:0001' })
      });
      assert.equal(unbanV6.status, 200);
      assert.equal(fakeRedisKeys.has('jail:2001:db8:abcd:12::/64'), false);

      const cbRes = await fetch(`${baseUrl}/api/v1/admin/circuit-breakers`, {
        headers: { Authorization: `Bearer ${operatorToken}` }
      });
      assert.equal(cbRes.status, 200);
    });

    await test('unbanIpStrict returns false when only abuse:* key exists (no active jail key)', async () => {
      fakeRedisKeys.clear();
      fakeRedisKeys.set('abuse:198.51.100.77', { value: '2', ttl: 45 });
      const result = await unbanIpStrict('198.51.100.77');
      assert.equal(result, false);
      assert.equal(fakeRedisKeys.has('abuse:198.51.100.77'), true);
    });

    await test('DB outage on auth user lookup returns 503', async () => {
      const origFindById = (UserModel as any).findById;
      (UserModel as any).findById = () => ({
        select: () => ({
          lean: async () => { throw new Error('Simulated DB outage'); }
        })
      });
      try {
        const res = await fetch(`${baseUrl}/api/v1/admin/jail`, {
          headers: { Authorization: `Bearer ${operatorToken}` }
        });
        assert.equal(res.status, 503);
      } finally {
        (UserModel as any).findById = origFindById;
      }
    });

    await test('role downgrade in DB takes effect immediately without trusting JWT claim', async () => {
      const opUser = fakeUsers.find((u) => u._id.equals(operatorId))!;
      const prevRole = opUser.role ?? 'operator';
      opUser.role = 'tenant';
      try {
        const res = await fetch(`${baseUrl}/api/v1/admin/jail`, {
          headers: { Authorization: `Bearer ${operatorToken}` }
        });
        assert.equal(res.status, 403);
      } finally {
        opUser.role = prevRole;
      }
    });

    await test('validateJailIpIdentity validates IPv4, IPv6, and /64 strictly', () => {
      assert.deepEqual(validateJailIpIdentity('198.51.100.1'), { valid: true, normalized: '198.51.100.1' });
      assert.deepEqual(validateJailIpIdentity('2001:db8:abcd:0012::/64'), { valid: true, normalized: '2001:db8:abcd:12::/64' });
      assert.equal(validateJailIpIdentity('198.51.100.1/64').valid, false);
      assert.equal(validateJailIpIdentity('2001:db8::/48').valid, false);
      assert.equal(validateJailIpIdentity('jail:*').valid, false);
    });

    console.log('\n--- 3. Auth Registration/Login Role Policy ---');
    await test('public register ignores caller-supplied role=operator and returns minimal user without password', async () => {
      const res = await fetch(`${baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'new-tenant@example.test', password: 'StrongPassword!1', role: 'operator' })
      });
      assert.equal(res.status, 201);
      const data = (await res.json()) as any;
      assert.equal(data.user.role, 'tenant');
      assert.equal('password' in data.user, false);
    });

    await test('legacy user without role defaults to tenant on login and cannot access operator routes', async () => {
      const res = await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'tenant-b@example.test', password: 'Password!B123' })
      });
      assert.equal(res.status, 200);
      const data = (await res.json()) as any;
      assert.equal(data.user.role, 'tenant');
      assert.equal('password' in data.user, false);

      const adminAttempt = await fetch(`${baseUrl}/api/v1/admin/jail`, {
        headers: { Authorization: `Bearer ${legacyTenantToken}` }
      });
      assert.equal(adminAttempt.status, 403);
    });

    console.log('\n--- 4. Two-Tenant DLQ Object Authorization ---');
    await test('tenant A cannot retry or purge tenant B DLQ item; B item stays unchanged', async () => {
      resetDlqFixtures();
      dlqLookupCalls = 0;
      dlqDeleteCalls = 0;

      const crossRetry = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqBId}/retry`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectAId.toString()
        }
      });
      assert.equal(crossRetry.status, 404);
      assert.equal(dlqDeleteCalls, 0);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqBId)), true);

      const crossDelete = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqBId}`, {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectAId.toString()
        }
      });
      assert.equal(crossDelete.status, 404);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqBId)), true);

      const missingProject = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqAId}/retry`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tenantToken}` }
      });
      assert.equal(missingProject.status, 403);

      const unownedProject = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqBId}/retry`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectBId.toString()
        }
      });
      assert.equal(unownedProject.status, 403);
    });

    await test('tenant A can list and purge own DLQ; retry returns 503 without deleting or publishing', async () => {
      resetDlqFixtures();
      dlqLookupCalls = 0;
      dlqDeleteCalls = 0;

      const listRes = await fetch(`${baseUrl}/api/v1/analytics/dlq`, {
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectAId.toString()
        }
      });
      assert.equal(listRes.status, 200);
      const list = (await listRes.json()) as any[];
      assert.equal(list.length, 1);
      assert.equal(list[0].projectId, projectAId.toString());

      // Phase 1.1 (R02): retry must fail safely (503) and retain the document
      const retryRes = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqAId}/retry`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectAId.toString()
        }
      });
      assert.equal(retryRes.status, 503);
      const retryJson = (await retryRes.json()) as any;
      assert.equal(retryJson.error, 'retry_unavailable');
      assert.equal(dlqDeleteCalls, 0);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqAId)), true);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqBId)), true);

      // Purge still works atomically scoped to owner project
      const purgeRes = await fetch(`${baseUrl}/api/v1/analytics/dlq/${dlqAId}`, {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${tenantToken}`,
          'X-Project-Id': projectAId.toString()
        }
      });
      assert.equal(purgeRes.status, 200);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqAId)), false);
      assert.equal(fakeDlq.some((d) => d._id.equals(dlqBId)), true);
    });

    console.log('\n--- 5. Control-Plane Namespace Boundaries ---');
    await test('route prefix helper matches case/trailing-slash and rejects suffix lookalikes', () => {
      assert.equal(matchesRoutePrefix('/api/v1/admin', '/api/v1/admin'), true);
      assert.equal(matchesRoutePrefix('/API/V1/Admin/jail/', '/api/v1/admin'), true);
      assert.equal(matchesRoutePrefix('/api/v1/admin-evil', '/api/v1/admin'), false);
      assert.equal(isAdminPath('/api/v1/admin-evil'), false);
      assert.equal(isAnalyticsPath('/api/v1/analytics2'), false);
      assert.equal(isControlPlanePath('/api/v1/admin-proxy-bypass'), false);
      assert.equal(isTelemetryIngestPath('/API/V1/ANALYTICS/TELEMETRY/'), true);
      assert.equal(sanitizeAuditPath('/api/v1/admin/jail?token=secret123'), '/api/v1/admin/jail');
    });

    await test('rate policy assigns consistent buckets for equivalent variants and validates env ints', () => {
      assert.deepEqual(
        selectRatePolicy({ method: 'POST', path: '/api/v1/analytics/telemetry', originalUrl: '/api/v1/analytics/telemetry' }),
        selectRatePolicy({ method: 'POST', path: '/API/V1/Analytics/Telemetry/', originalUrl: '/API/V1/Analytics/Telemetry/' })
      );
      assert.equal(selectRatePolicy({ method: 'POST', path: '/api/v1/auth/login', originalUrl: '/api/v1/auth/login' }).failClosedOnRedisError, true);
      assert.equal(selectRatePolicy({ method: 'POST', path: '/api/v1/analytics/telemetry', originalUrl: '/api/v1/analytics/telemetry' }).failClosedOnRedisError, true);
      assert.equal(selectRatePolicy({ method: 'GET', path: '/api/v1/orders', originalUrl: '/api/v1/orders' }).bucket, 'data');

      const prev = process.env.CONTROL_AUTH_RATE_LIMIT;
      process.env.CONTROL_AUTH_RATE_LIMIT = '0';
      assert.throws(() => parsePositiveIntEnv('CONTROL_AUTH_RATE_LIMIT', 30));
      process.env.CONTROL_AUTH_RATE_LIMIT = 'abc';
      assert.throws(() => parsePositiveIntEnv('CONTROL_AUTH_RATE_LIMIT', 30));
      if (prev === undefined) delete process.env.CONTROL_AUTH_RATE_LIMIT;
      else process.env.CONTROL_AUTH_RATE_LIMIT = prev;
    });

    await test('Redis outage fails closed (503) on auth and telemetry ingest', async () => {
      const origRateLimitIncr = (redisClient as any).rateLimitIncr;
      (redisClient as any).rateLimitIncr = async () => {
        throw new Error('Simulated Redis outage');
      };
      try {
        const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'a@b.test', password: 'x' })
        });
        assert.equal(loginRes.status, 503);

        const ingestRes = await fetch(`${baseUrl}/API/V1/ANALYTICS/TELEMETRY/`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({})
        });
        assert.equal(ingestRes.status, 503);
      } finally {
        (redisClient as any).rateLimitIncr = origRateLimitIncr;
      }
    });

    await test('unmatched reserved control routes never fall through to proxy', async () => {
      // Unauthenticated /api/v1/admin/* fails closed at central adminRouter auth (401)
      const anonAdminRes = await fetch(`${baseUrl}/api/v1/admin/nonexistent`);
      assert.equal(anonAdminRes.status, 401);

      // Authenticated operator hitting unmatched /api/v1/admin/* gets local 404
      const opAdminRes = await fetch(`${baseUrl}/api/v1/admin/nonexistent`, {
        headers: { Authorization: `Bearer ${operatorToken}` }
      });
      assert.equal(opAdminRes.status, 404);
      const opAdminJson = (await opAdminRes.json()) as any;
      assert.equal(opAdminJson.error, 'not_found');

      for (const path of ['/api/v1/analytics/nonexistent', '/api/v1/auth/nonexistent', '/api/v1/projects/foo/bar']) {
        const res = await fetch(`${baseUrl}${path}`);
        assert.equal(res.status, 404, `expected 404 for ${path}`);
        const json = (await res.json()) as any;
        assert.equal(json.error, 'not_found');
      }
    });

    await test('legacy /api/v1/users allows tenant; /api/v1/payments denies tenant and returns local stub for operator', async () => {
      const usersRes = await fetch(`${baseUrl}/api/v1/users`, {
        headers: { Authorization: `Bearer ${tenantToken}` }
      });
      assert.equal(usersRes.status, 200);

      const payTenantRes = await fetch(`${baseUrl}/api/v1/payments`, {
        headers: { Authorization: `Bearer ${tenantToken}` }
      });
      assert.equal(payTenantRes.status, 403);

      const payOpRes = await fetch(`${baseUrl}/api/v1/payments`, {
        headers: { Authorization: `Bearer ${operatorToken}` }
      });
      assert.equal(payOpRes.status, 200);
      const payJson = (await payOpRes.json()) as any;
      assert.equal(payJson.demo, true);
    });
  } finally {
    (UserModel.prototype as any).save = origUserSave;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  console.log(`\n==================================================`);
  console.log(`Phase 1 Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
