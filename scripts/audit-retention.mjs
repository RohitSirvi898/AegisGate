#!/usr/bin/env node
/**
 * Read-only operational data retention audit utility for AegisGate.
 *
 * Safety guarantees:
 *  - Strictly read-only: NEVER deletes, updates, expires, creates, or drops documents or indexes.
 *  - Connects ONLY to an explicitly supplied MONGO_URI with an explicit database name
 *    (never loads repository .env files).
 *  - Limitation: single-host mongodb:// and mongodb+srv:// URIs are supported via URL parsing;
 *    multi-host comma-separated replica-set seed lists are rejected by URL().
 *  - Uses bounded connection and query timeouts (maxTimeMS).
 *  - Sequential collection counts represent a point-in-time operational assessment,
 *    NOT a transactionally consistent database snapshot.
 *  - Never outputs document bodies, API keys, credentials, connection strings, or tenant IDs.
 *  - No --apply mode exists in Phase 7C.
 *
 * Usage:
 *   MONGO_URI="mongodb://host:port/db_name" node scripts/audit-retention.mjs [--threat-days=90] [--json]
 */

import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const DEFAULT_THREAT_RETENTION_DAYS = 90;
const QUERY_TIMEOUT_MS = 5_000;
const CONNECT_TIMEOUT_MS = 5_000;

function loadMongoose() {
  const require = createRequire(import.meta.url);
  try {
    return require('mongoose');
  } catch {
    const gatewayPkg = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      'services',
      'gateway-core',
      'package.json'
    );
    const gatewayRequire = createRequire(gatewayPkg);
    return gatewayRequire('mongoose');
  }
}

function parseThreatDays(argv) {
  for (const arg of argv) {
    if (arg.startsWith('--threat-days=')) {
      const raw = arg.slice('--threat-days='.length).trim();
      if (!/^\d+$/.test(raw)) {
        throw new Error('FATAL: --threat-days must be a positive integer.');
      }
      const val = Number(raw);
      if (!Number.isSafeInteger(val) || val < 1 || val > 3650) {
        throw new Error('FATAL: --threat-days must be between 1 and 3650.');
      }
      return val;
    }
  }
  return DEFAULT_THREAT_RETENTION_DAYS;
}

function validateExplicitMongoUri(mongoUri) {
  if (!mongoUri) {
    throw new Error('FATAL: Explicit MONGO_URI environment variable is required (repository .env is never loaded).');
  }
  let parsedUri;
  try {
    parsedUri = new URL(mongoUri);
  } catch {
    throw new Error('FATAL: MONGO_URI is not a valid URL.');
  }
  if (parsedUri.protocol !== 'mongodb:' && parsedUri.protocol !== 'mongodb+srv:') {
    throw new Error('FATAL: MONGO_URI must use mongodb: or mongodb+srv:.');
  }
  if (!parsedUri.hostname) {
    throw new Error('FATAL: MONGO_URI must specify a hostname.');
  }
  const dbName = parsedUri.pathname.replace(/^\/+/, '');
  if (!dbName || dbName.includes('/')) {
    throw new Error('FATAL: MONGO_URI must explicitly specify a single database name (e.g. mongodb://host:27017/aegis_gate).');
  }
  return dbName;
}

function sanitizeIndexes(rawIndexes) {
  return (Array.isArray(rawIndexes) ? rawIndexes : []).map((idx) => ({
    name: String(idx.name || 'unnamed'),
    key: idx.key || {},
    unique: Boolean(idx.unique),
    ...(typeof idx.expireAfterSeconds === 'number' ? { expireAfterSeconds: idx.expireAfterSeconds } : {}),
    ...(idx.partialFilterExpression ? { partial: true } : {})
  }));
}

function deriveTtlInfo(exists, indexes) {
  if (!exists) {
    return { ttlState: 'collection_missing', ttlSeconds: null };
  }
  if (!Array.isArray(indexes)) {
    return { ttlState: 'unknown', ttlSeconds: null };
  }
  const ttlIndex = indexes.find((i) => typeof i.expireAfterSeconds === 'number');
  if (ttlIndex) {
    return { ttlState: 'enabled', ttlSeconds: ttlIndex.expireAfterSeconds };
  }
  return { ttlState: 'disabled', ttlSeconds: null };
}

async function safeRun(label, fn, errors) {
  try {
    return await fn();
  } catch (err) {
    errors.push(`${label}:${err?.name || 'Error'}`);
    return null;
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--apply')) {
    console.error('FATAL: scripts/audit-retention.mjs is strictly read-only. --apply is not supported.');
    process.exit(1);
  }

  const jsonMode = argv.includes('--json');
  const threatDays = parseThreatDays(argv);
  const mongoUri = (process.env.MONGO_URI || '').trim();

  // Validate explicit database name BEFORE importing/connecting Mongoose (zero connection attempts on bad URI).
  try {
    validateExplicitMongoUri(mongoUri);
  } catch (err) {
    console.error(err?.message || 'FATAL: Invalid MONGO_URI.');
    process.exit(1);
  }

  const mongoose = loadMongoose();
  const errors = [];
  const cutoffDate = new Date(Date.now() - threatDays * 86_400_000);

  try {
    await mongoose.connect(mongoUri, {
      serverSelectionTimeoutMS: CONNECT_TIMEOUT_MS,
      connectTimeoutMS: CONNECT_TIMEOUT_MS,
      socketTimeoutMS: QUERY_TIMEOUT_MS + 1_000,
      maxPoolSize: 2,
      readPreference: 'secondaryPreferred'
    });

    const db = mongoose.connection.db;
    if (!db) throw new Error('Database handle unavailable.');

    // R57: Use bounded cursor iteration restricted to the 3 relevant collections
    // (never rely on firstBatch alone).
    const TARGET_COLLECTIONS = ['audit_logs', 'threat_logs', 'dead_letters'];
    const listRes = await safeRun(
      'listCollections',
      () => db
        .listCollections({ name: { $in: TARGET_COLLECTIONS } }, { nameOnly: true })
        .maxTimeMS(QUERY_TIMEOUT_MS)
        .toArray(),
      errors
    );
    const existingCollections = Array.isArray(listRes)
      ? new Set(listRes.map((c) => c.name))
      : null;

    const inspectCollection = async (name) => {
      if (existingCollections === null) {
        return { exists: null, totalCount: null, indexes: null, ttlState: 'unknown', ttlSeconds: null };
      }
      if (!existingCollections.has(name)) {
        return { exists: false, totalCount: 0, indexes: [], ttlState: 'collection_missing', ttlSeconds: null };
      }
      const col = db.collection(name);
      const totalCount = await safeRun(
        `${name}.count`,
        () => col.countDocuments({}, { maxTimeMS: QUERY_TIMEOUT_MS }),
        errors
      );
      const rawIdx = await safeRun(
        `${name}.indexes`,
        () => col.indexes({ maxTimeMS: QUERY_TIMEOUT_MS }),
        errors
      );
      const indexes = rawIdx ? sanitizeIndexes(rawIdx) : null;
      const ttl = deriveTtlInfo(true, indexes);
      return {
        exists: true,
        totalCount,
        indexes,
        ttlState: ttl.ttlState,
        ttlSeconds: ttl.ttlSeconds
      };
    };

    const auditSummary = await inspectCollection('audit_logs');
    const threatSummary = await inspectCollection('threat_logs');
    const dlqSummary = await inspectCollection('dead_letters');

    let threatEligibleForProposedPolicy = null;
    if (threatSummary.exists === true) {
      threatEligibleForProposedPolicy = await safeRun(
        'threat_logs.eligible_cutoff',
        () => db.collection('threat_logs').countDocuments(
          { createdAt: { $lt: cutoffDate } },
          { maxTimeMS: QUERY_TIMEOUT_MS }
        ),
        errors
      );
    } else if (threatSummary.exists === false) {
      threatEligibleForProposedPolicy = 0;
    }

    let dlqStatusCounts = {
      pending: null,
      retrying: null,
      replayed: null,
      purged: null,
      quarantined: null,
      legacy: null
    };
    let tombstoneCountRetained = null;

    if (dlqSummary.exists === false) {
      dlqStatusCounts = { pending: 0, retrying: 0, replayed: 0, purged: 0, quarantined: 0, legacy: 0 };
      tombstoneCountRetained = 0;
    } else if (dlqSummary.exists === true) {
      const grouped = await safeRun(
        'dead_letters.status_group',
        () => db.collection('dead_letters').aggregate(
          [
            {
              $group: {
                _id: {
                  $cond: [
                    { $in: ['$status', ['pending', 'retrying', 'replayed', 'purged', 'quarantined']] },
                    '$status',
                    'legacy'
                  ]
                },
                count: { $sum: 1 }
              }
            }
          ],
          { maxTimeMS: QUERY_TIMEOUT_MS }
        ).toArray(),
        errors
      );
      if (Array.isArray(grouped)) {
        dlqStatusCounts = { pending: 0, retrying: 0, replayed: 0, purged: 0, quarantined: 0, legacy: 0 };
        for (const row of grouped) {
          if (row && Object.prototype.hasOwnProperty.call(dlqStatusCounts, row._id)) {
            dlqStatusCounts[row._id] = row.count;
          }
        }
        tombstoneCountRetained = dlqStatusCounts.replayed + dlqStatusCounts.purged;
      }
    }

    const report = {
      mode: 'read_only_assessment',
      consistency: 'sequential_non_transactional_assessment',
      generatedAt: new Date().toISOString(),
      proposedThreatRetentionDays: threatDays,
      proposedThreatCutoffIso: cutoffDate.toISOString(),
      incomplete: errors.length > 0,
      errors,
      collections: {
        audit_logs: {
          ...auditSummary,
          note: 'Existing audit_logs TTL (if enabled) can remove deduplication records; very late replay may recreate expired audit records.'
        },
        threat_logs: {
          ...threatSummary,
          eligibleOlderThanProposedCutoff: threatEligibleForProposedPolicy,
          note: 'Derived TTL reflects actual inspected indexes. Enabling a new TTL requires explicit operator approval.'
        },
        dead_letters: {
          ...dlqSummary,
          statusCounts: dlqStatusCounts,
          automaticallyDeletablePendingOrRetrying: 0,
          tombstoneCountRetained,
          note: 'Pending and retrying DLQ records must NEVER be auto-expired. Replayed/purged tombstones prevent duplicate resurrection.'
        }
      }
    };

    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log('=== AegisGate Read-Only Data Retention Assessment ===');
      console.log(`Generated: ${report.generatedAt} (non-transactional sequential assessment)`);
      console.log(`Proposed threat_logs cutoff: ${threatDays} days (< ${report.proposedThreatCutoffIso})`);
      console.log(`audit_logs: total=${auditSummary.totalCount ?? 'unknown'} ttl=${auditSummary.ttlState}${auditSummary.ttlSeconds !== null ? `(${auditSummary.ttlSeconds}s)` : ''}`);
      console.log(`threat_logs: total=${threatSummary.totalCount ?? 'unknown'} ttl=${threatSummary.ttlState}${threatSummary.ttlSeconds !== null ? `(${threatSummary.ttlSeconds}s)` : ''} eligible_older_than_cutoff=${threatEligibleForProposedPolicy ?? 'unknown'}`);
      console.log(`dead_letters: total=${dlqSummary.totalCount ?? 'unknown'} ttl=${dlqSummary.ttlState} pending=${dlqStatusCounts.pending ?? 'unknown'} retrying=${dlqStatusCounts.retrying ?? 'unknown'} replayed=${dlqStatusCounts.replayed ?? 'unknown'} purged=${dlqStatusCounts.purged ?? 'unknown'} quarantined=${dlqStatusCounts.quarantined ?? 'unknown'} legacy=${dlqStatusCounts.legacy ?? 'unknown'} tombstones=${tombstoneCountRetained ?? 'unknown'}`);
      console.log('Note: Read-only assessment complete. Zero documents or indexes were modified.');
      if (errors.length > 0) {
        console.log(`Incomplete checks: ${errors.join(', ')}`);
      }
    }

    if (errors.length > 0) {
      process.exitCode = 1;
    }
  } finally {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect().catch(() => {});
    }
  }
}

main().catch((err) => {
  console.error('Retention audit failed:', err?.name || 'Error');
  process.exit(1);
});
