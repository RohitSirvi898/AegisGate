#!/usr/bin/env node
/**
 * Explicit, operator-run, resumable, idempotent API-key hashing migration for AegisGate.
 *
 * Safe defaults:
 *  - Running without `--apply` ALWAYS performs a read-only dry-run.
 *  - To mutate the database, pass `--apply` explicitly.
 *
 * Usage:
 *   MONGO_URI="mongodb://..." node scripts/migrate-api-keys.mjs [--dry-run | --apply] [--fail-on-conflict]
 *
 * Ordering for legacy non-sparse unique `{ apiKey: 1 }` index:
 *   1. Preflight read-only scan of all documents and indexes.
 *      - Any legacy key shared by >1 document (or colliding with an existing active hash on another doc)
 *        is treated as a conflict: NO arbitrary winner is kept; ALL conflicting docs are marked
 *        `apiKeyStatus: 'disabled'` (or aborted before any writes if `--fail-on-conflict` is passed).
 *      - Malformed/missing legacy keys are marked `apiKeyStatus: 'disabled'`.
 *   2. Phase A (hash & status writes, keeping legacy `apiKey` temporarily so non-sparse index never
 *      collides on `null` mid-migration).
 *   3. Phase B (ensure unique partial index `uniq_active_apiKeyHash` on active string hashes).
 *   4. Phase C (drop legacy `{ apiKey: 1 }` index(es)).
 *   5. Phase D (`$unset: { apiKey: '' }` on all documents that still contain plaintext `apiKey`).
 *
 * Every phase is idempotent so an interrupted run can be safely resumed.
 * Never logs raw keys, digests, connection strings, DB filters, or sensitive error objects.
 */

import crypto from 'node:crypto';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const API_KEY_REGEX = /^ag_live_(?:[0-9a-f]{48}|[0-9a-f]{64})$/;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

function hashApiKey(rawKey) {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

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

function safeIndexKeyHasApiKey(idx) {
  return Boolean(idx && idx.name && idx.name !== '_id_' && idx.key && Object.prototype.hasOwnProperty.call(idx.key, 'apiKey'));
}

export async function migrateApiKeys(mongoUri, options = {}) {
  const apply = options.apply === true || options.dryRun === false;
  const dryRun = !apply;
  const failOnConflict = Boolean(options.failOnConflict);
  const stopAfterPhase = typeof options.stopAfterPhase === 'string' ? options.stopAfterPhase : null; // test hook only

  if (!mongoUri || typeof mongoUri !== 'string') {
    throw new Error('MONGO_URI is required to run migrate-api-keys.');
  }

  const mongoose = loadMongoose();
  let conn;
  try {
    conn = await mongoose.createConnection(mongoUri, {
      serverSelectionTimeoutMS: 5000
    }).asPromise();
  } catch {
    throw new Error('Failed to connect to MongoDB for API-key migration.');
  }

  const summary = {
    dryRun,
    apply,
    total: 0,
    migrated: 0,
    alreadyMigrated: 0,
    disabledMalformed: 0,
    disabledDuplicate: 0,
    plaintextRemoved: 0,
    legacyIndexesFound: 0,
    legacyIndexDropped: false,
    partialIndexEnsured: false,
    conflictsDetected: 0
  };

  try {
    const db = conn.db;
    const collection = db.collection('projects');

    const docs = await collection.find({}).toArray();
    summary.total = docs.length;

    // 1. Preflight read-only analysis of existing active hashes and legacy plaintext keys.
    const existingActiveOwners = new Map(); // digest -> Set(docId)
    const legacyDigestOwners = new Map();   // digest -> Set(docId)

    for (const doc of docs) {
      const idStr = String(doc._id);
      const hasValidHash =
        typeof doc.apiKeyHash === 'string' && SHA256_HEX_REGEX.test(doc.apiKeyHash);

      if (doc.apiKeyStatus === 'active' && hasValidHash) {
        if (!existingActiveOwners.has(doc.apiKeyHash)) {
          existingActiveOwners.set(doc.apiKeyHash, new Set());
        }
        existingActiveOwners.get(doc.apiKeyHash).add(idStr);
      }

      if (Object.prototype.hasOwnProperty.call(doc, 'apiKey')) {
        const rawKey = typeof doc.apiKey === 'string' ? doc.apiKey.trim() : '';
        if (API_KEY_REGEX.test(rawKey)) {
          const digest = hashApiKey(rawKey);
          if (!legacyDigestOwners.has(digest)) {
            legacyDigestOwners.set(digest, new Set());
          }
          legacyDigestOwners.get(digest).add(idStr);
        }
      }
    }

    // Identify every conflicting digest (shared by >1 legacy doc, or colliding across distinct active owners).
    const conflictingDigests = new Set();
    for (const [digest, owners] of legacyDigestOwners) {
      const activeOwners = existingActiveOwners.get(digest);
      const combined = new Set([...owners, ...(activeOwners ? [...activeOwners] : [])]);
      if (combined.size > 1) {
        conflictingDigests.add(digest);
      }
    }
    for (const [digest, owners] of existingActiveOwners) {
      if (owners.size > 1) {
        conflictingDigests.add(digest);
      }
    }

    const phaseAOps = [];
    const phaseDOps = [];

    for (const doc of docs) {
      const idStr = String(doc._id);
      const hasLegacyPlaintext = Object.prototype.hasOwnProperty.call(doc, 'apiKey');
      const hasValidHash =
        typeof doc.apiKeyHash === 'string' && SHA256_HEX_REGEX.test(doc.apiKeyHash);
      const validStatus =
        doc.apiKeyStatus === 'active' ||
        doc.apiKeyStatus === 'revoked' ||
        doc.apiKeyStatus === 'disabled';

      // Existing active hash conflict check.
      if (doc.apiKeyStatus === 'active' && hasValidHash && conflictingDigests.has(doc.apiKeyHash)) {
        summary.conflictsDetected += 1;
        summary.disabledDuplicate += 1;
        phaseAOps.push({
          updateOne: {
            filter: { _id: doc._id },
            update: {
              $set: {
                apiKeyStatus: 'disabled',
                apiKeyVersion: typeof doc.apiKeyVersion === 'number' && doc.apiKeyVersion >= 1 ? doc.apiKeyVersion : 1,
                apiKeyCreatedAt: doc.apiKeyCreatedAt || doc.createdAt || new Date()
              },
              $unset: {
                apiKeyHash: ''
              }
            }
          }
        });
        if (hasLegacyPlaintext) {
          phaseDOps.push({
            updateOne: { filter: { _id: doc._id }, update: { $unset: { apiKey: '' } } }
          });
        }
        continue;
      }

      // Case 1: Already migrated and no lingering plaintext `apiKey`.
      if (!hasLegacyPlaintext && validStatus && (doc.apiKeyStatus !== 'active' || hasValidHash)) {
        summary.alreadyMigrated += 1;
        continue;
      }

      // Case 2: Already has valid hash & status (Phase A completed previously), only plaintext removal remains.
      if (hasLegacyPlaintext && validStatus && (doc.apiKeyStatus !== 'active' || hasValidHash)) {
        phaseDOps.push({
          updateOne: { filter: { _id: doc._id }, update: { $unset: { apiKey: '' } } }
        });
        summary.plaintextRemoved += 1;
        continue;
      }

      // Case 3: Needs hashing or disabling from legacy plaintext `apiKey`.
      const rawKey = typeof doc.apiKey === 'string' ? doc.apiKey.trim() : '';
      const baseVersion = typeof doc.apiKeyVersion === 'number' && doc.apiKeyVersion >= 1 ? doc.apiKeyVersion : 1;
      const baseCreatedAt = doc.apiKeyCreatedAt || doc.createdAt || new Date();

      if (!API_KEY_REGEX.test(rawKey)) {
        // R23: Never derive masking metadata (prefix/last4) from malformed credentials.
        phaseAOps.push({
          updateOne: {
            filter: { _id: doc._id },
            update: {
              $set: {
                apiKeyPrefix: 'none',
                apiKeyLast4: '****',
                apiKeyStatus: 'disabled',
                apiKeyVersion: baseVersion,
                apiKeyCreatedAt: baseCreatedAt
              },
              $unset: {
                apiKeyHash: ''
              }
            }
          }
        });
        summary.disabledMalformed += 1;
        if (hasLegacyPlaintext) {
          phaseDOps.push({
            updateOne: { filter: { _id: doc._id }, update: { $unset: { apiKey: '' } } }
          });
          summary.plaintextRemoved += 1;
        }
        continue;
      }

      const digest = hashApiKey(rawKey);
      if (conflictingDigests.has(digest)) {
        // Never pick an arbitrary winner for a shared credential: disable ALL conflicting docs.
        summary.conflictsDetected += 1;
        summary.disabledDuplicate += 1;
        phaseAOps.push({
          updateOne: {
            filter: { _id: doc._id },
            update: {
              $set: {
                apiKeyPrefix: 'ag_live_',
                apiKeyLast4: rawKey.slice(-4),
                apiKeyStatus: 'disabled',
                apiKeyVersion: baseVersion,
                apiKeyCreatedAt: baseCreatedAt
              },
              $unset: {
                apiKeyHash: ''
              }
            }
          }
        });
        if (hasLegacyPlaintext) {
          phaseDOps.push({
            updateOne: { filter: { _id: doc._id }, update: { $unset: { apiKey: '' } } }
          });
          summary.plaintextRemoved += 1;
        }
        continue;
      }

      phaseAOps.push({
        updateOne: {
          filter: { _id: doc._id },
          update: {
            $set: {
              apiKeyHash: digest,
              apiKeyPrefix: 'ag_live_',
              apiKeyLast4: rawKey.slice(-4),
              apiKeyStatus: 'active',
              apiKeyVersion: baseVersion,
              apiKeyCreatedAt: baseCreatedAt
            }
          }
        }
      });
      summary.migrated += 1;
      if (hasLegacyPlaintext) {
        phaseDOps.push({
          updateOne: { filter: { _id: doc._id }, update: { $unset: { apiKey: '' } } }
        });
        summary.plaintextRemoved += 1;
      }
      void idStr;
    }

    const indexes = await collection.indexes().catch((err) => {
      if (err && (err.code === 26 || err.codeName === 'NamespaceNotFound')) {
        return [];
      }
      throw new Error('Failed to inspect collection indexes.');
    });
    const legacyIndexes = indexes.filter(safeIndexKeyHasApiKey);
    summary.legacyIndexesFound = legacyIndexes.length;

    if (failOnConflict && summary.conflictsDetected > 0) {
      const err = new Error(`Migration aborted due to ${summary.conflictsDetected} conflicting duplicate credential(s).`);
      err.code = 'MIGRATION_CONFLICT';
      throw err;
    }

    if (dryRun) {
      return summary;
    }

    // Phase A: Write hashed/status metadata while retaining legacy `apiKey` temporarily.
    if (phaseAOps.length > 0) {
      try {
        await collection.bulkWrite(phaseAOps, { ordered: true });
      } catch {
        throw new Error('Migration Phase A failed while updating project credential metadata.');
      }
    }
    if (stopAfterPhase === 'A') {
      return summary;
    }

    // Phase B: Ensure the new unique partial index on active string hashes.
    try {
      await collection.createIndex(
        { apiKeyHash: 1 },
        {
          name: 'uniq_active_apiKeyHash',
          unique: true,
          partialFilterExpression: {
            apiKeyStatus: 'active',
            apiKeyHash: { $type: 'string' }
          }
        }
      );
    } catch {
      throw new Error('Migration Phase B failed while creating active digest unique index.');
    }
    summary.partialIndexEnsured = true;
    if (stopAfterPhase === 'B') {
      return summary;
    }

    // Phase C: Drop legacy `{ apiKey: 1 }` index(es) BEFORE unsetting multiple plaintext fields.
    for (const idx of legacyIndexes) {
      try {
        await collection.dropIndex(idx.name);
      } catch {
        throw new Error('Migration Phase C failed while dropping legacy apiKey index.');
      }
      summary.legacyIndexDropped = true;
    }
    if (stopAfterPhase === 'C') {
      return summary;
    }

    // Phase D: Remove plaintext `apiKey` fields from all documents.
    if (phaseDOps.length > 0) {
      try {
        await collection.bulkWrite(phaseDOps, { ordered: true });
      } catch {
        throw new Error('Migration Phase D failed while removing legacy plaintext apiKey fields.');
      }
    }

    return summary;
  } finally {
    await conn.close();
  }
}

const isDirectExecution = (() => {
  if (!process.argv[1]) return false;
  try {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectExecution) {
  const apply = process.argv.includes('--apply');
  const failOnConflict = process.argv.includes('--fail-on-conflict');
  const mongoUri = process.env.MONGO_URI || '';
  migrateApiKeys(mongoUri, { apply, failOnConflict })
    .then((summary) => {
      console.log(JSON.stringify({
        event: 'migrate_api_keys_complete',
        ...summary,
        ...(summary.dryRun ? { note: 'Dry-run only. Re-run with --apply to modify the database.' } : {})
      }));
    })
    .catch((err) => {
      // Only emit known safe error messages produced by this script.
      const safeMsg = err && (err.code === 'MIGRATION_CONFLICT' || (typeof err.message === 'string' && err.message.startsWith('Migration')) || (typeof err.message === 'string' && err.message.startsWith('Failed to ')))
        ? err.message
        : 'Migration failed due to an unexpected error.';
      console.error('Migration failed:', safeMsg);
      process.exitCode = 1;
    });
}
