import crypto from 'node:crypto';

import { Router, type Request, type Response } from 'express';
import mongoose from 'mongoose';

import {
  buildCanonicalEventV2,
  publishCanonicalEventConfirmed
} from '../config/queue.js';
import { telemetryTenantRateLimiter } from '../middleware/rateLimiter.js';
import { requireAuth, type AuthRequest } from '../middleware/requireAuth.js';
import { resolveProjectMiddleware } from '../middleware/resolveProject.js';
import { DeadLetterModel } from '../models/deadLetter.js';
import { ProjectModel } from '../models/project.js';
import { ThreatLogModel } from '../models/threatLog.js';
import {
  EVENT_SCHEMA_VERSION,
  MAX_REPLAY_GENERATIONS,
  validateCanonicalEventV2
} from '../utils/eventContract.js';
import {
  containsSensitiveCredential,
  sanitizeClientIpForTelemetry,
  sanitizePathForTelemetry,
  sanitizePayload,
  scrubString
} from '../utils/piiScrubber.js';

const analyticsRouter = Router();

const DLQ_CLAIM_LEASE_MS = 30_000;
const DEFAULT_ANALYTICS_QUERY_TIMEOUT_MS = 3_000;

export function getAnalyticsQueryTimeoutMs(raw: string | undefined = process.env.ANALYTICS_QUERY_TIMEOUT_MS): number {
  if (!raw || raw.trim() === '') return DEFAULT_ANALYTICS_QUERY_TIMEOUT_MS;
  if (!/^\d+$/.test(raw.trim())) return DEFAULT_ANALYTICS_QUERY_TIMEOUT_MS;
  const parsed = Number(raw.trim());
  if (!Number.isSafeInteger(parsed) || parsed < 100 || parsed > 30_000) {
    return DEFAULT_ANALYTICS_QUERY_TIMEOUT_MS;
  }
  return parsed;
}

function isMongoTimeoutError(err: any): boolean {
  return Boolean(
    err &&
    (err.code === 50 ||
      err.codeName === 'MaxTimeMSExpired' ||
      /MaxTimeMSExpired|timed out|operation exceeded time limit/i.test(String(err.message || '')))
  );
}

const ALLOWED_HTTP_METHODS = new Set([
  'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT'
]);
const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const CANONICAL_TRIPWIRE_RULES = [
  'XSS Script Tag',
  'SQL Injection Boolean Bypass',
  'SQL Injection OR 1=1',
  'SQL Injection UNION SELECT',
  'SQL Block Comment'
];
const CANONICAL_TRIPWIRE_RULE_SET = new Set(CANONICAL_TRIPWIRE_RULES);

function toSafeIsoTimestamp(raw: unknown): string | undefined {
  if (raw instanceof Date) {
    return Number.isNaN(raw.getTime()) ? undefined : raw.toISOString();
  }
  if (typeof raw === 'string' && raw.length > 0 && raw.length <= 64) {
    const ms = Date.parse(raw);
    if (!Number.isNaN(ms)) return new Date(ms).toISOString();
  }
  return undefined;
}

function toSafeThreatMetadataString(raw: unknown, maxLen = 256): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (containsSensitiveCredential(trimmed)) return '[REDACTED]';
  return scrubString(trimmed).slice(0, maxLen);
}

function toSafeThreatDto(doc: any) {
  let safeBody = '';
  if (typeof doc.rawBody === 'string' && doc.rawBody.length > 0) {
    try {
      const cleaned = sanitizePayload(doc.rawBody);
      safeBody = typeof cleaned === 'string' ? scrubString(cleaned) : scrubString(JSON.stringify(cleaned));
    } catch {
      safeBody = '';
    }
  }

  const rawMethod = typeof doc.method === 'string' ? doc.method.trim().toUpperCase() : '';
  const safeMethod = ALLOWED_HTTP_METHODS.has(rawMethod) ? rawMethod : 'UNKNOWN';

  const rawSeverity = typeof doc.severity === 'string' ? doc.severity.trim().toUpperCase() : '';
  const safeSeverity = ALLOWED_SEVERITIES.has(rawSeverity) ? rawSeverity : 'UNKNOWN';

  const safeTimestamp = toSafeIsoTimestamp(doc.timestamp);
  const safeCreatedAt = toSafeIsoTimestamp(doc.createdAt);

  // R45: Only canonical v2 events carrying an exact known tripwire rule are verified tripwire events.
  const hasVerifiedClassification = Boolean(
    doc.schemaVersion === EVENT_SCHEMA_VERSION &&
    typeof doc.attackVector === 'string' &&
    CANONICAL_TRIPWIRE_RULE_SET.has(doc.attackVector)
  );

  const safeCategory = doc.category !== undefined ? toSafeThreatMetadataString(doc.category, 64) : undefined;
  const safeVector = toSafeThreatMetadataString(doc.attackVector, 128) || 'unknown';
  const safeSummary = toSafeThreatMetadataString(doc.summary, 512);

  return {
    _id: String(doc._id),
    projectId: doc.projectId ? String(doc.projectId) : null,
    clientIp: sanitizeClientIpForTelemetry(doc.clientIp),
    endpoint: typeof doc.endpoint === 'string' ? sanitizePathForTelemetry(doc.endpoint) : '',
    method: safeMethod,
    ...(safeTimestamp !== undefined ? { timestamp: safeTimestamp } : { timestamp: safeCreatedAt || '' }),
    rawBody: safeBody,
    ...(safeCategory ? { category: safeCategory } : {}),
    attackVector: safeVector,
    severity: safeSeverity,
    summary: safeSummary,
    classificationVerified: hasVerifiedClassification,
    ...(safeCreatedAt !== undefined ? { createdAt: safeCreatedAt } : {})
  };
}

analyticsRouter.get('/telemetry', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const projectId = req.headers['x-project-id'] as string;

    if (!projectId || !mongoose.Types.ObjectId.isValid(projectId)) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'Invalid project identifier or access denied.'
      });
    }

    const project = await ProjectModel.findOne({
      _id: projectId,
      developerId: new mongoose.Types.ObjectId(String(req.user!.userId))
    }).select('_id').lean();

    if (!project) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'You do not have access rights to this project context.'
      });
    }

    const scopedProjectId = String(project._id);
    const maxTimeMs = getAnalyticsQueryTimeoutMs();

    // Phase 7A/7C: Single bounded aggregation for independent severity counts (no global latency exposed).
    const [logs, facetRows] = await Promise.all([
      ThreatLogModel.find({ projectId: scopedProjectId })
        .select({
          _id: 1,
          schemaVersion: 1,
          projectId: 1,
          clientIp: 1,
          endpoint: 1,
          method: 1,
          timestamp: 1,
          rawBody: 1,
          category: 1,
          attackVector: 1,
          severity: 1,
          summary: 1,
          createdAt: 1
        })
        .sort({ createdAt: -1, _id: -1 })
        .limit(50)
        .maxTimeMS(maxTimeMs)
        .lean(),
      ThreatLogModel.aggregate([
        { $match: { projectId: scopedProjectId } },
        {
          $group: {
            _id: null,
            totalBlocks: { $sum: 1 },
            criticalCount: {
              $sum: {
                $cond: [{ $in: ['$severity', ['CRITICAL', 'critical']] }, 1, 0]
              }
            },
            highCount: {
              $sum: {
                $cond: [{ $in: ['$severity', ['HIGH', 'high']] }, 1, 0]
              }
            },
            tripwireBlocks: {
              $sum: {
                $cond: [
                  {
                    $and: [
                      { $eq: ['$schemaVersion', EVENT_SCHEMA_VERSION] },
                      {
                        $in: [
                          { $cond: [{ $eq: [{ $type: '$attackVector' }, 'string'] }, '$attackVector', ''] },
                          CANONICAL_TRIPWIRE_RULES
                        ]
                      }
                    ]
                  },
                  1,
                  0
                ]
              }
            }
          }
        }
      ], { maxTimeMS: maxTimeMs })
    ]);

    const agg = facetRows[0] || {
      totalBlocks: 0,
      criticalCount: 0,
      highCount: 0,
      tripwireBlocks: 0
    };

    return res.status(200).json({
      totalBlocks: agg.totalBlocks,
      criticalCount: agg.criticalCount,
      highCount: agg.highCount,
      tripwireCount: agg.tripwireBlocks,
      tripwireBlocks: agg.tripwireBlocks,
      logs: logs.map(toSafeThreatDto)
    });
  } catch (error: any) {
    const isTimeout = isMongoTimeoutError(error);
    console.error('❌ Failed to fetch telemetry statistics:', isTimeout ? 'timeout' : (error?.name || 'Error'));
    return res.status(503).json({
      error: isTimeout ? 'analytics_timeout' : 'analytics_unavailable',
      message: isTimeout
        ? 'Analytics telemetry query timed out.'
        : 'Analytics backend is temporarily unavailable.'
    });
  }
});

const MAX_TELEMETRY_ENDPOINT_LEN = 512;
const MAX_TELEMETRY_METHOD_LEN = 16;
const MAX_TELEMETRY_CLIENT_IP_LEN = 64;
const MAX_TELEMETRY_TIMESTAMP_LEN = 64;
const MAX_TELEMETRY_RAW_BODY_LEN = 65_536;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

analyticsRouter.post(
  '/telemetry',
  resolveProjectMiddleware,
  telemetryTenantRateLimiter,
  async (req: Request, res: Response) => {
    try {
      const projectId = String((req as any).projectId || '');
      if (!projectId) {
        return res.status(401).json({
          error: 'Unauthorized',
          message: 'Verified project identity is required.'
        });
      }

      if (!isPlainObject(req.body)) {
        return res.status(400).json({
          error: 'Bad Request',
          message: 'Telemetry payload must be a JSON object.'
        });
      }

      const { endpoint, method, timestamp, clientIp: reportedClientIp, rawBody } = req.body;

      let normalizedEndpoint = '/';
      if (endpoint !== undefined) {
        if (typeof endpoint !== 'string' || endpoint.length > MAX_TELEMETRY_ENDPOINT_LEN) {
          return res.status(400).json({
            error: 'Bad Request',
            message: `Telemetry endpoint must be a string up to ${MAX_TELEMETRY_ENDPOINT_LEN} characters.`
          });
        }
        normalizedEndpoint = endpoint || '/';
      }

      let normalizedMethod = 'POST';
      if (method !== undefined) {
        if (
          typeof method !== 'string' ||
          method.length === 0 ||
          method.length > MAX_TELEMETRY_METHOD_LEN ||
          !/^[A-Za-z]+$/.test(method)
        ) {
          return res.status(400).json({
            error: 'Bad Request',
            message: 'Telemetry method must be a valid HTTP verb string.'
          });
        }
        normalizedMethod = method.toUpperCase();
      }

      let normalizedReportedTimestamp: string | undefined;
      if (timestamp !== undefined) {
        if (
          typeof timestamp !== 'string' ||
          timestamp.length > MAX_TELEMETRY_TIMESTAMP_LEN ||
          Number.isNaN(Date.parse(timestamp))
        ) {
          return res.status(400).json({
            error: 'Bad Request',
            message: 'Telemetry timestamp must be a valid ISO-8601 date string.'
          });
        }
        normalizedReportedTimestamp = timestamp;
      }

      let normalizedReportedIp: string | undefined;
      if (reportedClientIp !== undefined) {
        if (typeof reportedClientIp !== 'string' || reportedClientIp.length > MAX_TELEMETRY_CLIENT_IP_LEN) {
          return res.status(400).json({
            error: 'Bad Request',
            message: `Telemetry clientIp must be a string up to ${MAX_TELEMETRY_CLIENT_IP_LEN} characters.`
          });
        }
        if (reportedClientIp.trim() !== '') {
          normalizedReportedIp = reportedClientIp.trim();
        }
      }

      let normalizedRawBody: string | undefined;
      if (rawBody !== undefined) {
        if (typeof rawBody === 'string') {
          if (rawBody.length > MAX_TELEMETRY_RAW_BODY_LEN) {
            return res.status(400).json({
              error: 'Bad Request',
              message: `Telemetry rawBody must not exceed ${MAX_TELEMETRY_RAW_BODY_LEN} characters.`
            });
          }
          normalizedRawBody = rawBody;
        } else if (isPlainObject(rawBody) || Array.isArray(rawBody)) {
          try {
            const serialized = JSON.stringify(rawBody);
            if (serialized.length > MAX_TELEMETRY_RAW_BODY_LEN) {
              return res.status(400).json({
                error: 'Bad Request',
                message: `Telemetry rawBody must not exceed ${MAX_TELEMETRY_RAW_BODY_LEN} characters.`
              });
            }
            normalizedRawBody = serialized;
          } catch {
            return res.status(400).json({
              error: 'Bad Request',
              message: 'Telemetry rawBody must be JSON-serializable.'
            });
          }
        } else {
          return res.status(400).json({
            error: 'Bad Request',
            message: 'Telemetry rawBody must be a string, object, or array.'
          });
        }
      }

      // Derive identity strictly from verified gateway context; caller-supplied IP/time are untrusted metadata.
      const verifiedClientIp = (req as any).clientIp || req.ip || req.socket.remoteAddress || 'unknown-client';
      const requestId = typeof (req as any).requestId === 'string' ? (req as any).requestId : undefined;

      const canonicalEvent = buildCanonicalEventV2({
        kind: 'telemetry_ingest',
        requestId,
        projectId,
        clientIp: verifiedClientIp,
        method: normalizedMethod,
        path: normalizedEndpoint,
        statusCode: 202,
        bodyPreview: normalizedRawBody,
        reportedClientIp: normalizedReportedIp,
        reportedTimestamp: normalizedReportedTimestamp
      });

      if (!canonicalEvent) {
        return res.status(503).json({
          success: false,
          error: 'telemetry_unavailable',
          message: 'Telemetry payload could not be sanitized for broker delivery.'
        });
      }

      // Deadline-bounded confirmed-only publication (no async fallback buffer after returning).
      const publishResult = await publishCanonicalEventConfirmed(canonicalEvent);
      if (!publishResult.confirmed) {
        const isAmbiguous = publishResult.outcome === 'ambiguous';
        return res.status(503).json({
          success: false,
          error: isAmbiguous ? 'broker_confirmation_ambiguous' : 'broker_unavailable',
          message: isAmbiguous
            ? 'Telemetry broker confirmation was lost or timed out; the event may or may not have been accepted.'
            : 'Telemetry broker did not confirm delivery.',
          reason: publishResult.reason || 'unconfirmed'
        });
      }

      return res.status(202).json({
        success: true,
        eventId: canonicalEvent.eventId,
        message: 'Telemetry event confirmed by broker for asynchronous auditing.',
        projectId
      });
    } catch (error: any) {
      console.error('❌ Failed to ingest analytics telemetry:', error?.name || 'Error');
      return res.status(500).json({
        error: 'Internal Server Error',
        message: 'Failed to ingest telemetry payload.'
      });
    }
  }
);

async function verifyOwnedProject(req: AuthRequest, res: Response): Promise<{ projectId: string } | null> {
  const rawProjectId = req.headers['x-project-id'];
  const projectId = typeof rawProjectId === 'string' ? rawProjectId.trim() : '';

  if (!projectId || !mongoose.Types.ObjectId.isValid(projectId)) {
    res.status(403).json({
      error: 'Forbidden',
      message: 'Invalid project identifier or access denied.'
    });
    return null;
  }

  const project = await ProjectModel.findOne({
    _id: projectId,
    developerId: new mongoose.Types.ObjectId(String(req.user!.userId))
  }).select('_id').lean();

  if (!project) {
    res.status(403).json({
      error: 'Forbidden',
      message: 'Access denied to this project context.'
    });
    return null;
  }

  return { projectId: String(project._id) };
}

function toSafeDlqDto(doc: any) {
  const isV2 = doc.schemaVersion === EVENT_SCHEMA_VERSION && typeof doc.deadLetterId === 'string';
  const status = doc.status || (isV2 ? 'pending' : 'legacy');
  const replayable = Boolean(
    isV2 &&
    doc.replayable === true &&
    (status === 'pending' || status === 'retrying') &&
    typeof doc.replayGeneration === 'number' &&
    doc.replayGeneration < MAX_REPLAY_GENERATIONS
  );

  // R36: Structured sanitization on preview content; omit safely if sanitization fails.
  let rawPreview = '';
  if (typeof doc.rawBody === 'string' && doc.rawBody.length > 0) {
    try {
      const cleaned = sanitizePayload(doc.rawBody);
      rawPreview = typeof cleaned === 'string' ? scrubString(cleaned) : scrubString(JSON.stringify(cleaned));
    } catch {
      rawPreview = '';
    }
  }

  return {
    _id: String(doc._id),
    projectId: doc.projectId ? String(doc.projectId) : null,
    timestamp: doc.timestamp instanceof Date ? doc.timestamp.toISOString() : String(doc.timestamp || doc.createdAt || ''),
    endpoint: typeof doc.endpoint === 'string' ? sanitizePathForTelemetry(doc.endpoint) : '',
    method: typeof doc.method === 'string' ? doc.method : '',
    errorReason: typeof doc.errorReason === 'string' ? scrubString(doc.errorReason) : 'Processing failure',
    retryCount: typeof doc.retryCount === 'number' ? doc.retryCount : 0,
    status,
    replayable,
    replayGeneration: typeof doc.replayGeneration === 'number' ? doc.replayGeneration : 0,
    rawBody: rawPreview,
    createdAt: doc.createdAt instanceof Date ? doc.createdAt.toISOString() : undefined
  };
}

analyticsRouter.get('/dlq', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const owned = await verifyOwnedProject(req, res);
    if (!owned) return;

    // Return pending/retrying v2 rows plus legacy rows (no status field), newest first, max 50.
    const logs = await DeadLetterModel.find({
      projectId: owned.projectId,
      $or: [
        { status: { $in: ['pending', 'retrying'] } },
        { schemaVersion: { $ne: EVENT_SCHEMA_VERSION } }
      ]
    })
      .select({
        _id: 1,
        schemaVersion: 1,
        deadLetterId: 1,
        projectId: 1,
        timestamp: 1,
        endpoint: 1,
        method: 1,
        errorReason: 1,
        retryCount: 1,
        status: 1,
        replayable: 1,
        replayGeneration: 1,
        rawBody: 1,
        createdAt: 1
      })
      .sort({ createdAt: -1, _id: -1 })
      .limit(50)
      .maxTimeMS(getAnalyticsQueryTimeoutMs())
      .lean();

    return res.status(200).json(logs.map(toSafeDlqDto));
  } catch (error: any) {
    const isTimeout = isMongoTimeoutError(error);
    console.error('❌ Failed to fetch DLQ messages:', isTimeout ? 'timeout' : (error?.name || 'Error'));
    return res.status(503).json({
      error: isTimeout ? 'analytics_timeout' : 'analytics_unavailable',
      message: isTimeout
        ? 'Dead-Letter query timed out.'
        : 'Dead-Letter backend is temporarily unavailable.'
    });
  }
});

analyticsRouter.post('/dlq/:id/retry', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const owned = await verifyOwnedProject(req, res);
    if (!owned) return;

    const id = String(req.params.id);
    if (!id || !mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: 'Bad Request', message: 'Invalid message ID format.' });
    }

    const existing = await DeadLetterModel.findOne({ _id: id, projectId: owned.projectId }).lean();
    if (!existing) {
      return res.status(404).json({ error: 'Not Found', message: 'Dead-letter message not found.' });
    }

    // Legacy rows or non-v2 rows remain safely non-retryable.
    if (existing.schemaVersion !== EVENT_SCHEMA_VERSION || !existing.deadLetterId || !existing.canonicalEvent) {
      return res.status(503).json({
        success: false,
        error: 'retry_unavailable',
        message: 'Legacy dead-letter record lacks a canonical v2 event and cannot be safely replayed.'
      });
    }

    if (existing.status === 'quarantined' || existing.replayable === false) {
      return res.status(409).json({
        success: false,
        error: 'not_replayable',
        message: 'This dead-letter record is not eligible for replay.'
      });
    }

    if (existing.status === 'replayed' || existing.status === 'purged') {
      return res.status(409).json({
        success: false,
        error: 'already_resolved',
        message: `Dead-letter record is already ${existing.status}.`
      });
    }

    // R40: Validate stored original canonical event against row's verified identity
    // BEFORE claiming or constructing a replay. Never repair mismatches by overwriting fields.
    const originalCheck = validateCanonicalEventV2(existing.canonicalEvent);
    if (
      !originalCheck.ok ||
      originalCheck.value.projectId !== owned.projectId ||
      originalCheck.value.eventId !== existing.eventId ||
      originalCheck.value.replayGeneration !== existing.replayGeneration
    ) {
      return res.status(409).json({
        success: false,
        error: 'invalid_replay_envelope',
        message: 'Stored canonical event does not match dead-letter identity and cannot be replayed.'
      });
    }

    const currentGen = originalCheck.value.replayGeneration;
    const expectedNextGen = currentGen + 1;
    const storedNextGen = existing.nextReplayGeneration;
    const nextGen = storedNextGen === undefined ? expectedNextGen : storedNextGen;

    if (
      typeof nextGen !== 'number' ||
      !Number.isInteger(nextGen) ||
      nextGen !== expectedNextGen ||
      nextGen > MAX_REPLAY_GENERATIONS
    ) {
      return res.status(409).json({
        success: false,
        error: nextGen > MAX_REPLAY_GENERATIONS ? 'max_replays_exceeded' : 'invalid_replay_generation',
        message: nextGen > MAX_REPLAY_GENERATIONS
          ? `Maximum manual replay generations (${MAX_REPLAY_GENERATIONS}) reached.`
          : 'Stored next replay generation does not match the original canonical event generation.'
      });
    }

    // Atomic compare-and-set claim with bounded lease.
    const now = new Date();
    const claimToken = crypto.randomUUID();
    const claimExpiresAt = new Date(now.getTime() + DLQ_CLAIM_LEASE_MS);

    const claimed = await DeadLetterModel.findOneAndUpdate(
      {
        _id: id,
        projectId: owned.projectId,
        schemaVersion: EVENT_SCHEMA_VERSION,
        replayable: true,
        $or: [
          { status: 'pending' },
          { status: 'retrying', claimExpiresAt: { $lte: now } }
        ]
      },
      {
        $set: {
          status: 'retrying',
          claimToken,
          claimExpiresAt,
          nextReplayGeneration: nextGen,
          updatedAt: now
        },
        $inc: { claimVersion: 1 }
      },
      { returnDocument: 'after' }
    ).lean();

    if (!claimed) {
      return res.status(409).json({
        success: false,
        error: 'retry_in_progress',
        message: 'Dead-letter message is currently claimed by another replay or already resolved.'
      });
    }

    const replayEvent = {
      ...originalCheck.value,
      replayGeneration: nextGen
    };

    const validated = validateCanonicalEventV2(replayEvent);
    if (!validated.ok) {
      await DeadLetterModel.updateOne(
        { _id: id, projectId: owned.projectId, claimToken },
        {
          $set: {
            status: 'pending',
            claimToken: null,
            claimExpiresAt: null,
            updatedAt: new Date()
          }
        }
      );
      return res.status(409).json({
        success: false,
        error: 'invalid_replay_envelope',
        message: 'Replay event failed validation and cannot be published.'
      });
    }

    const publishResult = await publishCanonicalEventConfirmed(validated.value);
    if (!publishResult.confirmed) {
      const reason = publishResult.reason || 'unconfirmed';
      const isAmbiguous = publishResult.outcome === 'ambiguous';

      if (isAmbiguous) {
        // R40: Preserve active ambiguous claim so concurrent retries & purges are blocked
        // until the bounded lease expires; nextReplayGeneration stays deterministic.
        return res.status(503).json({
          success: false,
          error: 'broker_confirmation_ambiguous',
          message: 'Broker confirmation was lost or timed out; the event may or may not have been accepted. Retry is held briefly to prevent conflicting mutations.',
          reason
        });
      }

      // Definite rejection: release claim back to recoverable pending state while keeping nextReplayGeneration.
      await DeadLetterModel.updateOne(
        { _id: id, projectId: owned.projectId, claimToken },
        {
          $set: {
            status: 'pending',
            claimToken: null,
            claimExpiresAt: null,
            updatedAt: new Date()
          }
        }
      );
      return res.status(503).json({
        success: false,
        error: 'broker_unavailable',
        message: 'Broker rejected or did not accept the replay publication. Message remains recoverable.',
        reason
      });
    }

    // R40: Verify claim-token CAS matched when finalizing replay.
    const finalized = await DeadLetterModel.updateOne(
      { _id: id, projectId: owned.projectId, claimToken },
      {
        $set: {
          status: 'replayed',
          replayable: false,
          claimToken: null,
          claimExpiresAt: null,
          updatedAt: new Date()
        }
      }
    );

    if ((finalized.matchedCount ?? 0) !== 1) {
      return res.status(409).json({
        success: false,
        error: 'claim_superseded',
        message: 'Replay was confirmed by the broker, but the local claim was superseded before finalization. Downstream processing remains idempotent.'
      });
    }

    return res.status(202).json({
      success: true,
      status: 'queued',
      eventId: validated.value.eventId,
      replayGeneration: nextGen,
      message: 'Dead-letter event confirmed by broker and queued for asynchronous reprocessing.'
    });
  } catch (error: any) {
    console.error('❌ Failed to process DLQ retry request:', error?.name || 'Error');
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to process dead-letter retry request.' });
  }
});

analyticsRouter.delete('/dlq/:id', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const owned = await verifyOwnedProject(req, res);
    if (!owned) return;

    const id = String(req.params.id);
    if (!id || !mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: 'Bad Request', message: 'Invalid message ID format.' });
    }

    const existing = await DeadLetterModel.findOne({ _id: id, projectId: owned.projectId }).lean();
    if (!existing) {
      return res.status(404).json({ error: 'Not Found', message: 'Dead-letter message not found.' });
    }

    const now = new Date();
    // Legacy rows (no stable v2 deadLetterId) retain existing atomic delete semantics.
    if (existing.schemaVersion !== EVENT_SCHEMA_VERSION || !existing.deadLetterId) {
      const deleted = await DeadLetterModel.findOneAndDelete({ _id: id, projectId: owned.projectId });
      if (!deleted) {
        return res.status(404).json({ error: 'Not Found', message: 'Dead-letter message not found.' });
      }
      return res.status(200).json({ success: true, message: 'Message purged successfully.' });
    }

    // Reject active/unexpired retry claims with 409.
    if (existing.status === 'retrying' && existing.claimExpiresAt && existing.claimExpiresAt > now) {
      return res.status(409).json({
        success: false,
        error: 'retry_in_progress',
        message: 'Cannot purge a dead-letter message while a replay is actively in progress.'
      });
    }

    // Tombstone v2 row so bridge redelivery cannot resurrect it.
    const tombstoned = await DeadLetterModel.findOneAndUpdate(
      {
        _id: id,
        projectId: owned.projectId,
        schemaVersion: EVENT_SCHEMA_VERSION,
        $or: [
          { status: { $in: ['pending', 'replayed', 'purged'] } },
          { status: 'retrying', claimExpiresAt: { $lte: now } }
        ]
      },
      {
        $set: {
          status: 'purged',
          replayable: false,
          claimToken: null,
          claimExpiresAt: null,
          updatedAt: now
        }
      },
      { returnDocument: 'after' }
    ).lean();

    if (!tombstoned) {
      return res.status(409).json({
        success: false,
        error: 'retry_in_progress',
        message: 'Cannot purge a dead-letter message while a replay is actively in progress.'
      });
    }

    return res.status(200).json({ success: true, status: 'purged', message: 'Message purged and tombstoned.' });
  } catch (error: any) {
    console.error('❌ Failed to purge DLQ message:', error?.name || 'Error');
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to purge dead-letter message.' });
  }
});

export { analyticsRouter };
