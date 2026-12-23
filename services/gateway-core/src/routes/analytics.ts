import { Router, type Request, type Response } from 'express';
import mongoose from 'mongoose';

import { publishThreatLog } from '../config/queue.js';
import { telemetryTenantRateLimiter } from '../middleware/rateLimiter.js';
import { requireAuth, type AuthRequest } from '../middleware/requireAuth.js';
import { resolveProjectMiddleware } from '../middleware/resolveProject.js';
import { DeadLetterModel } from '../models/deadLetter.js';
import { ProjectModel } from '../models/project.js';
import { ThreatLogModel } from '../models/threatLog.js';
import { latencyTracker } from '../utils/latencyTracker.js';

const analyticsRouter = Router();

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
    });

    if (!project) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'You do not have access rights to this project context.'
      });
    }

    const logs = await ThreatLogModel.find({ projectId })
      .sort({ createdAt: -1 })
      .limit(50);

    const totalBlocks = await ThreatLogModel.countDocuments({ projectId });
    const criticalCount = await ThreatLogModel.countDocuments({
      projectId,
      severity: { $in: ['CRITICAL', 'HIGH', 'critical', 'high'] }
    });
    const highCount = await ThreatLogModel.countDocuments({
      projectId,
      severity: { $in: ['HIGH', 'high'] }
    });
    const tripwireBlocks = await ThreatLogModel.countDocuments({
      projectId,
      $or: [
        { attackVector: /sql|xss|traversal|tripwire/i },
        { summary: /sql|xss|traversal|tripwire/i },
        { category: /injection|xss|traversal/i },
        { rule: /sql|xss|traversal|tripwire/i },
        { action: 'block' }
      ]
    });

    const overhead = latencyTracker.getQuantiles();

    return res.status(200).json({
      totalBlocks,
      criticalCount,
      highCount,
      tripwireCount: tripwireBlocks,
      tripwireBlocks,
      overhead: {
        p50: overhead.p50,
        p95: overhead.p95,
        p99: overhead.p99,
        sampleCount: overhead.sampleCount,
      },
      logs
    });
  } catch (error: any) {
    console.error('❌ Failed to fetch telemetry statistics:', error.message);
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to retrieve real-time analytics telemetry data.'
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

      let normalizedEndpoint = '';
      if (endpoint !== undefined) {
        if (typeof endpoint !== 'string' || endpoint.length > MAX_TELEMETRY_ENDPOINT_LEN) {
          return res.status(400).json({
            error: 'Bad Request',
            message: `Telemetry endpoint must be a string up to ${MAX_TELEMETRY_ENDPOINT_LEN} characters.`
          });
        }
        normalizedEndpoint = endpoint;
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

      let normalizedTimestamp = new Date().toISOString();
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
        normalizedTimestamp = timestamp;
      }

      if (reportedClientIp !== undefined) {
        if (typeof reportedClientIp !== 'string' || reportedClientIp.length > MAX_TELEMETRY_CLIENT_IP_LEN) {
          return res.status(400).json({
            error: 'Bad Request',
            message: `Telemetry clientIp must be a string up to ${MAX_TELEMETRY_CLIENT_IP_LEN} characters.`
          });
        }
      }

      let normalizedRawBody = '{}';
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

      // Derive clientIp from verified gateway connection metadata; treat caller-supplied value
      // strictly as untrusted reported metadata.
      const verifiedClientIp = (req as any).clientIp || req.ip || req.socket.remoteAddress || 'unknown-client';

      const telemetryPayload = {
        projectId,
        clientIp: verifiedClientIp,
        ...(typeof reportedClientIp === 'string' && reportedClientIp.trim() !== ''
          ? { reportedClientIp: reportedClientIp.trim() }
          : {}),
        endpoint: normalizedEndpoint,
        method: normalizedMethod,
        timestamp: normalizedTimestamp,
        rawBody: normalizedRawBody
      };

      await publishThreatLog(telemetryPayload);

      return res.status(202).json({
        success: true,
        message: 'Telemetry packet queued for asynchronous auditing.',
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

analyticsRouter.get('/dlq', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const owned = await verifyOwnedProject(req, res);
    if (!owned) return;

    const logs = await DeadLetterModel.find({ projectId: owned.projectId }).sort({ createdAt: -1 }).limit(50);
    return res.status(200).json(logs);
  } catch (error: any) {
    console.error('❌ Failed to fetch DLQ messages:', error.message);
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to retrieve Dead-Letter logs.' });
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

    // Scope lookup strictly to the authenticated owner's projectId
    const doc = await DeadLetterModel.findOne({ _id: id, projectId: owned.projectId });
    if (!doc) {
      return res.status(404).json({ error: 'Not Found', message: 'Dead-letter message not found.' });
    }

    // Phase 1.1 (R02): fail closed without publishing or deleting until confirmed
    // broker delivery and idempotency are implemented in Phase 5.
    return res.status(503).json({
      success: false,
      error: 'retry_unavailable',
      message: 'DLQ retry is temporarily disabled pending confirmed broker delivery (Phase 5). Message retained.'
    });
  } catch (error: any) {
    console.error('❌ Failed to validate DLQ retry request:', error.message);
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

    // Atomic delete scoped strictly to the authenticated owner's projectId
    const doc = await DeadLetterModel.findOneAndDelete({ _id: id, projectId: owned.projectId });
    if (!doc) {
      return res.status(404).json({ error: 'Not Found', message: 'Dead-letter message not found.' });
    }

    return res.status(200).json({ success: true, message: 'Message purged successfully.' });
  } catch (error: any) {
    console.error('❌ Failed to purge DLQ message:', error.message);
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to purge dead-letter message.' });
  }
});

export { analyticsRouter };
