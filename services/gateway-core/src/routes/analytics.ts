import { Router, type Request, type Response } from 'express';
import mongoose from 'mongoose';

import { publishThreatLog } from '../config/queue.js';
import { redisClient } from '../config/redis.js';
import { requireAuth, type AuthRequest } from '../middleware/requireAuth.js';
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

analyticsRouter.post('/telemetry', async (req: Request, res: Response) => {
  try {
    const apiKeyHeader = (req.headers['x-aegis-api-key'] || req.headers['x-api-key']) as string | undefined;
    if (!apiKeyHeader || typeof apiKeyHeader !== 'string') {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Missing Aegis API Key header.'
      });
    }

    let projectId: string | null = null;
    try {
      const cached = await redisClient.get(`project:${apiKeyHeader}`);
      if (cached) {
        const parsed = JSON.parse(cached);
        projectId = parsed.projectId || null;
      }
    } catch (err: any) {
      console.error('[Telemetry Redis Cache Miss Error]:', err.message);
    }

    if (!projectId) {
      const project = await ProjectModel.findOne({ apiKey: apiKeyHeader });
      if (!project) {
        return res.status(401).json({
          error: 'Unauthorized',
          message: 'Invalid or revoked Aegis API Key.'
        });
      }
      projectId = String(project._id);
      const cachePayload = JSON.stringify({
        targetUrl: project.targetUrl || process.env.UPSTREAM_TARGET_URL || '',
        dryRun: project.dryRun ?? true,
        enableLLMAudit: project.enableLLMAudit ?? true,
        slackWebhookUrl: project.slackWebhookUrl || '',
        discordWebhookUrl: project.discordWebhookUrl || '',
        projectId,
        projectName: project.projectName
      });
      await redisClient.setex(`project:${apiKeyHeader}`, 300, cachePayload).catch(() => {});
    }

    const telemetryPayload = {
      projectId,
      clientIp: req.body.clientIp || req.ip || req.socket.remoteAddress || 'unknown-client',
      endpoint: req.body.endpoint || '',
      method: req.body.method || 'POST',
      timestamp: req.body.timestamp || new Date().toISOString(),
      rawBody: typeof req.body.rawBody === 'string' ? req.body.rawBody : JSON.stringify(req.body.rawBody || {})
    };

    await publishThreatLog(telemetryPayload);

    return res.status(202).json({
      success: true,
      message: 'Telemetry packet queued for asynchronous auditing.',
      projectId
    });
  } catch (error: any) {
    console.error('❌ Failed to ingest analytics telemetry:', error.message);
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to ingest telemetry payload.'
    });
  }
});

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
