import { Router, type Response } from 'express';
import mongoose from 'mongoose';

import { requireAuth, type AuthRequest } from '../middleware/requireAuth.js';
import { ProjectModel, toPublicProjectDto } from '../models/project.js';
import { generateApiKey, negativeKeyCache } from '../utils/apiKeys.js';
import { generateCacheRevision, validatePublicCacheRoutes } from '../utils/cachePolicy.js';
import { validateTargetUrlWithDns, validateWebhookUrl } from '../utils/ssrf.js';

const projectsRouter = Router();

function setNoStore(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

projectsRouter.post('/', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const {
      targetUrl,
      dryRun,
      enableLLMAudit,
      slackWebhookUrl,
      discordWebhookUrl,
      publicCacheRoutes
    } = req.body ?? {};
    const nameInput = req.body?.projectName || req.body?.name;

    if (!nameInput || typeof nameInput !== 'string' || nameInput.trim() === '') {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Project name is required and must be a valid non-empty string.'
      });
    }

    if (targetUrl !== undefined && typeof targetUrl !== 'string') {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Target URL must be a string.'
      });
    }

    let validatedTargetUrl = '';
    if (typeof targetUrl === 'string' && targetUrl.trim() !== '') {
      const targetCheck = await validateTargetUrlWithDns(targetUrl.trim());
      if (!targetCheck.valid) {
        return res.status(400).json({
          error: 'Bad Request',
          message: targetCheck.reason
        });
      }
      validatedTargetUrl = targetCheck.canonicalUrl || targetUrl.trim();
    }

    const cachePolicyCheck = validatePublicCacheRoutes(publicCacheRoutes, validatedTargetUrl);
    if (!cachePolicyCheck.valid) {
      return res.status(400).json({
        error: 'Bad Request',
        message: cachePolicyCheck.reason
      });
    }

    const slackCheck = validateWebhookUrl(slackWebhookUrl, 'slack');
    if (!slackCheck.valid) {
      return res.status(400).json({
        error: 'Bad Request',
        message: slackCheck.reason
      });
    }

    const discordCheck = validateWebhookUrl(discordWebhookUrl, 'discord');
    if (!discordCheck.valid) {
      return res.status(400).json({
        error: 'Bad Request',
        message: discordCheck.reason
      });
    }

    const generated = generateApiKey();
    const now = new Date();

    const newProject = new ProjectModel({
      projectName: nameInput.trim(),
      developerId: new mongoose.Types.ObjectId(String(req.user!.userId)),
      apiKeyHash: generated.keyHash,
      apiKeyPrefix: generated.keyPrefix,
      apiKeyLast4: generated.keyLast4,
      apiKeyStatus: 'active',
      apiKeyVersion: 1,
      apiKeyCreatedAt: now,
      targetUrl: validatedTargetUrl,
      publicCacheRoutes: cachePolicyCheck.routes,
      cacheRevision: generateCacheRevision(),
      dryRun: typeof dryRun === 'boolean' ? dryRun : true,
      enableLLMAudit: typeof enableLLMAudit === 'boolean' ? enableLLMAudit : true,
      slackWebhookUrl: slackCheck.normalized,
      discordWebhookUrl: discordCheck.normalized
    });

    await newProject.save();
    negativeKeyCache.delete(generated.keyHash);

    setNoStore(res);
    return res.status(201).json({
      project: toPublicProjectDto(newProject),
      apiKey: generated.rawKey
    });
  } catch (error: any) {
    console.error('❌ Failed to provision project:', error?.name || 'Error');
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to provision a new project and secure API key.'
    });
  }
});

projectsRouter.put('/:id', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id || typeof id !== 'string' || !mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: 'Bad Request', message: 'Invalid project ID format.' });
    }

    const developerId = new mongoose.Types.ObjectId(String(req.user!.userId));

    // Check ownership BEFORE DNS/target/policy validation to avoid side channels.
    const project = await ProjectModel.findOne({ _id: id, developerId });
    if (!project) {
      return res.status(404).json({ error: 'Not Found', message: 'Project not found or access denied.' });
    }

    const {
      targetUrl,
      dryRun,
      enableLLMAudit,
      slackWebhookUrl,
      discordWebhookUrl,
      publicCacheRoutes
    } = req.body ?? {};
    const nameInput = req.body?.projectName || req.body?.name;

    if (targetUrl !== undefined && typeof targetUrl !== 'string') {
      return res.status(400).json({ error: 'Bad Request', message: 'Target URL must be a string.' });
    }

    let nextTargetUrl: string | undefined;
    if (targetUrl !== undefined) {
      if (targetUrl.trim() === '') {
        nextTargetUrl = '';
      } else {
        const targetCheck = await validateTargetUrlWithDns(targetUrl.trim());
        if (!targetCheck.valid) {
          return res.status(400).json({ error: 'Bad Request', message: targetCheck.reason });
        }
        nextTargetUrl = targetCheck.canonicalUrl || targetUrl.trim();
      }
    }

    const currentTargetUrl = String(project.targetUrl || '');
    const effectiveTargetUrl = nextTargetUrl !== undefined ? nextTargetUrl : currentTargetUrl;
    const targetChanged = nextTargetUrl !== undefined && nextTargetUrl !== currentTargetUrl;

    const policySupplied = Object.prototype.hasOwnProperty.call(req.body ?? {}, 'publicCacheRoutes');
    let nextCacheRoutes = project.publicCacheRoutes;
    if (policySupplied) {
      const policyCheck = validatePublicCacheRoutes(publicCacheRoutes, effectiveTargetUrl);
      if (!policyCheck.valid) {
        return res.status(400).json({ error: 'Bad Request', message: policyCheck.reason });
      }
      nextCacheRoutes = policyCheck.routes;
    } else if (targetChanged) {
      // Changing target (including A->B->A) clears policy unless a new valid policy was explicitly supplied.
      nextCacheRoutes = [];
    }

    let nextSlackWebhook: string | undefined;
    if (slackWebhookUrl !== undefined) {
      const slackCheck = validateWebhookUrl(slackWebhookUrl, 'slack');
      if (!slackCheck.valid) {
        return res.status(400).json({ error: 'Bad Request', message: slackCheck.reason });
      }
      nextSlackWebhook = slackCheck.normalized;
    }

    let nextDiscordWebhook: string | undefined;
    if (discordWebhookUrl !== undefined) {
      const discordCheck = validateWebhookUrl(discordWebhookUrl, 'discord');
      if (!discordCheck.valid) {
        return res.status(400).json({ error: 'Bad Request', message: discordCheck.reason });
      }
      nextDiscordWebhook = discordCheck.normalized;
    }

    const cacheAffectingChange = targetChanged || policySupplied;
    const setFields: Record<string, unknown> = {};

    if (typeof nameInput === 'string' && nameInput.trim() !== '') {
      setFields.projectName = nameInput.trim();
    }
    if (nextTargetUrl !== undefined) {
      setFields.targetUrl = nextTargetUrl;
    }
    if (typeof dryRun === 'boolean') {
      setFields.dryRun = dryRun;
    }
    if (typeof enableLLMAudit === 'boolean') {
      setFields.enableLLMAudit = enableLLMAudit;
    }
    if (nextSlackWebhook !== undefined) {
      setFields.slackWebhookUrl = nextSlackWebhook;
    }
    if (nextDiscordWebhook !== undefined) {
      setFields.discordWebhookUrl = nextDiscordWebhook;
    }
    if (cacheAffectingChange) {
      setFields.publicCacheRoutes = nextCacheRoutes;
      setFields.cacheRevision = generateCacheRevision();
    }

    // Credential fields & client-supplied cacheRevision are intentionally ignored.
    if (cacheAffectingChange && typeof (ProjectModel as any).findOneAndUpdate === 'function') {
      const currentRevision = typeof project.cacheRevision === 'string' ? project.cacheRevision : '';
      // R27: Support legacy projects whose persisted cacheRevision is missing, empty, or unusable
      // without overwriting a concurrently modified target or policy.
      const revisionFilter = currentRevision && /^[0-9a-f]{32}$/.test(currentRevision)
        ? { _id: id, developerId, cacheRevision: currentRevision }
        : {
            _id: id,
            developerId,
            $or: [
              { cacheRevision: { $exists: false } },
              { cacheRevision: '' },
              { cacheRevision: null },
              { cacheRevision: { $not: /^[0-9a-f]{32}$/ } }
            ]
          };
      const updated = await ProjectModel.findOneAndUpdate(
        revisionFilter,
        { $set: setFields },
        { returnDocument: 'after', runValidators: true }
      );
      if (!updated) {
        return res.status(409).json({
          error: 'conflict',
          message: 'Project cache policy or target was concurrently modified. Please retry.'
        });
      }
      return res.status(200).json(toPublicProjectDto(updated));
    }

    Object.assign(project, setFields);
    await project.save();
    return res.status(200).json(toPublicProjectDto(project));
  } catch (error: any) {
    console.error('❌ Failed to update project:', error?.name || 'Error');
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to update project settings.' });
  }
});

projectsRouter.post('/:id/rotate-key', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id || typeof id !== 'string' || !mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: 'Bad Request', message: 'Invalid project ID format.' });
    }

    const rawExpectedVersion = req.body?.expectedVersion;
    let expectedVersion: number | undefined;
    if (rawExpectedVersion !== undefined) {
      if (typeof rawExpectedVersion !== 'number' || !Number.isInteger(rawExpectedVersion) || rawExpectedVersion < 1) {
        return res.status(400).json({ error: 'Bad Request', message: 'expectedVersion must be a positive integer.' });
      }
      expectedVersion = rawExpectedVersion;
    }

    const developerId = new mongoose.Types.ObjectId(String(req.user!.userId));
    const existing = await ProjectModel.findOne({ _id: id, developerId }).select('apiKeyVersion').lean();
    if (!existing) {
      return res.status(404).json({ error: 'Not Found', message: 'Project not found or access denied.' });
    }

    const currentVersion = typeof existing.apiKeyVersion === 'number' ? existing.apiKeyVersion : 1;
    if (expectedVersion !== undefined && expectedVersion !== currentVersion) {
      return res.status(409).json({
        error: 'conflict',
        message: 'API key version conflict. Reload the project and retry.'
      });
    }

    const generated = generateApiKey();
    const now = new Date();

    const updated = await ProjectModel.findOneAndUpdate(
      { _id: id, developerId, apiKeyVersion: currentVersion },
      {
        $set: {
          apiKeyHash: generated.keyHash,
          apiKeyPrefix: generated.keyPrefix,
          apiKeyLast4: generated.keyLast4,
          apiKeyStatus: 'active',
          apiKeyRotatedAt: now,
          apiKeyRevokedAt: null,
          cacheRevision: generateCacheRevision()
        },
        $inc: { apiKeyVersion: 1 }
      },
      { returnDocument: 'after' }
    );

    if (!updated) {
      return res.status(409).json({
        error: 'conflict',
        message: 'API key was concurrently modified. Please retry.'
      });
    }

    negativeKeyCache.delete(generated.keyHash);

    setNoStore(res);
    return res.status(200).json({
      project: toPublicProjectDto(updated),
      apiKey: generated.rawKey
    });
  } catch (error: any) {
    if (error?.code === 11000) {
      return res.status(409).json({
        error: 'conflict',
        message: 'API key collision detected. Please retry.'
      });
    }
    console.error('❌ Failed to rotate project API key:', error?.name || 'Error');
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to rotate API key.' });
  }
});

projectsRouter.post('/:id/revoke-key', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id || typeof id !== 'string' || !mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: 'Bad Request', message: 'Invalid project ID format.' });
    }

    const rawExpectedVersion = req.body?.expectedVersion;
    let expectedVersion: number | undefined;
    if (rawExpectedVersion !== undefined) {
      if (typeof rawExpectedVersion !== 'number' || !Number.isInteger(rawExpectedVersion) || rawExpectedVersion < 1) {
        return res.status(400).json({ error: 'Bad Request', message: 'expectedVersion must be a positive integer.' });
      }
      expectedVersion = rawExpectedVersion;
    }

    const developerId = new mongoose.Types.ObjectId(String(req.user!.userId));
    const existing = await ProjectModel.findOne({ _id: id, developerId });
    if (!existing) {
      return res.status(404).json({ error: 'Not Found', message: 'Project not found or access denied.' });
    }

    const currentVersion = typeof existing.apiKeyVersion === 'number' ? existing.apiKeyVersion : 1;
    if (expectedVersion !== undefined && expectedVersion !== currentVersion) {
      return res.status(409).json({
        error: 'conflict',
        message: 'API key version conflict. Reload the project and retry.'
      });
    }

    if (existing.apiKeyStatus === 'revoked') {
      setNoStore(res);
      return res.status(200).json({ project: toPublicProjectDto(existing) });
    }

    const now = new Date();
    const updated = await ProjectModel.findOneAndUpdate(
      { _id: id, developerId, apiKeyVersion: currentVersion },
      {
        $set: {
          apiKeyStatus: 'revoked',
          apiKeyRevokedAt: now,
          cacheRevision: generateCacheRevision()
        },
        $unset: {
          apiKeyHash: ''
        },
        $inc: { apiKeyVersion: 1 }
      },
      { returnDocument: 'after' }
    );

    if (!updated) {
      const latest = await ProjectModel.findOne({ _id: id, developerId });
      if (latest && latest.apiKeyStatus === 'revoked' && expectedVersion === undefined) {
        setNoStore(res);
        return res.status(200).json({ project: toPublicProjectDto(latest) });
      }
      return res.status(409).json({
        error: 'conflict',
        message: 'API key was concurrently modified. Please retry.'
      });
    }

    setNoStore(res);
    return res.status(200).json({ project: toPublicProjectDto(updated) });
  } catch (error: any) {
    console.error('❌ Failed to revoke project API key:', error?.name || 'Error');
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to revoke API key.' });
  }
});

projectsRouter.get('/', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const userId = new mongoose.Types.ObjectId(String(req.user!.userId));
    const projects = await ProjectModel.find({ developerId: userId });
    return res.status(200).json(projects.map((p) => toPublicProjectDto(p)));
  } catch (error: any) {
    console.error('❌ Failed to fetch user projects:', error?.name || 'Error');
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to retrieve projects list.'
    });
  }
});

export { projectsRouter };
