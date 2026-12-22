import crypto from 'node:crypto';

import { Router, type Response } from 'express';
import mongoose from 'mongoose';

import { redisClient } from '../config/redis.js';
import { requireAuth, type AuthRequest } from '../middleware/requireAuth.js';
import { ProjectModel } from '../models/project.js';
import { validateTargetUrlWithDns, validateWebhookUrl } from '../utils/ssrf.js';

const projectsRouter = Router();

projectsRouter.post('/', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const { targetUrl, dryRun, enableLLMAudit, slackWebhookUrl, discordWebhookUrl } = req.body ?? {};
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

    const apiKey = `ag_live_${crypto.randomBytes(24).toString('hex')}`;

    const newProject = new ProjectModel({
      projectName: nameInput.trim(),
      developerId: new mongoose.Types.ObjectId(String(req.user!.userId)),
      apiKey,
      targetUrl: validatedTargetUrl,
      dryRun: typeof dryRun === 'boolean' ? dryRun : true,
      enableLLMAudit: typeof enableLLMAudit === 'boolean' ? enableLLMAudit : true,
      slackWebhookUrl: slackCheck.normalized,
      discordWebhookUrl: discordCheck.normalized
    });

    await newProject.save();

    return res.status(201).json(newProject);
  } catch (error: any) {
    console.error('❌ Failed to provision project:', error.message);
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

    const { targetUrl, dryRun, enableLLMAudit, slackWebhookUrl, discordWebhookUrl } = req.body ?? {};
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

    const project = await ProjectModel.findOne({
      _id: id,
      developerId: new mongoose.Types.ObjectId(String(req.user!.userId))
    });

    if (!project) {
      return res.status(404).json({ error: 'Not Found', message: 'Project not found or access denied.' });
    }

    if (typeof nameInput === 'string' && nameInput.trim() !== '') {
      project.projectName = nameInput.trim();
    }
    if (nextTargetUrl !== undefined) {
      project.targetUrl = nextTargetUrl;
    }
    if (typeof dryRun === 'boolean') {
      project.dryRun = dryRun;
    }
    if (typeof enableLLMAudit === 'boolean') {
      project.enableLLMAudit = enableLLMAudit;
    }
    if (nextSlackWebhook !== undefined) {
      project.slackWebhookUrl = nextSlackWebhook;
    }
    if (nextDiscordWebhook !== undefined) {
      project.discordWebhookUrl = nextDiscordWebhook;
    }

    await project.save();

    try {
      await redisClient.del(`project:${project.apiKey}`);
    } catch (redisErr: any) {
      console.error('[Redis Cache Invalidation Error]:', redisErr.message);
    }

    return res.status(200).json(project);
  } catch (error: any) {
    console.error('❌ Failed to update project:', error.message);
    return res.status(500).json({ error: 'Internal Server Error', message: 'Failed to update project settings.' });
  }
});

projectsRouter.get('/', requireAuth, async (req: AuthRequest, res: Response) => {
  try {
    const userId = new mongoose.Types.ObjectId(String(req.user!.userId));
    const projects = await ProjectModel.find({ developerId: userId });
    return res.status(200).json(projects);
  } catch (error: any) {
    console.error('❌ Failed to fetch user projects:', error.message);
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to retrieve projects list.'
    });
  }
});

export { projectsRouter };
