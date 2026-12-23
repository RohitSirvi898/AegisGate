import type { NextFunction, Request, Response } from 'express';

import { ProjectModel } from '../models/project.js';
import { extractSingleApiKey, formatMaskedKeyId, negativeKeyCache } from '../utils/apiKeys.js';
import { parsePersistedCachePolicy, type PublicCacheRoute } from '../utils/cachePolicy.js';
import { sendGatewayError } from '../utils/errors.js';

const KEY_LOOKUP_TIMEOUT_MS = 2000;

function parseBoundedLookupCap(): number {
  const raw = process.env.MAX_CONCURRENT_KEY_LOOKUPS;
  if (raw === undefined || raw.trim() === '') return 64;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error('FATAL: MAX_CONCURRENT_KEY_LOOKUPS must be a positive integer between 1 and 1024.');
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 1024) {
    throw new Error('FATAL: MAX_CONCURRENT_KEY_LOOKUPS must be a positive integer between 1 and 1024.');
  }
  return parsed;
}

const MAX_CONCURRENT_KEY_LOOKUPS = parseBoundedLookupCap();

let activeLookups = 0;

export function getActiveKeyLookupCount(): number {
  return activeLookups;
}

export interface ResolvedProjectContext {
  projectId: string;
  projectName: string;
  apiKeyId: string;
  apiKeyVersion: number;
  targetUrl: string;
  publicCacheRoutes: PublicCacheRoute[];
  cacheRevision: string;
  dryRun: boolean;
  enableLLMAudit: boolean;
  slackWebhookUrl: string;
  discordWebhookUrl: string;
}

/**
 * Single authoritative API-key resolver shared by the data-plane proxy and POST /api/v1/analytics/telemetry.
 * Always queries MongoDB by SHA-256 digest for immediate revocation/config consistency (no positive Redis auth cache).
 */
export async function resolveProjectMiddleware(req: Request, res: Response, next: NextFunction): Promise<void> {
  const extracted = extractSingleApiKey(req);
  if (!extracted.ok) {
    sendGatewayError(res, 401, 'invalid_or_missing_credentials', req, {
      rule: `api_key.${extracted.reason}`
    });
    return;
  }

  const { keyHash } = extracted;

  if (negativeKeyCache.has(keyHash)) {
    sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
    return;
  }

  if (activeLookups >= MAX_CONCURRENT_KEY_LOOKUPS) {
    sendGatewayError(res, 503, 'auth_backend_unavailable', req);
    return;
  }

  activeLookups++;
  try {
    const query = ProjectModel.findOne({ apiKeyHash: keyHash, apiKeyStatus: 'active' })
      .select('_id projectName targetUrl publicCacheRoutes cacheRevision dryRun enableLLMAudit slackWebhookUrl discordWebhookUrl apiKeyPrefix apiKeyLast4 apiKeyStatus apiKeyVersion');

    const project = typeof (query as any).maxTimeMS === 'function'
      ? await (query as any).maxTimeMS(KEY_LOOKUP_TIMEOUT_MS).lean()
      : await query.lean();

    if (!project) {
      negativeKeyCache.add(keyHash);
      sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
      return;
    }

    const projectId = String(project._id);
    const apiKeyId = formatMaskedKeyId(project.apiKeyPrefix, project.apiKeyLast4);
    const apiKeyVersion = typeof project.apiKeyVersion === 'number' ? project.apiKeyVersion : 1;
    const parsedPolicy = parsePersistedCachePolicy(project.publicCacheRoutes, project.cacheRevision);

    const context: ResolvedProjectContext = {
      projectId,
      projectName: String(project.projectName || ''),
      apiKeyId,
      apiKeyVersion,
      targetUrl: String(project.targetUrl || ''),
      publicCacheRoutes: parsedPolicy ? parsedPolicy.routes : [],
      cacheRevision: parsedPolicy ? parsedPolicy.revision : '',
      dryRun: typeof project.dryRun === 'boolean' ? project.dryRun : true,
      enableLLMAudit: typeof project.enableLLMAudit === 'boolean' ? project.enableLLMAudit : true,
      slackWebhookUrl: String(project.slackWebhookUrl || ''),
      discordWebhookUrl: String(project.discordWebhookUrl || '')
    };

    (req as any).resolvedProject = context;
    (req as any).projectId = context.projectId;
    (req as any).apiKeyId = context.apiKeyId;
    (req as any).apiKeyVersion = context.apiKeyVersion;
    (req as any).targetUrl = context.targetUrl;
    (req as any).publicCacheRoutes = context.publicCacheRoutes;
    (req as any).cacheRevision = context.cacheRevision;
    (req as any).dryRun = context.dryRun;
    (req as any).enableLLMAudit = context.enableLLMAudit;
    (req as any).slackWebhookUrl = context.slackWebhookUrl;
    (req as any).discordWebhookUrl = context.discordWebhookUrl;

    next();
  } catch (err: any) {
    // Do NOT cache backend failures in negative cache; never log credential values or DB filters.
    console.error('[Project Resolution Backend Error]:', err?.name || 'Error');
    sendGatewayError(res, 503, 'auth_backend_unavailable', req);
  } finally {
    activeLookups = Math.max(0, activeLookups - 1);
  }
}
