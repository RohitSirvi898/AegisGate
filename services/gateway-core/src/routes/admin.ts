import { Router, type Response } from 'express';

import { getAllCircuitBreakers } from '../middleware/circuitBreaker.js';
import { getJailedIpsStrict, unbanIpStrict, validateJailIpIdentity } from '../middleware/ipJail.js';
import { requireAuth, requireOperator, type AuthRequest } from '../middleware/requireAuth.js';
import { getOrSetRequestId } from '../utils/errors.js';
import { latencyTracker } from '../utils/latencyTracker.js';
import { sanitizeAuditPath } from '../utils/routes.js';

const adminRouter = Router();

function logAdminAction(
  req: AuthRequest,
  res: Response,
  details: {
    action: string;
    outcome: 'allowed' | 'not_found' | 'invalid_input' | 'error';
    statusCode: number;
    target?: string;
    reason?: string;
  }
): void {
  const requestId = getOrSetRequestId(req, res).slice(0, 128);
  const entry = {
    event: 'admin_action',
    action: details.action,
    outcome: details.outcome,
    statusCode: details.statusCode,
    actorUserId: req.user?.userId || 'unknown',
    actorRole: req.user?.role || 'unknown',
    target: details.target ? details.target.slice(0, 64) : undefined,
    reason: details.reason,
    method: req.method,
    path: sanitizeAuditPath(req.baseUrl + req.path || req.path),
    requestId,
    timestamp: new Date().toISOString()
  };
  if (details.outcome === 'allowed') {
    console.log(JSON.stringify(entry));
  } else {
    console.warn(JSON.stringify(entry));
  }
}

// Centrally enforce verified identity and DB-authoritative operator role for all admin routes & aliases
adminRouter.use(requireAuth, requireOperator);

adminRouter.get(['/jailed-ips', '/jail'], async (req: AuthRequest, res: Response) => {
  try {
    const { items: jailedIps, truncated } = await getJailedIpsStrict();
    logAdminAction(req, res, {
      action: 'list_jailed_ips',
      outcome: 'allowed',
      statusCode: 200,
      target: `count=${jailedIps.length}${truncated ? ',truncated=true' : ''}`
    });
    return res.status(200).json({
      success: true,
      jailedIps,
      truncated
    });
  } catch (err: any) {
    console.error('❌ Failed to retrieve jailed IPs:', err?.message || err);
    logAdminAction(req, res, {
      action: 'list_jailed_ips',
      outcome: 'error',
      statusCode: 503,
      reason: 'backend_unavailable'
    });
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to retrieve jailed IP addresses.',
      requestId: getOrSetRequestId(req, res)
    });
  }
});

adminRouter.post('/unban', async (req: AuthRequest, res: Response) => {
  const rawIp = req.body?.ip ?? req.body?.clientIp;
  const validation = validateJailIpIdentity(rawIp);
  if (!validation.valid) {
    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'invalid_input',
      statusCode: 400,
      reason: validation.reason
    });
    return res.status(400).json({
      error: 'Bad Request',
      message: validation.reason,
      requestId: getOrSetRequestId(req, res)
    });
  }

  try {
    const unbanned = await unbanIpStrict(validation.normalized);
    if (!unbanned) {
      logAdminAction(req, res, {
        action: 'unban_ip',
        outcome: 'not_found',
        statusCode: 404,
        target: validation.normalized
      });
      return res.status(404).json({
        success: false,
        error: 'not_found',
        message: `Client IP ${validation.normalized} was not in jail.`,
        requestId: getOrSetRequestId(req, res)
      });
    }

    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'allowed',
      statusCode: 200,
      target: validation.normalized
    });
    return res.status(200).json({
      success: true,
      ip: validation.normalized,
      message: `Client IP ${validation.normalized} successfully unbanned.`
    });
  } catch (err: any) {
    console.error('❌ Failed to unban IP:', err?.message || err);
    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'error',
      statusCode: 503,
      target: validation.normalized,
      reason: 'backend_unavailable'
    });
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to unban IP address due to backend unavailability.',
      requestId: getOrSetRequestId(req, res)
    });
  }
});

adminRouter.delete('/jail/:ip', async (req: AuthRequest, res: Response) => {
  const rawParam = req.params.ip;
  const rawIp = Array.isArray(rawParam) ? rawParam[0] : rawParam;
  const validation = validateJailIpIdentity(rawIp);
  if (!validation.valid) {
    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'invalid_input',
      statusCode: 400,
      reason: validation.reason
    });
    return res.status(400).json({
      error: 'Bad Request',
      message: validation.reason,
      requestId: getOrSetRequestId(req, res)
    });
  }

  try {
    const unbanned = await unbanIpStrict(validation.normalized);
    if (!unbanned) {
      logAdminAction(req, res, {
        action: 'unban_ip',
        outcome: 'not_found',
        statusCode: 404,
        target: validation.normalized
      });
      return res.status(404).json({
        success: false,
        error: 'not_found',
        message: `Client IP ${validation.normalized} was not in jail.`,
        requestId: getOrSetRequestId(req, res)
      });
    }

    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'allowed',
      statusCode: 200,
      target: validation.normalized
    });
    return res.status(200).json({
      success: true,
      ip: validation.normalized,
      message: `Client IP ${validation.normalized} successfully unbanned.`
    });
  } catch (err: any) {
    console.error('❌ Failed to unban IP:', err?.message || err);
    logAdminAction(req, res, {
      action: 'unban_ip',
      outcome: 'error',
      statusCode: 503,
      target: validation.normalized,
      reason: 'backend_unavailable'
    });
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to unban IP address due to backend unavailability.',
      requestId: getOrSetRequestId(req, res)
    });
  }
});

adminRouter.get('/metrics', async (req: AuthRequest, res: Response) => {
  try {
    const q = latencyTracker.getQuantiles();
    const hasSamples = q.sampleCount > 0;
    logAdminAction(req, res, {
      action: 'read_metrics',
      outcome: 'allowed',
      statusCode: 200,
      target: `samples=${q.sampleCount}`
    });
    return res.status(200).json({
      success: true,
      latency: {
        p50: hasSamples ? q.p50 : null,
        p95: hasSamples ? q.p95 : null,
        p99: hasSamples ? q.p99 : null,
        sampleCount: q.sampleCount,
        scope: 'total_request_latency_including_upstream'
      }
    });
  } catch (err: any) {
    console.error('❌ Failed to retrieve latency metrics:', err?.name || 'Error');
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to retrieve data-plane latency metrics.',
      requestId: getOrSetRequestId(req, res)
    });
  }
});

adminRouter.get('/circuit-breakers', async (req: AuthRequest, res: Response) => {
  try {
    const breakers = getAllCircuitBreakers();
    logAdminAction(req, res, {
      action: 'list_circuit_breakers',
      outcome: 'allowed',
      statusCode: 200,
      target: `count=${breakers.length}`
    });
    return res.status(200).json({
      success: true,
      circuitBreakers: breakers
    });
  } catch (err: any) {
    console.error('❌ Failed to retrieve circuit breaker status:', err?.message || err);
    logAdminAction(req, res, {
      action: 'list_circuit_breakers',
      outcome: 'error',
      statusCode: 500,
      reason: 'internal_error'
    });
    return res.status(500).json({
      error: 'Internal Server Error',
      message: 'Failed to retrieve circuit breaker metrics.',
      requestId: getOrSetRequestId(req, res)
    });
  }
});

export { adminRouter };
