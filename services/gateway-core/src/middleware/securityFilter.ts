import type { NextFunction, Request, Response } from 'express';

import { publishThreatLog } from '../config/queue.js';
import { sendGatewayError } from '../utils/errors.js';
import { getClientIp } from '../utils/ip.js';
import { isAdminPath, isAnalyticsPath } from '../utils/routes.js';
import { isScannableContentType, MAX_INGRESS_BODY_BYTES } from './ingressBody.js';
import { recordAbuseEvent } from './ipJail.js';

// Regex tripwire patterns detecting signature SQL injection and XSS exploit vectors.
// Note: bare `--` was removed in Phase 3 to avoid false positives on UUIDs, CLI flags, and CSS tokens.
const THREAT_PATTERNS: { name: string; regex: RegExp }[] = [
  { name: 'XSS Script Tag', regex: /<\/?script\b[^>]*>/i },
  { name: 'SQL Injection Boolean Bypass', regex: /'\s*OR\s+['"]?\w+['"]?\s*=\s*['"]?\w+/i },
  { name: 'SQL Injection OR 1=1', regex: /\bOR\s+['"]?1['"]?\s*=\s*['"]?1/i },
  { name: 'SQL Injection UNION SELECT', regex: /\bUNION\s+(?:ALL\s+)?SELECT\b/i },
  { name: 'SQL Block Comment', regex: /\/\*[\s\S]*?\*\// }
];

const MAX_DECODE_PASSES = 2;

export function safeBoundedDecode(input: string): string {
  let current = input;
  for (let i = 0; i < MAX_DECODE_PASSES; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      break;
    }
    if (next === current) break;
    current = next;
  }
  return current;
}

function matchThreatPatterns(candidate: string): string | null {
  if (!candidate) return null;
  for (const pattern of THREAT_PATTERNS) {
    if (pattern.regex.test(candidate)) {
      return pattern.name;
    }
  }
  const decoded = safeBoundedDecode(candidate);
  if (decoded !== candidate) {
    for (const pattern of THREAT_PATTERNS) {
      if (pattern.regex.test(decoded)) {
        return pattern.name;
      }
    }
  }
  return null;
}

export const securityFilter = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const targetPath = req.path || req.originalUrl || '';
  if (isAdminPath(targetPath) || isAnalyticsPath(targetPath)) {
    return next();
  }

  try {
    const clientIp = (req as any).clientIp || getClientIp(req);
    (req as any).clientIp = clientIp;

    // 1. Scan path independently
    const rawUrl = req.originalUrl || req.url || '';
    const qIndex = rawUrl.indexOf('?');
    const pathPart = qIndex >= 0 ? rawUrl.slice(0, qIndex) : rawUrl;
    const queryPart = qIndex >= 0 ? rawUrl.slice(qIndex + 1) : '';

    // 2. Gather scannable body independently
    let bodyStr = '';
    const rawBuf: Buffer | undefined = (req as any).rawBodyBuffer;
    if (rawBuf && rawBuf.length > MAX_INGRESS_BODY_BYTES) {
      sendGatewayError(res, 413, 'payload_too_large', req);
      return;
    }

    if (typeof (req as any).rawBody === 'string' && (req as any).rawBody.length > 0) {
      if (isScannableContentType(req.headers['content-type'])) {
        bodyStr = (req as any).rawBody;
      }
    } else if (req.body !== undefined && req.body !== null && isScannableContentType(req.headers['content-type'])) {
      try {
        bodyStr = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
      } catch {
        bodyStr = '';
      }
    }

    if (Buffer.byteLength(bodyStr, 'utf8') > MAX_INGRESS_BODY_BYTES) {
      sendGatewayError(res, 413, 'payload_too_large', req);
      return;
    }

    // Independently check path, query string, and scannable body so a benign body never masks a malicious query/path.
    const queryFallback = !queryPart && req.query && Object.keys(req.query).length > 0
      ? JSON.stringify(req.query)
      : queryPart;

    const matchedThreat =
      matchThreatPatterns(pathPart) ||
      matchThreatPatterns(queryFallback) ||
      matchThreatPatterns(bodyStr);

    if (matchedThreat) {
      // Reuse project identity already resolved by resolveProjectMiddleware; no second key or Redis lookup.
      const finalProjectId = (req as any).projectId || 'aegis_default_project';
      const slackWebhookUrl = (req as any).slackWebhookUrl || '';
      const discordWebhookUrl = (req as any).discordWebhookUrl || '';

      recordAbuseEvent(clientIp, 1).catch((err) => {
        console.error('[Abuse Scoring Background Error]:', err?.message || err);
      });

      setImmediate(() => {
        publishThreatLog({
          projectId: finalProjectId,
          clientIp,
          endpoint: rawUrl,
          method: req.method,
          timestamp: new Date().toISOString(),
          rawBody: bodyStr || queryFallback || pathPart,
          attackVector: matchedThreat,
          severity: 'HIGH',
          summary: `Request blocked by AegisGate Security Filter regex match: ${matchedThreat}`,
          slackWebhookUrl,
          discordWebhookUrl
        }).catch((err) => {
          console.error('[Background Threat Publish Fault]:', err);
        });
      });

      sendGatewayError(res, 403, 'request_blocked', req);
      return;
    }

    return next();
  } catch (error: any) {
    console.error('[Security Filter Internal Fault - Fail-Closed]:', error?.message || error);
    sendGatewayError(res, 503, 'upstream_unavailable', req);
    return;
  }
};

export { securityFilter as aiFirewall };
