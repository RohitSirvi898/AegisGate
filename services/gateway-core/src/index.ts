import './config/env.js';

import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import mongoose from 'mongoose';

import { getJwtConfig } from './config/env.js';
import { initQueue, shutdownQueue } from './config/queue.js';
import { authenticateAndAuthorize } from './middleware/authenticate.js';
import { createCircuitBreakerMiddleware } from './middleware/circuitBreaker.js';
import { ingressBodyMiddleware, ingressFramingCheckMiddleware } from './middleware/ingressBody.js';
import { ipJailMiddleware } from './middleware/ipJail.js';
import { rateLimiter, tenantRateLimiter } from './middleware/rateLimiter.js';
import { resolveProjectMiddleware } from './middleware/resolveProject.js';
import { createResponseCacheMiddleware } from './middleware/responseCache.js';
import { securityFilter } from './middleware/securityFilter.js';
import { forwardToUpstream } from './middleware/upstreamProxy.js';
import { adminRouter } from './routes/admin.js';
import { analyticsRouter } from './routes/analytics.js';
import { authRouter } from './routes/auth.js';
import { projectsRouter } from './routes/projects.js';
import { usersRouter } from './routes/users.js';
import { getOrSetRequestId, requestIdMiddleware, sendGatewayError } from './utils/errors.js';
import { getClientIp, getClientIpFull } from './utils/ip.js';
import { latencyTracker } from './utils/latencyTracker.js';
import { isAmbiguousPath, isReservedNamespacePath, RESERVED_NAMESPACE_PREFIXES } from './utils/routes.js';
import {
  ssrfHttpAgent,
  ssrfHttpsAgent,
  validateTargetUrl,
  type SafeLookupOptions
} from './utils/ssrf.js';

const PORT = process.env.PORT || 8080;

const DEFAULT_CORS_ORIGINS = ['http://localhost:5173', 'http://127.0.0.1:5173'];

export function getAllowedCorsOrigins(): Set<string> {
  const raw = process.env.CORS_ALLOWED_ORIGINS;
  if (!raw || raw.trim() === '') {
    return new Set(DEFAULT_CORS_ORIGINS);
  }
  const origins = raw
    .split(',')
    .map((o) => o.trim())
    .filter((o) => o.length > 0 && o !== '*');
  return new Set(origins.length > 0 ? origins : DEFAULT_CORS_ORIGINS);
}

export interface CreateAppOptions {
  /**
   * TEST-ONLY outbound agent, DNS, and target-validation overrides for isolated local fixture tests.
   * Never populated from environment variables, requests, or persisted tenant settings.
   */
  testHttpAgent?: http.Agent;
  testHttpsAgent?: https.Agent;
  testDnsOptions?: SafeLookupOptions;
  testValidateTarget?: (rawUrl: string) => { valid: boolean; reason?: string; canonicalUrl?: string; protocol?: string; hostname?: string; port?: number };
}

const HOP_BY_HOP_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

const EXACT_STRIP_HEADERS = new Set<string>([
  'forwarded',
  'x-real-ip',
  'x-aegis-api-key',
  'x-api-key',
  'x-shielded-by',
  'expect'
]);

/**
 * R09: Sanitize outgoing request headers BEFORE invoking upstream forwarding.
 */
function sanitizeOutboundProxyHeaders(req: Request, _res: Response, next: NextFunction): void {
  const connectionNominated = new Set<string>();
  const rawConnection = req.headers['connection'];
  if (rawConnection) {
    const connStr = Array.isArray(rawConnection) ? rawConnection.join(',') : rawConnection;
    for (const token of connStr.split(',')) {
      const normalized = token.trim().toLowerCase();
      if (normalized) connectionNominated.add(normalized);
    }
  }

  for (const key of Object.keys(req.headers)) {
    const lower = key.toLowerCase();
    if (lower !== 'transfer-encoding' && (HOP_BY_HOP_HEADERS.has(lower) || connectionNominated.has(lower))) {
      delete req.headers[key];
      continue;
    }
    if (
      EXACT_STRIP_HEADERS.has(lower) ||
      lower.startsWith('x-forwarded-') ||
      lower.startsWith('x-user-')
    ) {
      delete req.headers[key];
    }
  }

  // Reconstruct only verified forwarding metadata from validated connection context.
  const verifiedClientIp = (req as any).clientIpFull || getClientIpFull(req);
  const verifiedProto = req.protocol || 'http';
  const requestId = (req as any).requestId || getOrSetRequestId(req);

  req.headers['x-forwarded-for'] = verifiedClientIp;
  req.headers['x-real-ip'] = verifiedClientIp;
  req.headers['x-forwarded-proto'] = verifiedProto;
  req.headers['x-request-id'] = requestId;
  req.headers['x-shielded-by'] = 'AegisGate-Core';

  const rawBuf: Buffer | undefined = (req as any).rawBodyBuffer;
  if (rawBuf && rawBuf.length > 0) {
    req.headers['content-length'] = String(rawBuf.length);
    delete req.headers['transfer-encoding'];
  } else if (rawBuf && rawBuf.length === 0) {
    delete req.headers['transfer-encoding'];
  }

  next();
}

export function createApp(appOptions?: CreateAppOptions): express.Express {
  const app = express();
  const validateFn = appOptions?.testValidateTarget ?? validateTargetUrl;
  const httpAgent = appOptions?.testHttpAgent ?? ssrfHttpAgent;
  const httpsAgent = appOptions?.testHttpsAgent ?? ssrfHttpsAgent;
  const allowedOrigins = getAllowedCorsOrigins();

  // R44: Capture monotonic arrival timestamp before request-processing middleware.
  // Latency is recorded ONLY after successful data-plane authentication and normal completion.
  app.use((req: Request, _res: Response, next: NextFunction): void => {
    (req as any)._reqStartHr = process.hrtime.bigint();
    next();
  });

  // R21: Apply the dashboard's strict credentialed CORS allowlist ONLY to control-plane/reserved routes.
  const controlPlaneCors = cors({
    origin: (origin, callback) => {
      if (!origin) {
        callback(null, true);
        return;
      }
      callback(null, allowedOrigins.has(origin));
    },
    credentials: true,
    exposedHeaders: ['Retry-After', 'X-Request-Id', 'X-Shielded-By']
  });

  app.use((req: Request, res: Response, next: NextFunction): void => {
    if (isReservedNamespacePath(req.originalUrl || req.url || '')) {
      controlPlaneCors(req, res, next);
      return;
    }
    next();
  });

  app.use(requestIdMiddleware);

  app.use((req: Request, _res: Response, next: NextFunction): void => {
    const fullIp = getClientIpFull(req);
    (req as any).clientIpFull = fullIp;
    (req as any).clientIp = getClientIp(req);
    next();
  });

  // Reject ambiguous/encoded traversal paths before routing or proxying.
  app.use((req: Request, res: Response, next: NextFunction): void => {
    if (isAmbiguousPath(req.originalUrl || req.url || '')) {
      sendGatewayError(res, 400, 'bad_request', req);
      return;
    }
    next();
  });

  // R19: Inexpensive framing and announced-size checks BEFORE Redis/DB dependency calls.
  app.use(ingressFramingCheckMiddleware);
  app.use(ipJailMiddleware);
  app.use(rateLimiter);
  app.use(ingressBodyMiddleware);

  app.use('/api/v1/auth', authRouter);
  app.use('/api/v1/projects', projectsRouter);
  app.use('/api/v1/analytics', analyticsRouter);
  app.use('/api/v1/users', usersRouter);
  app.use('/api/v1/admin', adminRouter);

  // Legacy demo routes: strictly local stubs.
  app.all(
    '/api/v1/payments',
    authenticateAndAuthorize(['operator']),
    securityFilter,
    (_req: Request, res: Response) => {
      res.status(200).json({
        status: 'success',
        demo: true,
        message: 'Legacy payments demo stub (external proxy disabled).',
        data: []
      });
    }
  );

  // Reserve control-plane and demo namespaces so unmatched routes never fall through to the tenant proxy.
  app.use([...RESERVED_NAMESPACE_PREFIXES], (req: Request, res: Response): void => {
    const requestId = getOrSetRequestId(req, res);
    res.status(404).json({
      error: 'not_found',
      requestId
    });
  });

  const validateResolvedTarget = (req: Request, res: Response, next: NextFunction): void => {
    const targetUrl = String((req as any).targetUrl || '');
    if (!targetUrl) {
      sendGatewayError(res, 503, 'upstream_unavailable', req);
      return;
    }

    const ssrfCheck = validateFn(targetUrl);
    if (!ssrfCheck.valid) {
      console.warn(`[SSRF Guard Rejected Target]: ${ssrfCheck.reason}`);
      sendGatewayError(res, 503, 'upstream_unavailable', req);
      return;
    }

    (req as any).targetUrl = ssrfCheck.canonicalUrl || targetUrl;
    next();
  };

  // Phase 4: Build DNS options for pre-hit cache validation (strictly public-only in production).
  const cacheDnsOptions: SafeLookupOptions | undefined = appOptions?.testDnsOptions;

  app.use(
    '/',
    resolveProjectMiddleware,
    // Phase 7A (A09/R44): Record total request latency (including prior middleware, API-key resolution,
    // ingress, and upstream work) ONLY for completed authenticated data-plane requests.
    (req: Request, res: Response, next: NextFunction) => {
      const startHr: bigint | undefined = (req as any)._reqStartHr;
      res.on('finish', () => {
        if (!res.writableFinished || startHr === undefined) return;
        const durationMs = Number(process.hrtime.bigint() - startHr) / 1_000_000;
        latencyTracker.record(durationMs);
      });
      next();
    },
    // R30: Enforce downstream private, no-store on ALL authenticated data-plane responses (including local errors).
    (_req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'private, no-store');
      next();
    },
    tenantRateLimiter,
    validateResolvedTarget,
    securityFilter,
    createResponseCacheMiddleware({ dnsOptions: cacheDnsOptions }),
    createCircuitBreakerMiddleware(),
    sanitizeOutboundProxyHeaders,
    (req: Request, res: Response) => {
      forwardToUpstream(req, res, { httpAgent, httpsAgent });
    }
  );

  app.use((req: Request, res: Response): void => {
    const requestId = getOrSetRequestId(req, res);
    res.status(404).json({
      error: 'not_found',
      requestId
    });
  });

  return app;
}

export async function startServer(): Promise<http.Server> {
  // Validate critical configuration before binding the listener (fails fast on missing/default JWT_SECRET)
  getJwtConfig();

  const app = createApp();
  return app.listen(PORT, async () => {
    console.log(`=================================================`);
    console.log(`🛡️  AegisGate Core Proxy Server running on port: ${PORT}`);
    console.log(`🔐 Dynamic SaaS Multi-Tenant Routing & Edge Auth Engaged`);
    console.log(`⚡ PRD v2.1 Hardened Pipeline Active`);
    console.log(`=================================================`);

    const MONGO_URI = process.env.MONGO_URI || '';
    if (MONGO_URI) {
      try {
        await mongoose.connect(MONGO_URI, {
          serverSelectionTimeoutMS: 5000,
          connectTimeoutMS: 5000,
          socketTimeoutMS: 10000,
          waitQueueTimeoutMS: 5000,
          maxPoolSize: 20
        });
        console.log('💾 Connected to MongoDB dedicated AegisGate database.');
      } catch (err: any) {
        console.error('❌ Failed to connect to MongoDB in Gateway Core:', err?.name || 'Error');
      }
    }

    await initQueue();
  });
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
  startServer()
    .then((server) => {
      let stopping = false;
      const handleShutdown = () => {
        if (stopping) return;
        stopping = true;
        server.close(() => {
          void shutdownQueue(3_000)
            .catch(() => {})
            .finally(() => {
              mongoose.disconnect().catch(() => {}).finally(() => {
                process.exit(0);
              });
            });
        });
        setTimeout(() => process.exit(1), 5_000).unref();
      };
      process.once('SIGTERM', handleShutdown);
      process.once('SIGINT', handleShutdown);
    })
    .catch((err: any) => {
      console.error(err?.message || 'FATAL: Gateway failed to start.');
      process.exit(1);
    });
}
