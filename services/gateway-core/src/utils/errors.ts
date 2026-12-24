import crypto from 'node:crypto';
import { ServerResponse } from 'node:http';

import type { NextFunction, Request, Response } from 'express';

import { isSafeTelemetryRequestId } from './piiScrubber.js';
import { isAuthPath } from './routes.js';
import { recordTelemetryEvent } from './telemetry.js';

export type GatewayErrorCode =
  | 'bad_request'
  | 'invalid_or_missing_credentials'
  | 'ip_jailed'
  | 'request_blocked'
  | 'conflict'
  | 'payload_too_large'
  | 'unsupported_media_type'
  | 'rate_limited'
  | 'upstream_unavailable'
  | 'upstream_saturated'
  | 'auth_backend_unavailable'
  | 'upstream_timeout'
  | 'service_unavailable';

export interface GatewayErrorResponse {
  error: GatewayErrorCode;
  requestId: string;
}

export interface SendGatewayErrorOptions {
  retryAfterSeconds?: number;
  headers?: Record<string, string>;
  rule?: string;
  summary?: string;
  skipTelemetry?: boolean;
}

export const DEFAULT_STATUS_CODES: Record<GatewayErrorCode, number> = {
  bad_request: 400,
  invalid_or_missing_credentials: 401,
  ip_jailed: 403,
  request_blocked: 403,
  conflict: 409,
  payload_too_large: 413,
  unsupported_media_type: 415,
  rate_limited: 429,
  upstream_unavailable: 503,
  upstream_saturated: 503,
  auth_backend_unavailable: 503,
  upstream_timeout: 504,
  service_unavailable: 503
};

const SAFE_REQUEST_ID_REGEX = /^[A-Za-z0-9._-]{1,128}$/;

export function isSafeRequestId(candidate: unknown): candidate is string {
  return typeof candidate === 'string' && SAFE_REQUEST_ID_REGEX.test(candidate) && isSafeTelemetryRequestId(candidate);
}

function isSensitiveTelemetryPath(pathOrUrl: string): boolean {
  if (isAuthPath(pathOrUrl)) return true;
  const lower = pathOrUrl.toLowerCase();
  return lower.includes('/rotate-key') || lower.includes('/revoke-key');
}

export function getOrSetRequestId(req?: Request, res?: Response | ServerResponse): string {
  let requestId: string | undefined;

  if (req) {
    if (isSafeRequestId((req as any).requestId)) {
      requestId = (req as any).requestId;
    } else {
      const rawHeader = req.headers['x-request-id'];
      const candidate = typeof rawHeader === 'string'
        ? rawHeader.trim()
        : Array.isArray(rawHeader) && typeof rawHeader[0] === 'string'
          ? rawHeader[0].trim()
          : '';
      if (isSafeRequestId(candidate)) {
        requestId = candidate;
      }
    }
  }

  if (!requestId && res && !res.headersSent) {
    const existingResHeader = res.getHeader('x-request-id');
    if (isSafeRequestId(existingResHeader)) {
      requestId = existingResHeader;
    }
  }

  if (!requestId) {
    requestId = crypto.randomUUID();
  }

  if (req) {
    (req as any).requestId = requestId;
  }

  if (res && !res.headersSent) {
    res.setHeader('X-Request-Id', requestId);
  }

  return requestId;
}

export function sendGatewayError(
  res: Response | ServerResponse,
  statusCode: number,
  errorCode: GatewayErrorCode,
  req?: Request,
  options?: SendGatewayErrorOptions
): void {
  const requestId = getOrSetRequestId(req, res);

  if (!res.headersSent) {
    res.setHeader('X-Request-Id', requestId);

    if (errorCode === 'rate_limited' && options?.retryAfterSeconds !== undefined) {
      res.setHeader('Retry-After', Math.max(1, Math.ceil(options.retryAfterSeconds)).toString());
    }

    if (options?.headers) {
      for (const [key, val] of Object.entries(options.headers)) {
        res.setHeader(key, val);
      }
    }

    const payload: GatewayErrorResponse = {
      error: errorCode,
      requestId
    };

    if ('status' in res && typeof res.status === 'function') {
      (res as Response).status(statusCode).json(payload);
    } else {
      res.writeHead(statusCode, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    }

    if (req && !options?.skipTelemetry) {
      try {
        const reqPath = req.originalUrl || req.url || '/';
        const sensitive = isSensitiveTelemetryPath(reqPath);
        recordTelemetryEvent({
          requestId,
          timestamp: new Date().toISOString(),
          projectId: (req as any).projectId,
          apiKeyId: (req as any).apiKeyId,
          clientIp: (req as any).clientIp || req.socket?.remoteAddress || '127.0.0.1',
          method: req.method || 'GET',
          path: reqPath,
          statusCode,
          errorCode,
          rule: options?.rule || (req as any).matchedRule,
          summary: options?.summary,
          omitBodyPreview: sensitive,
          rawBody: sensitive ? undefined : ((req as any).rawBody || req.body)
        });
      } catch {
        // Suppress telemetry errors to ensure client receives error response
      }
    }
  }
}

export const requestIdMiddleware = (req: Request, res: Response, next: NextFunction): void => {
  getOrSetRequestId(req, res);
  next();
};
