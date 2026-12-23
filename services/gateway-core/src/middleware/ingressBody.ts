import type { NextFunction, Request, Response } from 'express';

import { sendGatewayError } from '../utils/errors.js';
import { isControlPlanePath, isReservedNamespacePath } from '../utils/routes.js';

export const MAX_INGRESS_BODY_BYTES = 100 * 1024; // 102400 bytes
export const MAX_CONCURRENT_BODY_READERS = 64;
export const MAX_RETAINED_BODY_BYTES = 16 * 1024 * 1024; // 16 MiB total retained across in-flight requests
export const DEFAULT_BODY_READ_TIMEOUT_MS = 5000;
const MIN_BODY_READ_TIMEOUT_MS = 100;
const MAX_BODY_READ_TIMEOUT_MS = 60_000;

export function parseBodyReadTimeoutMs(raw = process.env.BODY_READ_TIMEOUT_MS): number {
  if (raw === undefined || raw.trim() === '') {
    return DEFAULT_BODY_READ_TIMEOUT_MS;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`FATAL: BODY_READ_TIMEOUT_MS must be an integer between ${MIN_BODY_READ_TIMEOUT_MS} and ${MAX_BODY_READ_TIMEOUT_MS}.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_BODY_READ_TIMEOUT_MS || parsed > MAX_BODY_READ_TIMEOUT_MS) {
    throw new Error(`FATAL: BODY_READ_TIMEOUT_MS must be an integer between ${MIN_BODY_READ_TIMEOUT_MS} and ${MAX_BODY_READ_TIMEOUT_MS}.`);
  }
  return parsed;
}

export const BODY_READ_TIMEOUT_MS = parseBodyReadTimeoutMs();

let activeBodyReaders = 0;
let retainedBodyBytes = 0;

export function getActiveBodyReaderCount(): number {
  return activeBodyReaders;
}

export function getRetainedBodyBytes(): number {
  return retainedBodyBytes;
}

export function isScannableContentType(contentTypeHeader: string | undefined): boolean {
  if (!contentTypeHeader || contentTypeHeader.trim() === '') {
    return true;
  }
  const mediaType = contentTypeHeader.split(';')[0]?.trim().toLowerCase() || '';
  if (!mediaType) return true;
  if (mediaType.startsWith('text/')) return true;
  if (mediaType === 'application/json' || mediaType.endsWith('+json')) return true;
  if (mediaType === 'application/x-www-form-urlencoded') return true;
  if (mediaType === 'application/xml' || mediaType.endsWith('+xml')) return true;
  return false;
}

function getHeaderValues(req: Request, name: string): string[] {
  const lower = name.toLowerCase();
  const values: string[] = [];
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length > 0) {
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const k = req.rawHeaders[i];
      const v = req.rawHeaders[i + 1];
      if (typeof k === 'string' && k.toLowerCase() === lower && typeof v === 'string') {
        values.push(v);
      }
    }
    return values;
  }
  const raw = req.headers[lower];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw;
  return [];
}

interface FramingOk {
  ok: true;
  declaredLength: number | null;
  hasTransferEncoding: boolean;
}

interface FramingErr {
  ok: false;
  status: 400 | 413 | 415;
  code: 'bad_request' | 'payload_too_large' | 'unsupported_media_type';
}

function validateFramingHeaders(req: Request): FramingOk | FramingErr {
  const encodings = getHeaderValues(req, 'content-encoding');
  for (const raw of encodings) {
    const tokens = raw.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
    for (const token of tokens) {
      if (token !== 'identity') {
        return { ok: false, status: 415, code: 'unsupported_media_type' };
      }
    }
  }

  const teValues = getHeaderValues(req, 'transfer-encoding');
  const clValues = getHeaderValues(req, 'content-length');

  const hasTransferEncoding = teValues.length > 0;
  if (hasTransferEncoding) {
    for (const raw of teValues) {
      const tokens = raw.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
      if (tokens.length === 0) {
        return { ok: false, status: 400, code: 'bad_request' };
      }
      for (const token of tokens) {
        if (token !== 'chunked' && token !== 'identity') {
          return { ok: false, status: 400, code: 'bad_request' };
        }
      }
    }
  }

  // Reject conflicting Content-Length + Transfer-Encoding (request smuggling protection).
  if (hasTransferEncoding && clValues.length > 0) {
    return { ok: false, status: 400, code: 'bad_request' };
  }

  let declaredLength: number | null = null;
  if (clValues.length > 0) {
    for (const raw of clValues) {
      const trimmed = raw.trim();
      if (!/^\d+$/.test(trimmed)) {
        return { ok: false, status: 400, code: 'bad_request' };
      }
      const parsed = Number(trimmed);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return { ok: false, status: 400, code: 'bad_request' };
      }
      if (declaredLength !== null && declaredLength !== parsed) {
        return { ok: false, status: 400, code: 'bad_request' };
      }
      declaredLength = parsed;
    }

    if (declaredLength !== null && declaredLength > MAX_INGRESS_BODY_BYTES) {
      return { ok: false, status: 413, code: 'payload_too_large' };
    }
  }

  return { ok: true, declaredLength, hasTransferEncoding };
}

/**
 * R19: Inexpensive framing and announced-size check mounted BEFORE Redis/DB dependency calls.
 */
export function ingressFramingCheckMiddleware(req: Request, res: Response, next: NextFunction): void {
  const framing = validateFramingHeaders(req);
  if (!framing.ok) {
    res.setHeader('Connection', 'close');
    sendGatewayError(res, framing.status, framing.code, req);
    return;
  }
  (req as any).ingressFraming = framing;
  next();
}

/**
 * Exact 100 KiB (102400 byte) ingress body buffer & validation middleware.
 * Runs AFTER rate limiting so abusive traffic does not consume buffer memory.
 * Accounts for BOTH active concurrent readers AND total retained buffer bytes
 * until the response finishes/closes.
 */
export function ingressBodyMiddleware(req: Request, res: Response, next: NextFunction): void {
  const cachedFraming = (req as any).ingressFraming as FramingOk | undefined;
  const framing: FramingOk | FramingErr = cachedFraming ?? validateFramingHeaders(req);
  if (!framing.ok) {
    res.setHeader('Connection', 'close');
    sendGatewayError(res, framing.status, framing.code, req);
    return;
  }

  const mayHaveBody =
    framing.hasTransferEncoding ||
    (framing.declaredLength !== null && framing.declaredLength > 0);

  if (!mayHaveBody) {
    (req as any).rawBodyBuffer = Buffer.alloc(0);
    (req as any).rawBody = '';
    next();
    return;
  }

  const expectedReservation = framing.declaredLength ?? 0;
  if (
    activeBodyReaders >= MAX_CONCURRENT_BODY_READERS ||
    (expectedReservation > 0 && retainedBodyBytes + expectedReservation > MAX_RETAINED_BODY_BYTES)
  ) {
    res.setHeader('Connection', 'close');
    sendGatewayError(res, 503, 'upstream_saturated', req);
    return;
  }

  activeBodyReaders += 1;
  let settled = false;
  let totalBytes = 0;
  let accountedBytes = 0;
  let released = false;
  const chunks: Buffer[] = [];

  const releaseRetainedBytes = () => {
    if (released) return;
    released = true;
    retainedBodyBytes = Math.max(0, retainedBodyBytes - accountedBytes);
    accountedBytes = 0;
    (req as any).rawBodyBuffer = undefined;
  };

  res.once('finish', releaseRetainedBytes);
  res.once('close', releaseRetainedBytes);

  const cleanupReader = () => {
    clearTimeout(timer);
    req.off('data', onData);
    req.off('end', onEnd);
    req.off('error', onError);
    req.off('aborted', onAborted);
    activeBodyReaders = Math.max(0, activeBodyReaders - 1);
  };

  const fail = (
    status: 400 | 413 | 503,
    code: 'bad_request' | 'payload_too_large' | 'upstream_saturated' | 'upstream_unavailable',
    closeConnection = true
  ) => {
    if (settled) return;
    settled = true;
    cleanupReader();
    chunks.length = 0;
    releaseRetainedBytes();
    if (closeConnection && !res.headersSent) {
      res.setHeader('Connection', 'close');
    }
    sendGatewayError(res, status, code, req);
    if (closeConnection) {
      req.pause();
      res.once('finish', () => {
        if (req.socket && !req.socket.destroyed) {
          req.socket.destroy();
        }
      });
    }
  };

  const bodyTimeoutMs = parseBodyReadTimeoutMs();

  const timer = setTimeout(() => {
    fail(400, 'bad_request', true);
  }, bodyTimeoutMs);
  timer.unref?.();

  const onData = (chunk: Buffer | string) => {
    if (settled) return;
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_INGRESS_BODY_BYTES) {
      fail(413, 'payload_too_large', true);
      return;
    }
    if (retainedBodyBytes + buf.length > MAX_RETAINED_BODY_BYTES) {
      fail(503, 'upstream_saturated', true);
      return;
    }
    retainedBodyBytes += buf.length;
    accountedBytes += buf.length;
    chunks.push(buf);
  };

  const onError = () => {
    fail(400, 'bad_request', true);
  };

  const onAborted = () => {
    if (settled) return;
    settled = true;
    cleanupReader();
    chunks.length = 0;
    releaseRetainedBytes();
  };

  const onEnd = () => {
    if (settled) return;
    settled = true;
    cleanupReader();

    if (framing.declaredLength !== null && totalBytes !== framing.declaredLength) {
      chunks.length = 0;
      releaseRetainedBytes();
      res.setHeader('Connection', 'close');
      sendGatewayError(res, 400, 'bad_request', req);
      return;
    }

    const buffer = Buffer.concat(chunks, totalBytes);
    chunks.length = 0;
    (req as any).rawBodyBuffer = buffer;

    const contentType = req.headers['content-type'];
    const mediaType = (contentType || '').split(';')[0]?.trim().toLowerCase() || '';
    const isJson = mediaType === 'application/json' || mediaType.endsWith('+json');
    const isControl = isControlPlanePath(req.path || req.originalUrl || '') ||
      isReservedNamespacePath(req.path || req.originalUrl || '');

    if (isScannableContentType(contentType)) {
      (req as any).rawBody = buffer.toString('utf8');
    } else {
      (req as any).rawBody = '';
    }

    if (buffer.length > 0 && isJson) {
      try {
        const parsed = JSON.parse(buffer.toString('utf8'));
        // R24: Require plain JSON objects on control-plane JSON endpoints (reject arrays and primitives).
        if (isControl && (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed))) {
          releaseRetainedBytes();
          sendGatewayError(res, 400, 'bad_request', req);
          return;
        }
        req.body = parsed;
      } catch {
        if (isControl) {
          releaseRetainedBytes();
          sendGatewayError(res, 400, 'bad_request', req);
          return;
        }
        req.body = undefined;
      }
    } else if (isControl && buffer.length > 0 && mediaType === 'application/x-www-form-urlencoded') {
      const params = new URLSearchParams(buffer.toString('utf8'));
      const obj: Record<string, string> = {};
      for (const [k, v] of params.entries()) {
        obj[k] = v;
      }
      req.body = obj;
    }

    next();
  };

  req.on('data', onData);
  req.on('end', onEnd);
  req.on('error', onError);
  req.on('aborted', onAborted);
}
