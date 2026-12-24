import http from 'node:http';
import https from 'node:https';

import type { Request, Response } from 'express';

import { sendGatewayError } from '../utils/errors.js';
import {
  recordTicketOutcome,
  releaseBreakerPermit,
  UPSTREAM_CONNECT_TIMEOUT_MS,
  UPSTREAM_TIMEOUT_MS,
  type BreakerTicket
} from './circuitBreaker.js';
import {
  CACHE_MAX_BODY_BYTES,
  evaluateResponseCacheability,
  releaseCaptureBytes,
  reserveCaptureBytes,
  type CacheLeaderContext
} from './responseCache.js';

const RESPONSE_HOP_BY_HOP = new Set<string>([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

const GATEWAY_OWNED_RESPONSE_HEADERS = new Set<string>([
  'cache-control',
  'x-aegis-cache',
  'x-request-id',
  'x-shielded-by'
]);

/**
 * Joins validated target base path with incoming raw origin-form path & query
 * without allowing inbound paths to replace the target authority.
 */
export function buildUpstreamPath(targetUrl: URL, incomingOriginalUrl: string): string {
  const qIndex = incomingOriginalUrl.indexOf('?');
  const rawIncomingPath = qIndex >= 0 ? incomingOriginalUrl.slice(0, qIndex) : incomingOriginalUrl;
  const rawIncomingQuery = qIndex >= 0 ? incomingOriginalUrl.slice(qIndex + 1) : '';

  const basePath = targetUrl.pathname.endsWith('/') && targetUrl.pathname.length > 1
    ? targetUrl.pathname.slice(0, -1)
    : targetUrl.pathname === '/'
      ? ''
      : targetUrl.pathname;

  const safeIncomingPath = rawIncomingPath.startsWith('/') ? rawIncomingPath : `/${rawIncomingPath}`;
  const combinedPath = `${basePath}${safeIncomingPath}` || '/';

  const targetQuery = targetUrl.search.startsWith('?') ? targetUrl.search.slice(1) : '';
  if (targetQuery && rawIncomingQuery) {
    return `${combinedPath}?${targetQuery}&${rawIncomingQuery}`;
  }
  if (targetQuery) return `${combinedPath}?${targetQuery}`;
  if (rawIncomingQuery) return `${combinedPath}?${rawIncomingQuery}`;
  return combinedPath;
}

export interface UpstreamProxyOptions {
  httpAgent: http.Agent;
  httpsAgent: https.Agent;
}

function clearStagedHeadersForGatewayError(res: Response): void {
  const preserve = new Set(['x-request-id', 'cache-control']);
  for (const name of res.getHeaderNames()) {
    if (!preserve.has(name.toLowerCase())) {
      res.removeHeader(name);
    }
  }
  res.setHeader('Cache-Control', 'private, no-store');
}

/**
 * Native Node HTTP/HTTPS forwarding adapter.
 * R33: Separates upstream breaker outcome recording from downstream permit release:
 *  - Breaker outcome is recorded ONCE from the true upstream completion/failure (or neutral on client abort).
 *  - Admission permit is released ONLY once downstream finishes/closes/errors AND upstream work is stopped.
 */
export function forwardToUpstream(
  req: Request,
  res: Response,
  options: UpstreamProxyOptions
): void {
  const targetUrlStr = String((req as any).targetUrl || '');
  const ticket = (req as any).breakerTicket as BreakerTicket | undefined;
  const leader = (req as any).cacheLeader as CacheLeaderContext | undefined;

  let parsedTarget: URL;
  try {
    parsedTarget = new URL(targetUrlStr);
  } catch {
    if (leader) leader.settle(null);
    if (ticket) {
      recordTicketOutcome(ticket, 'neutral');
      releaseBreakerPermit(ticket);
    }
    clearStagedHeadersForGatewayError(res);
    sendGatewayError(res, 503, 'upstream_unavailable', req);
    return;
  }

  // Never dispatch an outbound request after the client has already disconnected.
  // Note: req.destroyed is true after normal body 'end' in Node 22; check res state.
  if (res.destroyed || res.writableEnded) {
    if (leader) leader.settle(null);
    if (ticket) {
      recordTicketOutcome(ticket, 'neutral');
      releaseBreakerPermit(ticket);
    }
    return;
  }

  const isHttps = parsedTarget.protocol === 'https:';
  const requestModule = isHttps ? https : http;
  const agent = isHttps ? options.httpsAgent : options.httpAgent;
  const rawBuf: Buffer = (req as any).rawBodyBuffer instanceof Buffer
    ? (req as any).rawBodyBuffer
    : Buffer.alloc(0);

  const connectHostname = parsedTarget.hostname.startsWith('[') && parsedTarget.hostname.endsWith(']')
    ? parsedTarget.hostname.slice(1, -1)
    : parsedTarget.hostname;

  const outboundHeaders: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    outboundHeaders[k] = v;
  }
  outboundHeaders['host'] = parsedTarget.host;
  if (rawBuf.length > 0) {
    outboundHeaders['content-length'] = String(rawBuf.length);
    delete outboundHeaders['transfer-encoding'];
  } else {
    delete outboundHeaders['transfer-encoding'];
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      outboundHeaders['content-length'] = '0';
    }
  }

  const upstreamPath = buildUpstreamPath(parsedTarget, req.originalUrl || req.url || '/');
  const requestStartMs = leader?.requestStartMs ?? Date.now();

  let outcomeRecorded = false;
  let permitReleased = false;
  let connected = false;
  let upstreamReq: http.ClientRequest | null = null;
  let upstreamRes: http.IncomingMessage | null = null;
  let attachedSocket: import('node:net').Socket | null = null;
  let socketHandshakeEvent: 'connect' | 'secureConnect' | null = null;
  let onSocketHandshake: (() => void) | null = null;

  const detachSocketHandshakeListener = () => {
    if (attachedSocket && socketHandshakeEvent && onSocketHandshake) {
      attachedSocket.removeListener(socketHandshakeEvent, onSocketHandshake);
    }
    attachedSocket = null;
    socketHandshakeEvent = null;
    onSocketHandshake = null;
  };
  let capturedChunks: Buffer[] | null = null;
  let capturedBytes = 0;

  const releaseCapture = () => {
    if (capturedBytes > 0) {
      releaseCaptureBytes(capturedBytes);
      capturedBytes = 0;
    }
    capturedChunks = null;
  };

  let connectTimer: NodeJS.Timeout | null = null;
  let totalTimer: NodeJS.Timeout | null = null;

  const clearTimers = () => {
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
    if (totalTimer) {
      clearTimeout(totalTimer);
      totalTimer = null;
    }
  };

  const recordOutcomeOnce = (outcome: 'success' | 'failure' | 'neutral') => {
    if (outcomeRecorded) return;
    outcomeRecorded = true;
    if (ticket) {
      recordTicketOutcome(ticket, outcome);
    }
  };

  const releaseDownstreamAndPermitOnce = () => {
    if (permitReleased) return;
    permitReleased = true;
    clearTimers();
    detachSocketHandshakeListener();
    res.off('finish', onDownstreamFinish);
    res.off('close', onDownstreamClose);
    res.off('error', onDownstreamError);
    releaseCapture();
    if (ticket) {
      releaseBreakerPermit(ticket);
    }
  };

  const handleUpstreamFailure = (isTimeout: boolean) => {
    if (permitReleased || res.writableFinished) return;
    if (leader) leader.settle(null);
    releaseCapture();
    recordOutcomeOnce('failure');
    if (upstreamRes && !upstreamRes.destroyed) upstreamRes.destroy();
    if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();

    if (!res.headersSent) {
      clearStagedHeadersForGatewayError(res);
      sendGatewayError(res, isTimeout ? 504 : 503, isTimeout ? 'upstream_timeout' : 'upstream_unavailable', req);
    } else if (!res.destroyed) {
      res.destroy();
    }
    releaseDownstreamAndPermitOnce();
  };

  const onDownstreamFinish = () => {
    if (leader) leader.settle(null);
    releaseDownstreamAndPermitOnce();
  };

  const onDownstreamClose = () => {
    if (res.writableFinished) {
      releaseDownstreamAndPermitOnce();
      return;
    }
    // Downstream disconnected before completion -> cancel queued/active upstream work, neutral breaker outcome.
    if (leader) leader.settle(null);
    recordOutcomeOnce('neutral');
    if (upstreamRes && !upstreamRes.destroyed) upstreamRes.destroy();
    if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();
    releaseDownstreamAndPermitOnce();
  };

  const onDownstreamError = () => {
    if (leader) leader.settle(null);
    recordOutcomeOnce('neutral');
    if (upstreamRes && !upstreamRes.destroyed) upstreamRes.destroy();
    if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();
    releaseDownstreamAndPermitOnce();
  };

  res.once('finish', onDownstreamFinish);
  res.once('close', onDownstreamClose);
  res.once('error', onDownstreamError);

  try {
    upstreamReq = requestModule.request(
      {
        protocol: parsedTarget.protocol,
        hostname: connectHostname,
        port: parsedTarget.port || (isHttps ? 443 : 80),
        method: req.method,
        path: upstreamPath,
        agent,
        servername: isHttps ? connectHostname : undefined,
        rejectUnauthorized: isHttps ? true : undefined,
        headers: outboundHeaders
      },
      (proxyRes) => {
        upstreamRes = proxyRes;
        connected = true;
        detachSocketHandshakeListener();
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }

        const statusCode = proxyRes.statusCode || 502;
        const origHeaders = { ...proxyRes.headers };

        let capturing = false;
        if (leader && statusCode === 200) {
          const preCheck = evaluateResponseCacheability(statusCode, origHeaders, leader.routeTtlSec, 0, Date.now(), requestStartMs, false);
          const clVal = origHeaders['content-length'];
          const clOk = clVal === undefined || Number(Array.isArray(clVal) ? clVal[0] : clVal) <= CACHE_MAX_BODY_BYTES;
          if (clOk && (preCheck.cacheable || preCheck.reason === 'content_length_mismatch')) {
            capturing = true;
            capturedChunks = [];
          } else {
            leader.settle(null);
          }
        } else if (leader) {
          leader.settle(null);
        }

        const connNominated = new Set<string>();
        const rawConn = origHeaders['connection'];
        if (rawConn) {
          const s = Array.isArray(rawConn) ? rawConn.join(',') : rawConn;
          for (const tok of s.split(',')) {
            const n = tok.trim().toLowerCase();
            if (n) connNominated.add(n);
          }
        }

        for (const [k, v] of Object.entries(origHeaders)) {
          if (v === undefined) continue;
          const lower = k.toLowerCase();
          if (RESPONSE_HOP_BY_HOP.has(lower) || connNominated.has(lower) || GATEWAY_OWNED_RESPONSE_HEADERS.has(lower)) {
            continue;
          }
          res.setHeader(k, v);
        }
        res.setHeader('Cache-Control', 'private, no-store');
        res.setHeader('X-Shielded-By', 'AegisGate-Core');
        res.statusCode = statusCode;

        let upstreamCompleted = false;

        proxyRes.on('data', (chunk: Buffer) => {
          if (capturing && capturedChunks) {
            if (capturedBytes + chunk.length <= CACHE_MAX_BODY_BYTES && reserveCaptureBytes(chunk.length)) {
              capturedBytes += chunk.length;
              capturedChunks.push(chunk);
            } else {
              capturing = false;
              releaseCapture();
              if (leader) leader.settle(null);
            }
          }
        });

        proxyRes.on('error', () => {
          handleUpstreamFailure(false);
        });

        proxyRes.on('aborted', () => {
          if (!upstreamCompleted) {
            handleUpstreamFailure(false);
          }
        });

        proxyRes.on('end', () => {
          upstreamCompleted = true;
          const hasTrailers = Boolean(
            (proxyRes.rawTrailers && proxyRes.rawTrailers.length > 0) ||
            (proxyRes.trailers && Object.keys(proxyRes.trailers).length > 0)
          );
          if (capturing && capturedChunks && leader) {
            const bodyBuf = Buffer.concat(capturedChunks, capturedBytes);
            releaseCapture();
            const nowMs = Date.now();
            const finalCheck = evaluateResponseCacheability(
              statusCode,
              origHeaders,
              leader.routeTtlSec,
              bodyBuf.length,
              nowMs,
              requestStartMs,
              hasTrailers
            );
            if (finalCheck.cacheable) {
              leader.settle({
                digest: leader.digest,
                statusCode: 200,
                headers: finalCheck.safeHeaders,
                body: bodyBuf,
                initialAgeSec: finalCheck.initialAgeSec,
                storedAtMs: nowMs,
                expiresAtMs: nowMs + finalCheck.ttlSec * 1000
              });
            } else {
              leader.settle(null);
            }
          } else if (leader) {
            releaseCapture();
            leader.settle(null);
          }
          // R33: Record breaker outcome on real upstream end, but keep permit until downstream finishes!
          recordOutcomeOnce(statusCode >= 500 ? 'failure' : 'success');
          if (res.writableFinished) {
            releaseDownstreamAndPermitOnce();
          }
        });

        proxyRes.on('close', () => {
          if (!upstreamCompleted && !permitReleased) {
            handleUpstreamFailure(false);
          }
        });

        proxyRes.pipe(res);
      }
    );

    connectTimer = setTimeout(() => {
      if (!connected) {
        handleUpstreamFailure(true);
      }
    }, UPSTREAM_CONNECT_TIMEOUT_MS);
    connectTimer.unref?.();

    totalTimer = setTimeout(() => {
      handleUpstreamFailure(true);
    }, UPSTREAM_TIMEOUT_MS);
    totalTimer.unref?.();

    upstreamReq.on('socket', (socket) => {
      detachSocketHandshakeListener();
      const markConnected = () => {
        detachSocketHandshakeListener();
        connected = true;
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
      };

      const tlsSocket = socket as import('node:tls').TLSSocket & { secureConnecting?: boolean };
      const isHandshakePending = isHttps
        ? Boolean(socket.connecting || tlsSocket.secureConnecting !== false)
        : Boolean(socket.connecting);

      if (!isHandshakePending) {
        markConnected();
        return;
      }

      // Only attach the handshake listener when the socket has not yet completed
      // its TCP connect (HTTP) or TLS handshake (HTTPS). Reused keep-alive sockets
      // never re-emit connect/secureConnect, so attaching unconditionally leaks closures.
      attachedSocket = socket;
      socketHandshakeEvent = isHttps ? 'secureConnect' : 'connect';
      onSocketHandshake = markConnected;
      socket.once(socketHandshakeEvent, markConnected);
    });

    upstreamReq.on('error', () => {
      handleUpstreamFailure(false);
    });

    if (rawBuf.length > 0) {
      upstreamReq.end(rawBuf);
    } else {
      upstreamReq.end();
    }
  } catch {
    handleUpstreamFailure(false);
  }
}
