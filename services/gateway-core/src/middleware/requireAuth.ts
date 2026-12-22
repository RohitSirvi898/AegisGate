import type { NextFunction, Request, Response } from 'express';

import { normalizeUserRole, UserModel, type UserRole } from '../models/User.js';
import { getOrSetRequestId, sendGatewayError } from '../utils/errors.js';
import { verifyControlPlaneToken } from '../utils/jwt.js';
import { sanitizeAuditPath } from '../utils/routes.js';

export interface AuthenticatedUser {
  userId: string;
  email: string;
  role: UserRole;
}

export interface AuthRequest extends Request {
  user?: AuthenticatedUser;
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || !parts[1] || parts[1].trim() === '') {
    return null;
  }
  return parts[1].trim();
}

export const requireAuth = async (req: AuthRequest, res: Response, next: NextFunction): Promise<void> => {
  const token = extractBearerToken(req);
  if (!token) {
    sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
    return;
  }

  let claims: { userId: string };
  try {
    claims = verifyControlPlaneToken(token);
  } catch (err: any) {
    const errName = err?.name;
    if (
      errName === 'JsonWebTokenError' ||
      errName === 'TokenExpiredError' ||
      errName === 'NotBeforeError'
    ) {
      sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
      return;
    }
    console.error('[JWT Auth Error]:', err?.message || err);
    sendGatewayError(res, 503, 'auth_backend_unavailable', req);
    return;
  }

  try {
    const user = await UserModel.findById(claims.userId).select('_id email role').lean();
    if (!user) {
      sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
      return;
    }

    req.user = {
      userId: String(user._id),
      email: String(user.email || ''),
      role: normalizeUserRole(user.role)
    };
    next();
  } catch (dbErr: any) {
    console.error('[Auth Backend User Lookup Error]:', dbErr?.message || dbErr);
    sendGatewayError(res, 503, 'auth_backend_unavailable', req);
    return;
  }
};

export const requireOperator = (req: AuthRequest, res: Response, next: NextFunction): void => {
  if (!req.user) {
    sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
    return;
  }

  if (req.user.role !== 'operator') {
    const requestId = getOrSetRequestId(req, res).slice(0, 128);
    console.warn(
      JSON.stringify({
        event: 'admin_action',
        outcome: 'denied',
        reason: 'insufficient_role',
        actorUserId: req.user.userId,
        actorRole: req.user.role,
        method: req.method,
        path: sanitizeAuditPath(req.baseUrl + req.path || req.path),
        requestId,
        statusCode: 403,
        timestamp: new Date().toISOString()
      })
    );
    sendGatewayError(res, 403, 'request_blocked', req, {
      rule: 'rbac.operator_required',
      summary: 'Operator role required for admin endpoint.'
    });
    return;
  }

  next();
};
