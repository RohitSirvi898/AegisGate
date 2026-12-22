import type { NextFunction, Request, Response } from 'express';

import { normalizeUserRole, UserModel, type UserRole } from '../models/User.js';
import { sendGatewayError } from '../utils/errors.js';
import { verifyControlPlaneToken } from '../utils/jwt.js';

/**
 * Legacy demo-route authorization middleware.
 * Validates the control-plane HS256 JWT and checks current DB user role.
 * Never trusts JWT role claims or caller-supplied identity headers.
 */
export const authenticateAndAuthorize = (allowedRoles: UserRole[]) => {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // Strip any caller-supplied identity headers before authenticating
    delete req.headers['x-user-id'];
    delete req.headers['x-user-username'];
    delete req.headers['x-user-role'];

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
      return;
    }

    const parts = authHeader.split(' ');
    const token = parts.length === 2 ? parts[1]?.trim() : '';
    if (!token) {
      sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
      return;
    }

    let claims: { userId: string };
    try {
      claims = verifyControlPlaneToken(token);
    } catch (error: any) {
      const errName = error?.name;
      if (
        errName === 'JsonWebTokenError' ||
        errName === 'TokenExpiredError' ||
        errName === 'NotBeforeError'
      ) {
        sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
        return;
      }
      console.error('[Identity Validation Fault]', error?.message || error);
      sendGatewayError(res, 503, 'auth_backend_unavailable', req);
      return;
    }

    try {
      const user = await UserModel.findById(claims.userId).select('_id email role').lean();
      if (!user) {
        sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
        return;
      }

      const role = normalizeUserRole(user.role);
      if (!allowedRoles.includes(role)) {
        sendGatewayError(res, 403, 'request_blocked', req, {
          rule: 'rbac.role_denied',
          summary: 'Insufficient role for route.'
        });
        return;
      }

      req.headers['x-user-id'] = String(user._id);
      req.headers['x-user-username'] = String(user.email || '');
      req.headers['x-user-role'] = role;
      (req as any).user = {
        userId: String(user._id),
        email: String(user.email || ''),
        role
      };

      next();
    } catch (dbErr: any) {
      console.error('[Identity Backend Lookup Fault]', dbErr?.message || dbErr);
      sendGatewayError(res, 503, 'auth_backend_unavailable', req);
      return;
    }
  };
};
