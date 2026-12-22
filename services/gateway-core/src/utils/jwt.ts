import jwt, { type SignOptions } from 'jsonwebtoken';
import mongoose from 'mongoose';

import { getJwtConfig } from '../config/env.js';

export interface VerifiedControlPlaneClaims {
  userId: string;
}

export function signControlPlaneToken(userId: string): string {
  if (!userId || !mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error('Cannot sign token for invalid userId.');
  }

  const config = getJwtConfig();
  const options: SignOptions = {
    algorithm: 'HS256',
    issuer: config.issuer,
    audience: config.audience,
    expiresIn: config.expiresIn as NonNullable<SignOptions['expiresIn']>
  };

  return jwt.sign({ userId }, config.secret, options);
}

export function verifyControlPlaneToken(token: string): VerifiedControlPlaneClaims {
  if (!token || typeof token !== 'string') {
    const err = new Error('Missing token');
    err.name = 'JsonWebTokenError';
    throw err;
  }

  const config = getJwtConfig();

  const decoded = jwt.verify(token, config.secret, {
    algorithms: ['HS256'],
    issuer: config.issuer,
    audience: config.audience,
    complete: false
  });

  if (!decoded || typeof decoded !== 'object') {
    const err = new Error('Invalid token payload');
    err.name = 'JsonWebTokenError';
    throw err;
  }

  const payload = decoded as Record<string, unknown>;

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    const err = new Error('Token missing expiration claim');
    err.name = 'JsonWebTokenError';
    throw err;
  }

  const userId = payload.userId;
  if (typeof userId !== 'string' || !mongoose.Types.ObjectId.isValid(userId)) {
    const err = new Error('Invalid userId claim');
    err.name = 'JsonWebTokenError';
    throw err;
  }

  return { userId };
}
