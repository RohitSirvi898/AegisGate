import dotenv from 'dotenv';

// Load .env before any dependent ESM modules evaluate configuration.
dotenv.config();

// Phase 2: ALLOW_PRIVATE_UPSTREAMS is obsolete and ignored (public upstreams only).
if (process.env.ALLOW_PRIVATE_UPSTREAMS === 'true') {
  console.warn(
    '[Config Warning] ALLOW_PRIVATE_UPSTREAMS=true is deprecated and ignored. AegisGate enforces public upstreams only.'
  );
}

const INSECURE_JWT_DEFAULTS = new Set([
  'aegis_fallback_jwt_secret_key_123',
  'aegisgate_fallback_deep_signing_secret_key',
  'your_jwt_secret_key_minimum_32_characters',
  'replace_with_a_randomly_generated_secret_at_least_32_characters',
  'your_jwt_signing_key_here',
  'changeme',
  'secret',
  'jwt_secret',
  'dev_secret',
  'test_secret'
]);

export const MIN_JWT_SECRET_LENGTH = 32;

export interface JwtConfig {
  secret: string;
  issuer: string;
  audience: string;
  expiresIn: string;
}

export function validateJwtSecret(rawSecret: string | undefined): string {
  const secret = typeof rawSecret === 'string' ? rawSecret.trim() : '';

  if (!secret) {
    throw new Error(
      'FATAL: JWT_SECRET environment variable is missing or empty. Provide a strong random secret (at least 32 characters).'
    );
  }

  if (secret.length < MIN_JWT_SECRET_LENGTH) {
    throw new Error(
      `FATAL: JWT_SECRET must be at least ${MIN_JWT_SECRET_LENGTH} characters long.`
    );
  }

  if (INSECURE_JWT_DEFAULTS.has(secret.toLowerCase())) {
    throw new Error(
      'FATAL: JWT_SECRET is set to a known insecure default or placeholder value. Provide a unique random secret.'
    );
  }

  return secret;
}

let cachedJwtConfig: JwtConfig | null = null;

export function getJwtConfig(): JwtConfig {
  if (cachedJwtConfig) {
    return cachedJwtConfig;
  }

  const secret = validateJwtSecret(process.env.JWT_SECRET);
  const issuer = (process.env.JWT_ISSUER || 'aegisgate-control-plane').trim();
  const audience = (process.env.JWT_AUDIENCE || 'aegisgate-dashboard').trim();
  const expiresIn = (process.env.JWT_EXPIRES_IN || '24h').trim();

  if (!issuer || !audience) {
    throw new Error('FATAL: JWT_ISSUER and JWT_AUDIENCE must be non-empty strings.');
  }

  cachedJwtConfig = {
    secret,
    issuer,
    audience,
    expiresIn
  };

  return cachedJwtConfig;
}

/**
 * Resets cached config (intended for isolated unit/integration tests only).
 */
export function resetEnvCacheForTests(): void {
  cachedJwtConfig = null;
}
