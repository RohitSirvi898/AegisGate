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

export interface RuntimeConfig {
  nodeEnv: string;
  isProduction: boolean;
  port: number;
  mongoUri: string;
  redisUrl: string;
  rabbitmqUrl: string;
  startupTimeoutMs: number;
  shutdownTimeoutMs: number;
  jwt: JwtConfig;
}

function parseBoundedInt(raw: string | undefined, fallback: number, min: number, max: number, name: string): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`FATAL: ${name} must be an integer between ${min} and ${max}.`);
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`FATAL: ${name} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

export function validateConnectionUrl(
  raw: string | undefined,
  name: string,
  allowedProtocols: readonly string[],
  required: boolean
): string {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!value) {
    if (required) {
      throw new Error(`FATAL: ${name} environment variable is missing or empty.`);
    }
    return '';
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`FATAL: ${name} is not a valid URL.`);
  }

  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`FATAL: ${name} must use one of: ${allowedProtocols.join(', ')}.`);
  }

  if (!parsed.hostname) {
    throw new Error(`FATAL: ${name} must specify a valid hostname.`);
  }

  return value;
}

export function validateRuntimeConfig(env: NodeJS.ProcessEnv = process.env): RuntimeConfig {
  const nodeEnv = (env.NODE_ENV || 'development').trim().toLowerCase();
  const isProduction = nodeEnv === 'production';

  const secret = validateJwtSecret(env.JWT_SECRET);
  const issuer = (env.JWT_ISSUER || 'aegisgate-control-plane').trim();
  const audience = (env.JWT_AUDIENCE || 'aegisgate-dashboard').trim();
  const expiresIn = (env.JWT_EXPIRES_IN || '24h').trim();
  if (!issuer || !audience) {
    throw new Error('FATAL: JWT_ISSUER and JWT_AUDIENCE must be non-empty strings.');
  }

  const port = parseBoundedInt(env.PORT, 8080, 1, 65535, 'PORT');
  const startupTimeoutMs = parseBoundedInt(env.STARTUP_TIMEOUT_MS, 30_000, 1_000, 120_000, 'STARTUP_TIMEOUT_MS');
  const shutdownTimeoutMs = parseBoundedInt(env.SHUTDOWN_TIMEOUT_MS, 10_000, 500, 60_000, 'SHUTDOWN_TIMEOUT_MS');

  const mongoUri = validateConnectionUrl(env.MONGO_URI, 'MONGO_URI', ['mongodb:', 'mongodb+srv:'], isProduction);
  const redisUrl = validateConnectionUrl(env.REDIS_URL, 'REDIS_URL', ['redis:', 'rediss:'], isProduction);
  const rabbitmqUrl = validateConnectionUrl(env.RABBITMQ_URL, 'RABBITMQ_URL', ['amqp:', 'amqps:'], isProduction);

  return {
    nodeEnv,
    isProduction,
    port,
    mongoUri,
    redisUrl,
    rabbitmqUrl,
    startupTimeoutMs,
    shutdownTimeoutMs,
    jwt: { secret, issuer, audience, expiresIn }
  };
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
