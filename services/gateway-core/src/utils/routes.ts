export const CONTROL_PLANE_PREFIXES = [
  '/api/v1/auth',
  '/api/v1/projects',
  '/api/v1/analytics',
  '/api/v1/admin'
] as const;

export const HEALTH_PATHS = ['/livez', '/readyz'] as const;

export const RESERVED_NAMESPACE_PREFIXES = [
  ...CONTROL_PLANE_PREFIXES,
  ...HEALTH_PATHS,
  '/api/v1/users',
  '/api/v1/payments'
] as const;

export function isHealthPath(urlOrPath: string): boolean {
  const norm = normalizeRoutePath(urlOrPath);
  return HEALTH_PATHS.some((p) => norm === p || norm.startsWith(`${p}/`));
}

export function stripQueryAndFragment(urlOrPath: string): string {
  const withoutHash = urlOrPath.split('#')[0] || '';
  return withoutHash.split('?')[0] || '';
}

/**
 * Normalizes a request path to match Express 5 default routing semantics
 * (case-insensitive, non-strict trailing slash).
 */
export function normalizeRoutePath(urlOrPath: string): string {
  const cleanPath = stripQueryAndFragment(urlOrPath).toLowerCase();
  if (!cleanPath || cleanPath === '/') return '/';
  const collapsed = cleanPath.replace(/\/+$/, '');
  return collapsed || '/';
}

export function sanitizeAuditPath(urlOrPath: string, maxLength = 128): string {
  const clean = stripQueryAndFragment(urlOrPath || '');
  return clean.slice(0, maxLength);
}

/**
 * Detects ambiguous/encoded path tricks such as backslashes, null bytes,
 * encoded slashes, or dot-segment traversal attempts targeting reserved namespaces.
 */
export function isAmbiguousPath(urlOrPath: string): boolean {
  const rawPath = stripQueryAndFragment(urlOrPath || '');
  if (!rawPath) return false;
  if (rawPath.includes('\\') || rawPath.includes('\0')) return true;
  if (/%2f|%5c|%00/i.test(rawPath)) return true;
  if (/(?:^|\/)\.\.(?:\/|$)/.test(rawPath)) return true;
  if (/(?:^|\/)%2e%2e(?:\/|$)/i.test(rawPath)) return true;
  return false;
}

export function matchesRoutePrefix(pathOrUrl: string, prefix: string): boolean {
  const normalizedPath = normalizeRoutePath(pathOrUrl);
  const normalizedPrefix = normalizeRoutePath(prefix);
  return normalizedPath === normalizedPrefix || normalizedPath.startsWith(`${normalizedPrefix}/`);
}

export function isControlPlanePath(pathOrUrl: string): boolean {
  return CONTROL_PLANE_PREFIXES.some((prefix) => matchesRoutePrefix(pathOrUrl, prefix));
}

export function isReservedNamespacePath(pathOrUrl: string): boolean {
  return RESERVED_NAMESPACE_PREFIXES.some((prefix) => matchesRoutePrefix(pathOrUrl, prefix));
}

export function isAdminPath(pathOrUrl: string): boolean {
  return matchesRoutePrefix(pathOrUrl, '/api/v1/admin');
}

export function isAnalyticsPath(pathOrUrl: string): boolean {
  return matchesRoutePrefix(pathOrUrl, '/api/v1/analytics');
}

export function isTelemetryIngestPath(pathOrUrl: string): boolean {
  return normalizeRoutePath(pathOrUrl) === '/api/v1/analytics/telemetry';
}

export function isAuthPath(pathOrUrl: string): boolean {
  return matchesRoutePrefix(pathOrUrl, '/api/v1/auth');
}
