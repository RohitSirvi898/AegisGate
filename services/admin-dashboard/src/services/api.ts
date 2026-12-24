const getEnvVar = (key: string): string | undefined => {
  try {
    if (typeof import.meta !== 'undefined' && (import.meta as any).env && (import.meta as any).env[key]) {
      return (import.meta as any).env[key];
    }
  } catch {
    // Environment lookup fallback
  }
  try {
    const proc = (globalThis as any).process;
    if (proc && proc.env && proc.env[key]) {
      return proc.env[key];
    }
  } catch {
    // Global process lookup fallback
  }
  return undefined;
};

export function resolveGatewayBaseUrl(
  configuredOverride?: string,
  isProdOverride?: boolean
): { url: string; error: string | null } {
  const configured = (
    configuredOverride !== undefined
      ? configuredOverride
      : (getEnvVar('VITE_GATEWAY_URL') || getEnvVar('VITE_API_BASE_URL') || '')
  ).trim();
  const isProdBuild = isProdOverride !== undefined
    ? isProdOverride
    : (() => {
        try {
          return typeof import.meta !== 'undefined' && Boolean((import.meta as any).env?.PROD);
        } catch {
          return false;
        }
      })();

  if (!configured) {
    if (isProdBuild) {
      return {
        url: '',
        error: 'VITE_GATEWAY_URL is not configured for this production build. Rebuild the dashboard with an explicit gateway origin.'
      };
    }
    return { url: 'http://localhost:8080', error: null };
  }

  let parsed: URL;
  try {
    parsed = new URL(configured);
  } catch {
    return {
      url: '',
      error: 'VITE_GATEWAY_URL is not a valid absolute URL.'
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      url: '',
      error: 'VITE_GATEWAY_URL must use http: or https:.'
    };
  }

  if (parsed.username || parsed.password) {
    return {
      url: '',
      error: 'VITE_GATEWAY_URL must not contain embedded credentials.'
    };
  }

  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
    return {
      url: '',
      error: 'VITE_GATEWAY_URL must be an origin only (no path, query string, or fragment).'
    };
  }

  const host = parsed.hostname.toLowerCase();
  const isLocalHost = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (isProdBuild && !isLocalHost && parsed.protocol !== 'https:') {
    return {
      url: '',
      error: 'Remote production VITE_GATEWAY_URL must use HTTPS.'
    };
  }

  return { url: parsed.origin, error: null };
}

const resolvedGateway = resolveGatewayBaseUrl();
export const gatewayConfigError: string | null = resolvedGateway.error;
const baseURL = resolvedGateway.url;

/**
 * R51: Centralized fetch wrapper that blocks all outgoing API requests (and prevents
 * Authorization header transmission) when gateway origin configuration is invalid.
 */
function gatewayFetch(url: string, init?: RequestInit): Promise<Response> {
  if (gatewayConfigError || !baseURL) {
    throw new ApiError(gatewayConfigError || 'Gateway origin is not configured.', 0);
  }
  return fetch(url, init);
}

export const getAuthHeader = (): Record<string, string> => {
  let token: string | null = null;
  try {
    if (typeof localStorage !== 'undefined') {
      token = localStorage.getItem('aegis_token');
    }
  } catch {
    // Local storage access fallback
  }
  return token ? { Authorization: `Bearer ${token}` } : {};
};

export type ApiKeyStatus = 'active' | 'revoked' | 'disabled';

export interface PublicCacheRoute {
  path: string;
  ttlSec: number;
  allowedQueryParams: string[];
}

export interface EffectiveSecurityStatus {
  mode: 'enforcing_coarse_tripwire';
  signatureTripwireEnabled: boolean;
  dryRunSupported: boolean;
  llmAuditEnabled: boolean;
}

export interface Project {
  _id: string;
  projectName: string;
  publicCacheRoutes?: PublicCacheRoute[];
  apiKeyPrefix?: string;
  apiKeyLast4?: string;
  apiKeyStatus?: ApiKeyStatus;
  apiKeyVersion?: number;
  apiKeyCreatedAt?: string;
  apiKeyRotatedAt?: string | null;
  apiKeyRevokedAt?: string | null;
  targetUrl?: string;
  /** @deprecated Ignored by gateway enforcement. */
  dryRun: boolean;
  /** @deprecated Ignored by gateway enforcement. */
  enableLLMAudit: boolean;
  effectiveSecurity?: EffectiveSecurityStatus;
  slackWebhookUrl: string;
  discordWebhookUrl: string;
  createdAt?: string;
}

export interface ProvisionedProjectResult {
  project: Project;
  apiKey: string;
}

export interface DeadLetterLog {
  _id: string;
  projectId: string | null;
  clientIp?: string;
  endpoint?: string;
  method?: string;
  timestamp: string;
  rawBody?: string;
  errorReason?: string;
  retryCount?: number;
  status?: 'pending' | 'retrying' | 'replayed' | 'purged' | 'quarantined' | 'legacy';
  replayable?: boolean;
  replayGeneration?: number;
  createdAt?: string;
}

export interface JailedIp {
  ip?: string;
  clientIp?: string;
  ttl?: number;
  ttlRemaining?: number;
  trigger?: string;
  lastRequest?: string;
}

export type JailedIpRecord = JailedIp;

export interface CircuitBreakerRecord {
  origin: string;
  state: 'CLOSED' | 'OPEN' | 'HALF_OPEN';
  consecutiveFailures: number;
  inFlight: number;
  lastStateChange: number;
}

export interface LatencyOverhead {
  p50: number | null;
  p95: number | null;
  p99: number | null;
  sampleCount: number;
  scope?: string;
}

export interface OperatorMetricsResponse {
  success: boolean;
  latency: LatencyOverhead;
}

export interface TelemetryStats {
  totalBlocks: number;
  criticalCount: number;
  highCount: number;
  tripwireCount?: number;
  overhead?: LatencyOverhead;
}

export interface TelemetryResponse {
  totalBlocks: number;
  criticalCount: number;
  highCount: number;
  tripwireCount?: number;
  tripwireBlocks?: number;
  overhead?: LatencyOverhead;
  logs: any[];
}

export const fetchProjects = async (token?: string): Promise<Project[]> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/projects`, {
    headers: {
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch projects (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }
  return await response.json();
};

export const createProject = async (
  params: { name?: string; projectName?: string },
  token?: string
): Promise<ProvisionedProjectResult> => {
  const projectName = (params.projectName || params.name || '').trim();
  const response = await gatewayFetch(`${baseURL}/api/v1/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: JSON.stringify({ projectName })
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to create project (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }

  return response.json();
};

export const rotateProjectApiKey = async (
  projectId: string,
  token?: string,
  expectedVersion?: number
): Promise<ProvisionedProjectResult> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/projects/${projectId}/rotate-key`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: JSON.stringify(expectedVersion !== undefined ? { expectedVersion } : {})
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to rotate API key (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }

  return response.json();
};

export const revokeProjectApiKey = async (
  projectId: string,
  token?: string,
  expectedVersion?: number
): Promise<{ project: Project }> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/projects/${projectId}/revoke-key`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: JSON.stringify(expectedVersion !== undefined ? { expectedVersion } : {})
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to revoke API key (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }

  return response.json();
};

export const updateProjectSettings = async (
  projectId: string,
  settings: Partial<Project>,
  token?: string
): Promise<Project> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/projects/${projectId}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: JSON.stringify(settings)
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to update project settings (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }

  return response.json();
};

export const fetchDeadLetterLogs = async (
  projectId: string,
  token?: string
): Promise<DeadLetterLog[]> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/analytics/dlq`, {
    headers: {
      'X-Project-Id': projectId,
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    signal: AbortSignal.timeout(3000)
  });

  if (!response.ok) {
    throw new ApiError(`Failed to fetch DLQ logs (HTTP ${response.status})`, response.status, parseRetryAfter(response));
  }

  const data = await response.json();
  return Array.isArray(data) ? data : data.logs || [];
};

export const fetchDlqStats = async (projectId?: string, token?: string): Promise<{ count: number }> => {
  const headers: Record<string, string> = {
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(projectId ? { 'X-Project-Id': projectId } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/analytics/dlq`, {
    headers,
    signal: AbortSignal.timeout(3000)
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch DLQ stats: ${response.status}`, response.status);
  }
  const data = await response.json();
  const count = Array.isArray(data) ? data.length : (Array.isArray(data.logs) ? data.logs.length : 0);
  return { count };
};

export const retryDeadLetterMessage = async (
  messageId: string,
  projectId: string,
  token?: string
): Promise<void> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/analytics/dlq/${messageId}/retry`, {
    method: 'POST',
    headers: {
      'X-Project-Id': projectId,
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to re-queue message ${messageId}`, response.status);
  }
};

export const purgeDeadLetterMessage = async (
  messageId: string,
  projectId: string,
  token?: string
): Promise<void> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/analytics/dlq/${messageId}`, {
    method: 'DELETE',
    headers: {
      'X-Project-Id': projectId,
      ...getAuthHeader(),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to purge message ${messageId}`, response.status);
  }
};

export class ApiError extends Error {
  status: number;
  retryAfter?: number;

  constructor(message: string, status: number, retryAfter?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

const parseRetryAfter = (response: Response): number | undefined => {
  const header = response.headers.get('Retry-After');
  if (header) {
    const val = parseInt(header, 10);
    if (!isNaN(val) && val > 0) return val;
  }
  return undefined;
};

export interface JailedIpsPageResponse {
  jailedIps: JailedIp[];
  truncated: boolean;
}

export const fetchJailedIpsPage = async (token?: string): Promise<JailedIpsPageResponse> => {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/admin/jailed-ips`, {
    headers,
    signal: AbortSignal.timeout(3000)
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch jailed IPs: ${response.status}`, response.status, parseRetryAfter(response));
  }
  const json = await response.json();
  const truncated = Boolean(json && !Array.isArray(json) && json.truncated === true);
  if (Array.isArray(json)) return { jailedIps: json, truncated: false };
  if (Array.isArray(json?.jailedIps)) return { jailedIps: json.jailedIps, truncated };
  if (Array.isArray(json?.data)) return { jailedIps: json.data, truncated };
  if (Array.isArray(json?.bans)) return { jailedIps: json.bans, truncated };
  return { jailedIps: [], truncated };
};

export const fetchJailedIps = async (token?: string): Promise<JailedIp[]> => {
  const page = await fetchJailedIpsPage(token);
  return page.jailedIps;
};

export const unbanClientIp = async (ip: string, token?: string): Promise<void> => {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/admin/unban`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ip })
  });
  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new ApiError(errData.message || `Failed to unban IP ${ip}`, response.status, parseRetryAfter(response));
  }
};

export const fetchCircuitBreakers = async (token?: string): Promise<CircuitBreakerRecord[]> => {
  const headers: Record<string, string> = {
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/admin/circuit-breakers`, {
    headers,
    signal: AbortSignal.timeout(3000)
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch circuit breakers: ${response.status}`, response.status, parseRetryAfter(response));
  }
  const data = await response.json();
  return Array.isArray(data.circuitBreakers) ? data.circuitBreakers : [];
};

export const fetchAdminMetrics = async (token?: string): Promise<OperatorMetricsResponse> => {
  const headers: Record<string, string> = {
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/admin/metrics`, {
    headers,
    signal: AbortSignal.timeout(3000)
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch admin metrics: ${response.status}`, response.status, parseRetryAfter(response));
  }
  return response.json();
};

export const fetchTelemetry = async (projectId: string, token?: string): Promise<TelemetryResponse> => {
  const headers: Record<string, string> = {
    'X-Project-Id': projectId,
    ...getAuthHeader(),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
  const response = await gatewayFetch(`${baseURL}/api/v1/analytics/telemetry`, {
    headers,
    signal: AbortSignal.timeout(3000)
  });
  if (!response.ok) {
    throw new ApiError(`Failed to fetch telemetry: ${response.status}`, response.status, parseRetryAfter(response));
  }
  return response.json();
};

export interface AuthUser {
  id: string;
  email: string;
  role: 'tenant' | 'operator';
}

export const login = async (credentials: { email: string; password: string }): Promise<{ token: string; user?: AuthUser }> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      email: credentials.email.trim(),
      password: credentials.password
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || `HTTP error ${response.status}`);
  }
  return data;
};

export const register = async (credentials: { email: string; password: string }): Promise<{ token: string; user?: AuthUser }> => {
  const response = await gatewayFetch(`${baseURL}/api/v1/auth/register`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      email: credentials.email.trim(),
      password: credentials.password
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || `HTTP error ${response.status}`);
  }
  return data;
};

export const getProjects = fetchProjects;
export const updateProject = updateProjectSettings;
export const getJailedIps = fetchJailedIps;
export const unbanIp = unbanClientIp;
export const getCircuitBreakers = fetchCircuitBreakers;
export const getTelemetry = fetchTelemetry;
export const getDlqStats = fetchDlqStats;

export const api = {
  getAuthHeader,
  getProjects,
  fetchProjects,
  createProject,
  rotateProjectApiKey,
  revokeProjectApiKey,
  updateProject,
  updateProjectSettings,
  getJailedIps,
  fetchJailedIps,
  fetchJailedIpsPage,
  unbanIp,
  unbanClientIp,
  getCircuitBreakers,
  fetchCircuitBreakers,
  fetchAdminMetrics,
  getTelemetry,
  fetchTelemetry,
  fetchDeadLetterLogs,
  fetchDlqStats,
  getDlqStats,
  retryDeadLetterMessage,
  purgeDeadLetterMessage,
  login,
  register
};

export default api;
