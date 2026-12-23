import { useCallback, useEffect, useRef, useState } from 'react';

import {
  ApiError,
  fetchAdminMetrics,
  fetchCircuitBreakers,
  fetchJailedIpsPage,
  fetchTelemetry,
  type CircuitBreakerRecord,
  type JailedIpRecord,
  type JailedIpsPageResponse,
  type LatencyOverhead,
  type OperatorMetricsResponse,
  type TelemetryResponse,
  type TelemetryStats
} from '../services/api';

export type { LatencyOverhead, TelemetryStats };

export interface ThreatRecord {
  _id: string;
  clientIp: string;
  endpoint: string;
  method: string;
  timestamp: string;
  rawBody?: string;
  attackVector: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  summary: string;
  attackType?: string;
  rule?: string;
  action?: string;
  classificationVerified?: boolean;
}

export interface PrototypeJailItem {
  ip: string;
  timeRemaining: string;
  pct: number;
  trigger: string;
  lastRequest: string;
}

export type ConnectionStatus = 'connected' | 'online' | 'rate_limited' | 'reconnecting' | 'offline' | 'unauthenticated';

export interface RefetchResult {
  ok: boolean;
  partial?: boolean;
  message?: string;
}

export const formatJailedIps = (ips: JailedIpRecord[] | unknown): PrototypeJailItem[] => {
  let list: JailedIpRecord[] = [];
  if (Array.isArray(ips)) {
    list = ips as JailedIpRecord[];
  } else if (ips && typeof ips === 'object') {
    const obj = ips as Record<string, unknown>;
    if (Array.isArray(obj.jailedIps)) list = obj.jailedIps as JailedIpRecord[];
    else if (Array.isArray(obj.data)) list = obj.data as JailedIpRecord[];
    else if (Array.isArray(obj.bans)) list = obj.bans as JailedIpRecord[];
  }

  return list.map((item) => {
    const ip = item.ip || item.clientIp || 'Unknown IP';
    const rawTtl = item.ttlRemaining ?? item.ttl;
    if (rawTtl === -1) {
      return {
        ip,
        timeRemaining: 'Persistent',
        pct: 100,
        trigger: item.trigger || 'Rate limit / Signature rule',
        lastRequest: item.lastRequest || 'Blocked at edge'
      };
    }
    const ttlSec = typeof rawTtl === 'number' && Number.isFinite(rawTtl) && rawTtl >= 0 ? rawTtl : 0;
    const mins = Math.floor(ttlSec / 60);
    const secs = ttlSec % 60;
    const timeRemaining = `${mins}m ${secs < 10 ? '0' : ''}${secs}s`;
    const pct = Math.min(100, Math.round((ttlSec / 600) * 100));
    return {
      ip,
      timeRemaining,
      pct,
      trigger: item.trigger || 'Rate limit / Signature rule',
      lastRequest: item.lastRequest || 'Blocked at edge'
    };
  });
};

export const getStoredToken = (): string | null => {
  try {
    if (typeof localStorage !== 'undefined') {
      const t = localStorage.getItem('aegis_token');
      if (t) return t;
    }
  } catch {
    // Storage access fallback
  }
  return null;
};

const EMPTY_STATS: TelemetryStats = {
  totalBlocks: 0,
  criticalCount: 0,
  highCount: 0,
  tripwireCount: 0,
  overhead: undefined
};

function isValidLatencyPayload(raw: unknown): raw is LatencyOverhead {
  if (!raw || typeof raw !== 'object') return false;
  const l = raw as Record<string, unknown>;
  if (typeof l.sampleCount !== 'number' || !Number.isInteger(l.sampleCount) || l.sampleCount < 0) return false;
  const okVal = (v: unknown) => v === null || (typeof v === 'number' && Number.isFinite(v) && v >= 0);
  if (!okVal(l.p50) || !okVal(l.p95) || !okVal(l.p99)) return false;
  if (l.sampleCount === 0 && (l.p50 !== null || l.p95 !== null || l.p99 !== null)) return false;
  if (l.sampleCount > 0) {
    if (l.p50 === null || l.p95 === null || l.p99 === null) return false;
    if ((l.p50 as number) > (l.p95 as number) || (l.p95 as number) > (l.p99 as number)) return false;
  }
  return true;
}

export const useThreatTelemetry = (
  activeProjectId: string | null,
  token: string | null,
  userRole?: string | null,
  onUnauthorized?: () => void
) => {
  const [threats, setThreats] = useState<ThreatRecord[]>([]);
  const [stats, setStats] = useState<TelemetryStats>(EMPTY_STATS);
  const [metricsError, setMetricsError] = useState<boolean>(false);
  const [circuitBreakers, setCircuitBreakers] = useState<CircuitBreakerRecord[]>([]);
  const [jailedList, setJailedList] = useState<PrototypeJailItem[]>([]);
  const [jailedIpsTruncated, setJailedIpsTruncated] = useState<boolean>(false);
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>('unauthenticated');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [triggerCount, setTriggerCount] = useState<number>(0);

  const onUnauthorizedRef = useRef(onUnauthorized);
  useEffect(() => {
    onUnauthorizedRef.current = onUnauthorized;
  }, [onUnauthorized]);

  const pendingRefetchResolversRef = useRef<Array<(result: RefetchResult) => void>>([]);

  const resolvePendingRefetches = (result: RefetchResult) => {
    const resolvers = pendingRefetchResolversRef.current;
    if (resolvers.length === 0) return;
    pendingRefetchResolversRef.current = [];
    for (const resolve of resolvers) {
      resolve(result);
    }
  };

  // Settle any pending refresh promises if the hook unmounts mid-flight
  useEffect(() => {
    return () => {
      resolvePendingRefetches({ ok: false, message: 'Component unmounted.' });
    };
  }, []);

  // Reset project-scoped telemetry whenever auth token, role, or active project changes
  useEffect(() => {
    setThreats([]);
    setStats(EMPTY_STATS);
    setMetricsError(false);
    setError(null);
    if (!token || userRole !== 'operator') {
      setCircuitBreakers([]);
      setJailedList([]);
      setJailedIpsTruncated(false);
    }
    resolvePendingRefetches({ ok: false, message: 'Session or project changed.' });
  }, [activeProjectId, token, userRole]);

  useEffect(() => {
    let isMounted = true;
    let timeoutId: ReturnType<typeof setTimeout> | null = null;
    let isFetching = false;
    let requestGeneration = 0;

    const isOperator = userRole === 'operator';

    const handleUnauthorized = (gen: number) => {
      if (!isMounted || gen !== requestGeneration) return;
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      setThreats([]);
      setStats(EMPTY_STATS);
      setCircuitBreakers([]);
      setJailedList([]);
      setConnectionStatus('unauthenticated');
      setError('Session expired or unauthorized (401). Please sign in.');
      resolvePendingRefetches({ ok: false, message: 'Session expired (401).' });
      if (onUnauthorizedRef.current) {
        onUnauthorizedRef.current();
      }
    };

    const poll = async () => {
      if (isFetching) return;

      // Context token is the sole authoritative source for live polling (never resurrect from storage).
      const currentToken = token;
      if (!currentToken) {
        setConnectionStatus('unauthenticated');
        setLoading(false);
        setCircuitBreakers([]);
        setJailedList([]);
        resolvePendingRefetches({ ok: false, message: 'Sign in required for live telemetry.' });
        return;
      }

      if (typeof navigator !== 'undefined' && !navigator.onLine) {
        setConnectionStatus('offline');
        setLoading(false);
        resolvePendingRefetches({ ok: false, message: 'Offline — cannot refresh telemetry.' });
        return;
      }

      isFetching = true;
      const gen = ++requestGeneration;
      let nextDelayMs = 5000;
      let is401Unauthorized = false;

      try {
        const telemetryPromise: Promise<TelemetryResponse | null> =
          activeProjectId
            ? fetchTelemetry(activeProjectId, currentToken)
            : Promise.resolve(null);

        // Only operators poll global admin endpoints; backend enforces authorization independently.
        const breakersPromise: Promise<CircuitBreakerRecord[] | null> =
          isOperator
            ? fetchCircuitBreakers(currentToken)
            : Promise.resolve(null);

        const jailedPromise: Promise<JailedIpsPageResponse | null> =
          isOperator
            ? fetchJailedIpsPage(currentToken)
            : Promise.resolve(null);

        const metricsPromise: Promise<OperatorMetricsResponse | null> =
          isOperator
            ? fetchAdminMetrics(currentToken)
            : Promise.resolve(null);

        const [telemetryResult, breakersResult, jailedResult, metricsResult] = await Promise.allSettled([
          telemetryPromise,
          breakersPromise,
          jailedPromise,
          metricsPromise
        ]);

        if (!isMounted || gen !== requestGeneration) return;

        const results = [telemetryResult, breakersResult, jailedResult, metricsResult];

        for (const res of results) {
          if (res.status === 'rejected') {
            const reason = res.reason;
            if (reason?.status === 401 || reason?.message?.includes('401')) {
              is401Unauthorized = true;
              break;
            }
          }
        }

        if (is401Unauthorized) {
          handleUnauthorized(gen);
          return;
        }

        let isRateLimited = false;
        let retryAfterSec = 10;

        for (const res of results) {
          if (res.status === 'rejected') {
            const reason = res.reason;
            if (reason instanceof ApiError && reason.status === 429) {
              isRateLimited = true;
              if (reason.retryAfter && reason.retryAfter > 0) {
                retryAfterSec = Math.max(retryAfterSec, reason.retryAfter);
              }
            } else if (reason?.status === 429 || reason?.message?.includes('429')) {
              isRateLimited = true;
              const parsed = parseInt(reason?.retryAfter, 10);
              if (!isNaN(parsed) && parsed > 0) {
                retryAfterSec = Math.max(retryAfterSec, parsed);
              }
            }
          }
        }

        if (isRateLimited) {
          const msg = `Sync paused (rate limited). Resuming in ${retryAfterSec}s...`;
          setConnectionStatus('rate_limited');
          setError(msg);
          if (isOperator) {
            // Do not leave previously fetched latency values displayed as current during 429.
            setStats((prev) => ({ ...prev, overhead: undefined }));
            setMetricsError(true);
          }
          nextDelayMs = retryAfterSec * 1000;
          resolvePendingRefetches({ ok: false, message: msg });
          return;
        }

        let telemetrySucceeded = false;
        let telemetryFailed = false;
        let adminSucceeded = false;
        let adminFailed = false;

        if (telemetryResult.status === 'fulfilled') {
          if (telemetryResult.value) {
            const data = telemetryResult.value;
            setThreats(data.logs && data.logs.length > 0 ? data.logs : []);
            setStats((prev) => ({
              totalBlocks: data.totalBlocks || 0,
              criticalCount: data.criticalCount || 0,
              highCount: data.highCount || 0,
              tripwireCount: data.tripwireCount || data.tripwireBlocks || 0,
              overhead: isOperator ? prev.overhead : undefined
            }));
            telemetrySucceeded = true;
          }
        } else {
          telemetryFailed = true;
        }

        if (isOperator) {
          if (metricsResult.status === 'fulfilled' && isValidLatencyPayload(metricsResult.value?.latency)) {
            setStats((prev) => ({ ...prev, overhead: metricsResult.value!.latency }));
            setMetricsError(false);
            adminSucceeded = true;
          } else {
            // R43: Clear stale metrics on 403/503/malformed response and mark failure separately from 0 samples.
            setStats((prev) => ({ ...prev, overhead: undefined }));
            setMetricsError(true);
            adminFailed = true;
          }
          if (breakersResult.status === 'fulfilled') {
            setCircuitBreakers(breakersResult.value || []);
            adminSucceeded = true;
          } else {
            adminFailed = true;
          }

          if (jailedResult.status === 'fulfilled') {
            const page = jailedResult.value;
            setJailedList(formatJailedIps(page?.jailedIps || []));
            setJailedIpsTruncated(Boolean(page?.truncated));
            adminSucceeded = true;
          } else {
            adminFailed = true;
          }
        }

        const anySuccess = telemetrySucceeded || adminSucceeded;
        const anyFailure = telemetryFailed || adminFailed;

        if (telemetryFailed && adminSucceeded) {
          const msg = 'Project telemetry failed to refresh (admin data updated).';
          setConnectionStatus('connected');
          setError(msg);
          resolvePendingRefetches({ ok: false, partial: true, message: msg });
        } else if (anySuccess && !anyFailure) {
          setConnectionStatus('connected');
          setError(null);
          resolvePendingRefetches({ ok: true });
        } else if (anySuccess && anyFailure) {
          const msg = 'Telemetry partially refreshed (one or more endpoints unavailable).';
          setConnectionStatus('connected');
          setError(msg);
          resolvePendingRefetches({ ok: false, partial: true, message: msg });
        } else if (anyFailure) {
          const msg = 'Failed to retrieve telemetry from gateway.';
          setConnectionStatus('reconnecting');
          setError(msg);
          resolvePendingRefetches({ ok: false, message: msg });
        } else if (!activeProjectId && !isOperator) {
          setConnectionStatus('connected');
          setError(null);
          resolvePendingRefetches({ ok: false, message: 'No active project selected.' });
        }
      } catch (err: any) {
        if (!isMounted || gen !== requestGeneration) return;
        if (err?.status === 401 || err?.message?.includes('401')) {
          is401Unauthorized = true;
          handleUnauthorized(gen);
          return;
        }
        if (typeof navigator !== 'undefined' && !navigator.onLine) {
          setConnectionStatus('offline');
          resolvePendingRefetches({ ok: false, message: 'Offline — cannot refresh telemetry.' });
          return;
        }
        const msg = err?.message || 'Failed to retrieve telemetry.';
        setConnectionStatus('reconnecting');
        setError(msg);
        resolvePendingRefetches({ ok: false, message: msg });
      } finally {
        if (isMounted && gen === requestGeneration) {
          setLoading(false);
          isFetching = false;
          const isOffline = typeof navigator !== 'undefined' && !navigator.onLine;
          if (!isOffline && !is401Unauthorized) {
            timeoutId = setTimeout(() => {
              poll();
            }, nextDelayMs);
          }
        }
      }
    };

    const handleOnline = () => {
      if (!token) {
        setConnectionStatus('unauthenticated');
        return;
      }
      setConnectionStatus('connected');
      setError(null);
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      poll();
    };

    const handleOffline = () => {
      setConnectionStatus('offline');
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
    };

    if (typeof window !== 'undefined') {
      window.addEventListener('online', handleOnline);
      window.addEventListener('offline', handleOffline);
    }

    poll();

    return () => {
      isMounted = false;
      requestGeneration++;
      if (typeof window !== 'undefined') {
        window.removeEventListener('online', handleOnline);
        window.removeEventListener('offline', handleOffline);
      }
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
    };
  }, [activeProjectId, token, userRole, triggerCount]);

  const refetch = useCallback((): Promise<RefetchResult> => {
    if (!token) {
      return Promise.resolve({ ok: false, message: 'Sign in required for live telemetry.' });
    }
    return new Promise<RefetchResult>((resolve) => {
      pendingRefetchResolversRef.current.push(resolve);
      setTriggerCount((prev) => prev + 1);
    });
  }, [token]);

  return {
    threats,
    stats,
    metricsError,
    circuitBreakers,
    setCircuitBreakers,
    jailedIps: jailedList,
    setJailedIps: setJailedList,
    jailedIpsTruncated,
    jailedList,
    setJailedList,
    connectionStatus,
    loading,
    error,
    refetch
  };
};
