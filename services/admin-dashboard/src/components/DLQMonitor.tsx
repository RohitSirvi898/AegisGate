import { useEffect, useRef, useState } from 'react';

import { useToast } from '../context/ToastContext';
import { ApiError, fetchDeadLetterLogs, type DeadLetterLog } from '../services/api';
import { CloseIcon, ShieldCheckIcon } from './Icons';

interface DLQMonitorProps {
  activeProjectId: string | null;
  token: string | null;
  onUnauthorized?: () => void;
}

interface DisplayMessage {
  id: string;
  time: string;
  receivedFull: string;
  reason: string;
  retries: string;
  payload: string;
}

const prototypeMockMessages: DisplayMessage[] = [
  {
    id: 'DLQ-3071',
    time: '13:12:44',
    receivedFull: '2026-10-03 13:12:44 UTC',
    reason: 'Invalid JSON',
    retries: '3 of 3',
    payload: '{"event": "request_blocked", "rule": "sqli.tautology"}'
  },
  {
    id: 'DLQ-3070',
    time: '12:58:02',
    receivedFull: '2026-10-03 12:58:02 UTC',
    reason: 'Schema validation failed',
    retries: '3 of 3',
    payload: '{"event": "request_blocked", "rule": "traversal.dotdot"}'
  },
  {
    id: 'DLQ-3068',
    time: '11:47:19',
    receivedFull: '2026-10-03 11:47:19 UTC',
    reason: 'MongoDB write rejected',
    retries: '3 of 3',
    payload: '{"event": "request_blocked", "rule": "xss.event-handler"}'
  }
];

export default function DLQMonitor({ activeProjectId, token, onUnauthorized }: DLQMonitorProps) {
  const [messages, setMessages] = useState<DisplayMessage[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [inspectOpen, setInspectOpen] = useState<boolean>(true);
  const [lastRefreshed, setLastRefreshed] = useState<string>('13:26:02 UTC');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [isSimulationEmpty, setIsSimulationEmpty] = useState<boolean>(true);
  const requestGenRef = useRef<number>(0);

  const { showToast } = useToast();

  const loadData = async () => {
    const gen = ++requestGenRef.current;
    const now = new Date();
    const utcTime = now.toTimeString().split(' ')[0] + ' UTC';
    setLastRefreshed(utcTime);

    if (!token) {
      setError(null);
      setMessages([]);
      setIsSimulationEmpty((prev) => !prev);
      setLoading(false);
      return;
    }

    if (!activeProjectId) {
      setError(null);
      setMessages([]);
      setIsSimulationEmpty(true);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const liveLogs: DeadLetterLog[] = await fetchDeadLetterLogs(activeProjectId, token);
      if (gen !== requestGenRef.current) return;

      const mapped: DisplayMessage[] = (liveLogs || []).map((log) => {
        const timePart = log.timestamp ? log.timestamp.split('T')[1]?.slice(0, 8) || '12:00:00' : '12:00:00';
        return {
          id: log._id ? (log._id.length > 10 ? 'DLQ-' + log._id.slice(-4) : log._id) : 'DLQ-9999',
          time: timePart,
          receivedFull: log.timestamp || `${now.toISOString().split('T')[0]} ${timePart} UTC`,
          reason: log.errorReason || 'Processing failure',
          retries: `${log.retryCount ?? 3} of 3`,
          payload: log.rawBody || JSON.stringify(log.payload || { event: 'request_blocked' }, null, 2)
        };
      });
      setMessages(mapped);
      setIsSimulationEmpty(mapped.length === 0);
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        setMessages([]);
        setError('Session expired (401). Please sign in again.');
        if (onUnauthorized) onUnauthorized();
        return;
      }
      setMessages([]);
      setError(err?.message || 'Failed to load dead-letter queue from gateway.');
    } finally {
      if (gen === requestGenRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    // Clear previous project/session state immediately and invalidate in-flight requests
    requestGenRef.current++;
    setMessages([]);
    setError(null);
    setSelectedIndex(0);
    setLoading(false);

    if (activeProjectId && token) {
      loadData();
    } else {
      setIsSimulationEmpty(true);
    }
    return () => {
      requestGenRef.current++;
    };
  }, [activeProjectId, token]);

  const activeList = token ? messages : (isSimulationEmpty ? [] : prototypeMockMessages);
  const selectedMsg = activeList[selectedIndex] || activeList[0];

  const handleCopyPayload = () => {
    if (selectedMsg) {
      navigator.clipboard?.writeText(selectedMsg.payload);
      showToast('Copied');
    }
  };

  const colGrid = '110px 100px 1fr 70px 60px';

  return (
    <div className="main" style={{ width: '1440px', margin: 'auto' }}>
      {/* Header bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div className="pt">Dead-letter queue</div>
          <div style={{ color: 'var(--t2)', marginTop: '4px', whiteSpace: 'nowrap' }}>
            Unprocessable poison messages rejected by the consumer are routed to{' '}
            <span className="in mono" style={{ padding: '2px 6px', borderRadius: '2px' }}>
              aegis.audit.dlq
            </span>
            .
          </div>
        </div>
        <div style={{ display: 'flex', gap: '16px', alignItems: 'center' }}>
          <span className="cap">Last refreshed {lastRefreshed}</span>
          <button className="sc" onClick={loadData} disabled={loading}>
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {/* Stat card */}
      <div className="card" style={{ width: '320px', display: 'grid', gap: '8px' }}>
        <span style={{ color: 'var(--t2)', fontWeight: 500 }}>Poison messages</span>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span className="kvv">{activeList.length}</span>
          {activeList.length === 0 ? (
            <span className="p" style={{ ['--c' as any]: 'var(--ok)' }}>
              <i></i>Healthy
            </span>
          ) : (
            <span className="p" style={{ ['--c' as any]: 'var(--med)' }}>
              <i></i>Needs review
            </span>
          )}
        </div>
      </div>

      {/* Queue Body */}
      {error ? (
        <div className="card" style={{ textAlign: 'center', padding: '56px', display: 'grid', gap: '12px', justifyItems: 'center' }}>
          <span className="p" style={{ ['--c' as any]: 'var(--crit)' }}>
            <i></i>Load failed
          </span>
          <div className="ct">Unable to load dead-letter messages</div>
          <div style={{ color: 'var(--t2)' }}>{error}</div>
        </div>
      ) : activeList.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '72px', display: 'grid', gap: '12px', justifyItems: 'center' }}>
          <span style={{ color: 'var(--ok)', display: 'inline-flex' }}>
            <ShieldCheckIcon size={40} />
          </span>
          <span className="p" style={{ ['--c' as any]: 'var(--ok)' }}>
            <i></i>Queue healthy
          </span>
          <div className="ct">No dead-lettered messages</div>
          <div style={{ color: 'var(--t2)' }}>
            All telemetry events are being processed without failures.
          </div>
        </div>
      ) : (
        <div className="row" style={{ gridTemplateColumns: '62fr 38fr' }}>
          {/* Failed Messages Table */}
          <div className="card">
            <div className="ct" style={{ marginBottom: '12px' }}>Failed messages</div>
            <div className="tr h" style={{ gridTemplateColumns: colGrid }}>
              <span>Received (UTC)</span>
              <span>Message ID</span>
              <span>Failure reason</span>
              <span>Retries</span>
              <span>Action</span>
            </div>

            {activeList.map((r, i) => (
              <div
                key={r.id + i}
                className={`tr ${selectedIndex === i && inspectOpen ? 'sel' : ''}`}
                style={{ gridTemplateColumns: colGrid }}
              >
                <span>{r.time}</span>
                <span className="mono">{r.id}</span>
                <span>{r.reason}</span>
                <span>{r.retries}</span>
                <button
                  type="button"
                  className="lk"
                  onClick={() => {
                    setSelectedIndex(i);
                    setInspectOpen(true);
                  }}
                >
                  Inspect
                </button>
              </div>
            ))}

            <div className="cap" style={{ marginTop: '16px' }}>
              Showing {activeList.length} of {activeList.length} messages
            </div>
          </div>

          {/* Inspect Drawer / Details Card */}
          <div className="card" style={{ alignSelf: 'start' }}>
            {inspectOpen && selectedMsg ? (
              <>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '16px', alignItems: 'center' }}>
                  <span className="ct">Message details</span>
                  <span
                    style={{ cursor: 'pointer', color: 'var(--t3)', display: 'inline-flex' }}
                    onClick={() => setInspectOpen(false)}
                    title="Close details"
                  >
                    <CloseIcon size={16} />
                  </span>
                </div>

                <div style={{ display: 'grid', gap: '10px', marginBottom: '16px' }}>
                  <div className="kv">
                    <span style={{ color: 'var(--t3)' }}>Message ID</span>
                    <span className="mono">{selectedMsg.id}</span>
                  </div>
                  <div className="kv">
                    <span style={{ color: 'var(--t3)' }}>Received</span>
                    <span>{selectedMsg.receivedFull}</span>
                  </div>
                  <div className="kv">
                    <span style={{ color: 'var(--t3)' }}>Failure reason</span>
                    <span>{selectedMsg.reason}</span>
                  </div>
                  <div className="kv">
                    <span style={{ color: 'var(--t3)' }}>Retries</span>
                    <span>{selectedMsg.retries}</span>
                  </div>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <label style={{ margin: 0 }}>Payload (truncated to 2 KB)</label>
                  <button type="button" className="sc sm" onClick={handleCopyPayload}>
                    Copy
                  </button>
                </div>

                <pre className="in mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {selectedMsg.payload}
                </pre>
              </>
            ) : (
              <div className="cap" style={{ padding: '40px 0', textAlign: 'center' }}>
                Select a message to inspect its details
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
