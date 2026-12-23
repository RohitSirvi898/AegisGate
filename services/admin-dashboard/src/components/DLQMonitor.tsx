import { useEffect, useRef, useState } from 'react';

import { useToast } from '../context/ToastContext';
import {
  ApiError,
  fetchDeadLetterLogs,
  purgeDeadLetterMessage,
  retryDeadLetterMessage,
  type DeadLetterLog
} from '../services/api';
import { CloseIcon, ShieldCheckIcon } from './Icons';

interface DLQMonitorProps {
  activeProjectId: string | null;
  token: string | null;
  onUnauthorized?: () => void;
}

interface DisplayMessage {
  rawId: string;
  displayId: string;
  time: string;
  receivedFull: string;
  reason: string;
  retries: string;
  status: string;
  replayable: boolean;
  payload: string;
}

const prototypeMockMessages: DisplayMessage[] = [
  {
    rawId: 'sample-3071',
    displayId: 'sample-3071',
    time: '13:12:44',
    receivedFull: '2026-10-03 13:12:44 UTC',
    reason: 'Invalid JSON (sample)',
    retries: '0',
    status: 'sample',
    replayable: false,
    payload: '{"event": "request_blocked", "rule": "sqli.tautology"}'
  },
  {
    rawId: 'sample-3070',
    displayId: 'sample-3070',
    time: '12:58:02',
    receivedFull: '2026-10-03 12:58:02 UTC',
    reason: 'Schema validation failed (sample)',
    retries: '0',
    status: 'sample',
    replayable: false,
    payload: '{"event": "request_blocked", "rule": "traversal.dotdot"}'
  },
  {
    rawId: 'sample-3068',
    displayId: 'sample-3068',
    time: '11:47:19',
    receivedFull: '2026-10-03 11:47:19 UTC',
    reason: 'MongoDB write rejected (sample)',
    retries: '3',
    status: 'sample',
    replayable: false,
    payload: '{"event": "request_blocked", "rule": "xss.event-handler"}'
  }
];

function shortenDisplayId(id: string): string {
  return id.length > 10 ? `...${id.slice(-8)}` : id;
}

export default function DLQMonitor({ activeProjectId, token, onUnauthorized }: DLQMonitorProps) {
  const [messages, setMessages] = useState<DisplayMessage[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [inspectOpen, setInspectOpen] = useState<boolean>(true);
  const [lastRefreshed, setLastRefreshed] = useState<string>('—');
  const [loading, setLoading] = useState<boolean>(false);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [isSimulationEmpty, setIsSimulationEmpty] = useState<boolean>(true);
  const requestGenRef = useRef<number>(0);

  const { showToast } = useToast();

  const loadData = async () => {
    const gen = ++requestGenRef.current;
    const now = new Date();
    const utcTime = now.toTimeString().split(' ')[0] + ' UTC';
    setLastRefreshed(utcTime);
    setActionError(null);
    setActionNotice(null);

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
        const ts = typeof log.timestamp === 'string' ? log.timestamp : '';
        const timePart = ts.includes('T') ? ts.split('T')[1]?.slice(0, 8) || ts : ts || '—';
        return {
          rawId: log._id,
          displayId: shortenDisplayId(log._id),
          time: timePart,
          receivedFull: ts || '—',
          reason: log.errorReason || 'Processing failure',
          retries: typeof log.retryCount === 'number' ? String(log.retryCount) : '0',
          status: log.status || 'legacy',
          replayable: log.replayable === true,
          payload: typeof log.rawBody === 'string' ? log.rawBody : ''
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
    setActionError(null);
    setActionNotice(null);
    setActionBusyId(null);
    setSelectedIndex(0);
    setLoading(false);

    if (activeProjectId && token) {
      void loadData();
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
    if (selectedMsg && selectedMsg.payload) {
      navigator.clipboard?.writeText(selectedMsg.payload);
      showToast('Copied');
    }
  };

  const handleRetry = async (msg: DisplayMessage) => {
    if (!token || !activeProjectId || !msg.replayable || actionBusyId) return;
    const gen = requestGenRef.current;
    setActionBusyId(msg.rawId);
    setActionError(null);
    setActionNotice(null);
    try {
      await retryDeadLetterMessage(msg.rawId, activeProjectId, token);
      if (gen !== requestGenRef.current) return;
      setActionNotice('Replay confirmed by broker and queued for asynchronous reprocessing.');
      showToast('Replay queued');
      await loadData();
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        setMessages([]);
        setError('Session expired (401). Please sign in again.');
        if (onUnauthorized) onUnauthorized();
        return;
      }
      setActionError(err?.message || 'Failed to replay dead-letter message.');
    } finally {
      if (gen === requestGenRef.current) {
        setActionBusyId(null);
      }
    }
  };

  const handlePurge = async (msg: DisplayMessage) => {
    if (!token || !activeProjectId || actionBusyId) return;
    if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
      const confirmed = window.confirm('Purge this dead-letter record? This action cannot be undone.');
      if (!confirmed) return;
    }
    const gen = requestGenRef.current;
    setActionBusyId(msg.rawId);
    setActionError(null);
    setActionNotice(null);
    try {
      await purgeDeadLetterMessage(msg.rawId, activeProjectId, token);
      if (gen !== requestGenRef.current) return;
      setActionNotice('Dead-letter record purged.');
      showToast('Message purged');
      await loadData();
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        setMessages([]);
        setError('Session expired (401). Please sign in again.');
        if (onUnauthorized) onUnauthorized();
        return;
      }
      setActionError(err?.message || 'Failed to purge dead-letter message.');
    } finally {
      if (gen === requestGenRef.current) {
        setActionBusyId(null);
      }
    }
  };

  const colGrid = '110px 110px 1fr 90px 70px 60px';

  return (
    <div className="main" style={{ width: '1440px', margin: 'auto' }}>
      {/* Header bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div className="pt">Dead-letter queue</div>
          <div style={{ color: 'var(--t2)', marginTop: '4px', whiteSpace: 'nowrap' }}>
            Persisted dead-letter records bridged from{' '}
            <span className="in mono" style={{ padding: '2px 6px', borderRadius: '2px' }}>
              aegis.audit.dlq.v2
            </span>
            .
          </div>
        </div>
        <div style={{ display: 'flex', gap: '16px', alignItems: 'center' }}>
          <span className="cap">Last refreshed {lastRefreshed}</span>
          <button className="sc" onClick={loadData} disabled={loading || actionBusyId !== null}>
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {/* Stat card */}
      <div className="card" style={{ width: '320px', display: 'grid', gap: '8px' }}>
        <span style={{ color: 'var(--t2)', fontWeight: 500 }}>Persisted records</span>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span className="kvv">{activeList.length}</span>
          {activeList.length === 0 ? (
            <span className="p" style={{ ['--c' as any]: 'var(--ok)' }}>
              <i></i>None persisted
            </span>
          ) : (
            <span className="p" style={{ ['--c' as any]: 'var(--med)' }}>
              <i></i>Needs review
            </span>
          )}
        </div>
      </div>

      {actionError && (
        <div className="card" role="alert" style={{ color: 'var(--crit)', padding: '12px 16px' }}>
          {actionError}
        </div>
      )}
      {actionNotice && (
        <div className="card" role="status" style={{ color: 'var(--ok)', padding: '12px 16px' }}>
          {actionNotice}
        </div>
      )}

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
            <i></i>No persisted records
          </span>
          <div className="ct">No dead-lettered messages</div>
          <div style={{ color: 'var(--t2)' }}>
            No persisted dead-letter entries were found for this project.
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
              <span>Status</span>
              <span>Attempts</span>
              <span>Action</span>
            </div>

            {activeList.map((r, i) => (
              <div
                key={r.rawId}
                className={`tr ${selectedIndex === i && inspectOpen ? 'sel' : ''}`}
                style={{ gridTemplateColumns: colGrid }}
              >
                <span>{r.time}</span>
                <span className="mono" title={r.rawId}>{r.displayId}</span>
                <span>{r.reason}</span>
                <span>{r.status}</span>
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
              Showing {activeList.length} of {activeList.length} persisted records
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
                    <span className="mono" title={selectedMsg.rawId}>{selectedMsg.displayId}</span>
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
                    <span style={{ color: 'var(--t3)' }}>Status</span>
                    <span>{selectedMsg.status}</span>
                  </div>
                  <div className="kv">
                    <span style={{ color: 'var(--t3)' }}>Attempts</span>
                    <span>{selectedMsg.retries}</span>
                  </div>
                </div>

                {token && (
                  <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
                    <button
                      type="button"
                      className="sc sm"
                      onClick={() => handleRetry(selectedMsg)}
                      disabled={!selectedMsg.replayable || actionBusyId !== null}
                    >
                      {actionBusyId === selectedMsg.rawId ? 'Processing...' : 'Replay'}
                    </button>
                    <button
                      type="button"
                      className="sc sm"
                      onClick={() => handlePurge(selectedMsg)}
                      disabled={actionBusyId !== null}
                    >
                      Purge
                    </button>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <label style={{ margin: 0 }}>Payload preview (truncated to 2 KB)</label>
                  <button
                    type="button"
                    className="sc sm"
                    onClick={handleCopyPayload}
                    disabled={!selectedMsg.payload}
                  >
                    Copy
                  </button>
                </div>

                <pre className="in mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {selectedMsg.payload || '(no preview available)'}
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
