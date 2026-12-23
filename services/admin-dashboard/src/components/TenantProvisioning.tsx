import React, { useEffect, useRef, useState } from 'react';

import { useToast } from '../context/ToastContext';
import { ApiError, createProject, type Project } from '../services/api';
import { WarningIcon } from './Icons';

interface TenantProvisioningProps {
  token: string | null;
  onProjectCreated?: (project: Project) => void;
  onUnauthorized?: () => void;
}

export default function TenantProvisioning({ token, onProjectCreated, onUnauthorized }: TenantProvisioningProps) {
  const [projectName, setProjectName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [provisioned, setProvisioned] = useState<{ _id: string; projectName: string; apiKey: string } | null>(null);
  const sessionGenRef = useRef<number>(0);
  const { showToast } = useToast();

  // Clear provisioned secret and form state on session/auth changes or unmount
  useEffect(() => {
    sessionGenRef.current++;
    setProvisioned(null);
    setError(null);
    setProjectName('');
    setLoading(false);
    return () => {
      sessionGenRef.current++;
    };
  }, [token]);

  const handleCopy = (text: string) => {
    navigator.clipboard?.writeText(text);
    showToast('Copied');
  };

  const handleGenerateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projectName.trim()) return;
    if (!token) {
      setError('Sign in required. Provisioning is disabled in read-only sample mode.');
      return;
    }

    const gen = sessionGenRef.current;
    setError(null);
    setLoading(true);
    try {
      const result = await createProject({ name: projectName.trim(), projectName: projectName.trim() }, token);
      if (gen !== sessionGenRef.current) return;
      setProvisioned({
        _id: result.project._id,
        projectName: result.project.projectName,
        apiKey: result.apiKey
      });
      if (onProjectCreated) onProjectCreated(result.project);
    } catch (err: any) {
      if (gen !== sessionGenRef.current) return;
      setProvisioned(null);
      if (err instanceof ApiError && err.status === 401) {
        if (onUnauthorized) onUnauthorized();
        return;
      }
      const message = err?.message || 'Failed to provision project. Please try again.';
      setError(message);
      showToast(message);
    } finally {
      if (gen === sessionGenRef.current) {
        setLoading(false);
      }
    }
  };

  return (
    <div className="main" style={{ width: '800px', margin: 'auto' }}>
      <div>
        <div className="pt">Provision a tenant</div>
        <div style={{ color: 'var(--t2)', marginTop: '4px' }}>
          Register a new tenant to generate its project ID and API key.
        </div>
      </div>

      <div className="card">
        <div className="ct" style={{ marginBottom: '16px' }}>New project</div>
        {!token && (
          <div className="nt" style={{ background: 'rgba(216, 194, 122, 0.14)', color: '#E6D6A0', marginBottom: '16px' }}>
            Read-only sample preview. Sign in to provision a real project and API key.
          </div>
        )}
        {error && (
          <div className="nt" style={{ background: 'rgba(224, 112, 127, 0.14)', color: '#EDA0AA', marginBottom: '16px' }}>
            {error}
          </div>
        )}
        <form onSubmit={handleGenerateKey}>
          <label>Project name</label>
          <div className="fld" style={{ marginBottom: '16px' }}>
            <input
              placeholder="e.g. Production payment portal"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              disabled={!token || loading}
            />
          </div>
          <button
            type="submit"
            className="pr"
            disabled={!token || !projectName.trim() || loading}
          >
            {loading ? 'Generating...' : 'Generate API key'}
          </button>
        </form>
      </div>

      {provisioned && (
        <div className="card" style={{ display: 'grid', gap: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="ct">Project provisioned</span>
            <span className="p" style={{ ['--c' as any]: 'var(--ok)' }}>
              <i></i>Provisioned
            </span>
          </div>

          <div className="kv">
            <span style={{ color: 'var(--t3)' }}>Project name</span>
            <span>{provisioned.projectName}</span>
          </div>

          <div className="kv">
            <span style={{ color: 'var(--t3)' }}>Project ID</span>
            <span style={{ display: 'flex', gap: '12px', alignItems: 'center' }}>
              <span className="mono">{provisioned._id}</span>
              <button
                type="button"
                className="sc sm"
                onClick={() => handleCopy(provisioned._id)}
              >
                Copy
              </button>
            </span>
          </div>

          <div className="kv">
            <span style={{ color: 'var(--t3)' }}>API key</span>
            <span
              className="in mono"
              style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px' }}
            >
              <span>{provisioned.apiKey}</span>
              <button
                type="button"
                className="sc sm"
                onClick={() => handleCopy(provisioned.apiKey)}
              >
                Copy
              </button>
            </span>
          </div>

          <div
            className="nt"
            style={{
              background: 'rgba(216, 194, 122, 0.14)',
              color: '#E6D6A0',
              display: 'flex',
              gap: '8px',
              alignItems: 'center',
              margin: 0
            }}
          >
            <span style={{ color: 'var(--med)', display: 'inline-flex' }}>
              <WarningIcon size={16} />
            </span>
            <span>Store this key safely. For security reasons, it cannot be recovered or viewed again.</span>
          </div>
        </div>
      )}
    </div>
  );
}
