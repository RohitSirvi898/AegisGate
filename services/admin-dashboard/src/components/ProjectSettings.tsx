import { useEffect, useRef, useState } from 'react';

import { useToast } from '../context/ToastContext';
import {
  ApiError,
  revokeProjectApiKey,
  rotateProjectApiKey,
  updateProjectSettings,
  type Project
} from '../services/api';
import { CopyIcon, EyeIcon } from './Icons';

interface ProjectSettingsProps {
  activeProject: Project | null;
  token: string | null;
  onProjectUpdated?: (updatedProject: Project) => void;
  onUnauthorized?: () => void;
}

export default function ProjectSettings({ activeProject, token, onProjectUpdated, onUnauthorized }: ProjectSettingsProps) {
  const [dryRun, setDryRun] = useState<boolean>(() => activeProject ? (activeProject.dryRun ?? false) : false);
  const [signatureFilter, setSignatureFilter] = useState<boolean>(() => activeProject ? (activeProject.enableLLMAudit ?? true) : true);
  const [upstreamUrl, setUpstreamUrl] = useState<string>(() =>
    token ? (activeProject?.targetUrl || '') : (activeProject?.targetUrl || 'https://api.smartbill.live')
  );
  const [slackWebhookUrl, setSlackWebhookUrl] = useState<string>(() =>
    token ? (activeProject?.slackWebhookUrl || '') : (activeProject?.slackWebhookUrl || 'https://hooks.slack.com/services/T000/B000/••••••••••')
  );
  const [discordWebhookUrl, setDiscordWebhookUrl] = useState<string>(() =>
    token ? (activeProject?.discordWebhookUrl || '') : (activeProject?.discordWebhookUrl || 'https://discord.com/api/webhooks/123456789/••••••••••')
  );
  const [unmaskSlack, setUnmaskSlack] = useState<boolean>(false);
  const [unmaskDiscord, setUnmaskDiscord] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [keyActionLoading, setKeyActionLoading] = useState<boolean>(false);
  const [confirmKeyAction, setConfirmKeyAction] = useState<'rotate' | 'revoke' | null>(null);
  const [rotatedApiKey, setRotatedApiKey] = useState<string | null>(null);
  const requestGenRef = useRef<number>(0);

  const { showToast } = useToast();

  useEffect(() => {
    requestGenRef.current++;
    setSaving(false);
    setSaveError(null);
    setKeyActionLoading(false);
    setConfirmKeyAction(null);
    setRotatedApiKey(null);
    setUnmaskSlack(false);
    setUnmaskDiscord(false);
    if (token) {
      if (activeProject) {
        setDryRun(activeProject.dryRun ?? false);
        setSignatureFilter(activeProject.enableLLMAudit ?? true);
        setUpstreamUrl(activeProject.targetUrl || '');
        setSlackWebhookUrl(activeProject.slackWebhookUrl || '');
        setDiscordWebhookUrl(activeProject.discordWebhookUrl || '');
      } else {
        setDryRun(false);
        setSignatureFilter(true);
        setUpstreamUrl('');
        setSlackWebhookUrl('');
        setDiscordWebhookUrl('');
      }
    } else {
      // Unauthenticated demo / preview mode
      setDryRun(activeProject?.dryRun ?? false);
      setSignatureFilter(activeProject?.enableLLMAudit ?? true);
      setUpstreamUrl(activeProject?.targetUrl || 'https://api.smartbill.live');
      setSlackWebhookUrl(activeProject?.slackWebhookUrl || 'https://hooks.slack.com/services/T000/B000/••••••••••');
      setDiscordWebhookUrl(activeProject?.discordWebhookUrl || 'https://discord.com/api/webhooks/123456789/••••••••••');
    }
    return () => {
      requestGenRef.current++;
    };
  }, [activeProject, activeProject?._id, token]);

  const urlRegex = /^https?:\/\/[\w.-]+(:\d+)?(\/.*)?$/;
  const isBadUpstream = upstreamUrl.trim().length > 0 && !urlRegex.test(upstreamUrl.trim());

  const handleCopyId = () => {
    const idToCopy = activeProject?._id || (token ? '' : '6ab6b48a79e7eaec68377b1b');
    if (!idToCopy) return;
    navigator.clipboard?.writeText(idToCopy);
    showToast('Copied');
  };

  const handleRotateKey = async () => {
    if (!token || !activeProject) return;
    const gen = requestGenRef.current;
    setSaveError(null);
    setConfirmKeyAction(null);
    setKeyActionLoading(true);
    try {
      const result = await rotateProjectApiKey(activeProject._id, token, activeProject.apiKeyVersion);
      if (gen !== requestGenRef.current) return;
      setRotatedApiKey(result.apiKey);
      if (onProjectUpdated) onProjectUpdated(result.project);
      showToast('API key rotated');
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        if (onUnauthorized) onUnauthorized();
        return;
      }
      const msg = err?.message || 'Failed to rotate API key.';
      setSaveError(msg);
      showToast(msg);
    } finally {
      if (gen === requestGenRef.current) {
        setKeyActionLoading(false);
      }
    }
  };

  const handleRevokeKey = async () => {
    if (!token || !activeProject) return;
    const gen = requestGenRef.current;
    setSaveError(null);
    setConfirmKeyAction(null);
    setKeyActionLoading(true);
    try {
      const result = await revokeProjectApiKey(activeProject._id, token, activeProject.apiKeyVersion);
      if (gen !== requestGenRef.current) return;
      setRotatedApiKey(null);
      if (onProjectUpdated) onProjectUpdated(result.project);
      showToast('API key revoked');
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        if (onUnauthorized) onUnauthorized();
        return;
      }
      const msg = err?.message || 'Failed to revoke API key.';
      setSaveError(msg);
      showToast(msg);
    } finally {
      if (gen === requestGenRef.current) {
        setKeyActionLoading(false);
      }
    }
  };

  const handleSave = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (isBadUpstream) return;
    if (!token) {
      setSaveError('Sign in required. Settings cannot be saved in read-only sample mode.');
      return;
    }
    if (!activeProject) return;

    const gen = requestGenRef.current;
    setSaveError(null);
    setSaving(true);
    try {
      const updated = await updateProjectSettings(
        activeProject._id,
        {
          dryRun,
          enableLLMAudit: signatureFilter,
          targetUrl: upstreamUrl.trim(),
          slackWebhookUrl: slackWebhookUrl.trim(),
          discordWebhookUrl: discordWebhookUrl.trim()
        },
        token
      );
      if (gen !== requestGenRef.current) return;
      if (onProjectUpdated) onProjectUpdated(updated);
      showToast('Settings saved');
    } catch (err: any) {
      if (gen !== requestGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        if (onUnauthorized) onUnauthorized();
        return;
      }
      const msg = err?.message || 'Failed to save project settings.';
      setSaveError(msg);
      showToast(msg);
    } finally {
      if (gen === requestGenRef.current) {
        setSaving(false);
      }
    }
  };

  if (token && !activeProject) {
    return (
      <div className="main" style={{ width: '960px', margin: 'auto' }}>
        <div>
          <div className="pt">Project settings</div>
          <div style={{ color: 'var(--t2)', marginTop: '4px' }}>
            No tenant project selected.
          </div>
        </div>
        <div className="card" style={{ textAlign: 'center', padding: '48px 24px', display: 'grid', gap: '12px', justifyItems: 'center' }}>
          <div style={{ color: 'var(--t2)' }}>
            Please provision a tenant project first to configure enforcement, routing, and alert webhooks.
          </div>
        </div>
      </div>
    );
  }

  const projectName = activeProject?.projectName || (token ? 'No Project Selected' : 'payments-api');
  const projectId = activeProject?._id || (token ? '' : '6ab6b48a79e7eaec68377b1b');

  return (
    <div className="main" style={{ width: '960px', margin: 'auto' }}>
      <div>
        <div className="pt">Project settings</div>
        <div style={{ color: 'var(--t2)', marginTop: '4px' }}>
          Configure enforcement, upstream routing and alerts for {projectName}.
        </div>
      </div>

      <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
        <span className="in cap" style={{ padding: '4px 10px', borderRadius: '2px' }}>
          Project ID
        </span>
        <span className="mono">{projectId || '—'}</span>
        {projectId && (
          <span
            style={{ cursor: 'pointer', color: 'var(--t3)', display: 'inline-flex' }}
            onClick={handleCopyId}
            title="Copy Project ID"
          >
            <CopyIcon size={16} />
          </span>
        )}
      </div>

      {/* API Key Lifecycle */}
      <div className="card" style={{ display: 'grid', gap: '16px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="ct">API key</span>
          <span
            className="p"
            style={{
              ['--c' as any]:
                (activeProject?.apiKeyStatus || 'active') === 'active'
                  ? 'var(--ok)'
                  : 'var(--crit)'
            }}
          >
            <i></i>
            {activeProject?.apiKeyStatus || 'active'}
          </span>
        </div>

        <div className="kv">
          <span style={{ color: 'var(--t3)' }}>Key identifier</span>
          <span className="mono">
            {activeProject?.apiKeyPrefix || 'ag_live_'}••••{activeProject?.apiKeyLast4 || '0000'}
            {activeProject?.apiKeyVersion ? ` (v${activeProject.apiKeyVersion})` : ''}
          </span>
        </div>

        {rotatedApiKey && (
          <div className="in" style={{ display: 'grid', gap: '8px', padding: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
              <span className="mono" style={{ wordBreak: 'break-all' }}>{rotatedApiKey}</span>
              <button
                type="button"
                className="sc sm"
                onClick={() => {
                  navigator.clipboard?.writeText(rotatedApiKey);
                  showToast('Copied');
                }}
              >
                Copy
              </button>
            </div>
            <div className="cap" style={{ color: '#E6D6A0' }}>
              Save this new API key now. For security reasons, it cannot be viewed again.
            </div>
          </div>
        )}

        {confirmKeyAction === 'rotate' ? (
          <div className="nt" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', margin: 0 }}>
            <span>Rotating invalidates the current API key immediately. Continue?</span>
            <span style={{ display: 'flex', gap: '8px' }}>
              <button type="button" className="sc sm" onClick={() => setConfirmKeyAction(null)} disabled={keyActionLoading}>
                Cancel
              </button>
              <button type="button" className="pr sm" onClick={() => handleRotateKey()} disabled={keyActionLoading}>
                {keyActionLoading ? 'Rotating...' : 'Confirm rotate'}
              </button>
            </span>
          </div>
        ) : confirmKeyAction === 'revoke' ? (
          <div className="nt" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', margin: 0 }}>
            <span>Revoking disables gateway access for this project immediately. Continue?</span>
            <span style={{ display: 'flex', gap: '8px' }}>
              <button type="button" className="sc sm" onClick={() => setConfirmKeyAction(null)} disabled={keyActionLoading}>
                Cancel
              </button>
              <button type="button" className="pr sm" onClick={() => handleRevokeKey()} disabled={keyActionLoading}>
                {keyActionLoading ? 'Revoking...' : 'Confirm revoke'}
              </button>
            </span>
          </div>
        ) : (
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              type="button"
              className="sc sm"
              disabled={!token || !activeProject || keyActionLoading}
              onClick={() => setConfirmKeyAction('rotate')}
            >
              Rotate API key
            </button>
            <button
              type="button"
              className="sc sm"
              disabled={!token || !activeProject || keyActionLoading || activeProject?.apiKeyStatus === 'revoked'}
              onClick={() => setConfirmKeyAction('revoke')}
            >
              Revoke API key
            </button>
          </div>
        )}
      </div>

      {/* Security Controls */}
      <div className="card">
        <div className="ct">Security controls</div>

        <div style={{ display: 'flex', justifyContent: 'space-between', gap: '24px', alignItems: 'center', padding: '12px 0' }}>
          <div>
            <div style={{ fontWeight: 500 }}>Observation mode (dry run)</div>
            <div className="cap">Detected threats are logged and tagged, but requests are not blocked.</div>
          </div>
          <div
            className={`tg ${dryRun ? 'on' : ''}`}
            onClick={() => setDryRun(!dryRun)}
            role="switch"
            aria-checked={dryRun}
          />
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', gap: '24px', alignItems: 'center', padding: '12px 0' }}>
          <div>
            <div style={{ fontWeight: 500 }}>Signature filter</div>
            <div className="cap">
              Checks requests for SQL injection, cross-site scripting (XSS) and path traversal patterns. A coarse filter, not a full WAF.
            </div>
          </div>
          <div
            className={`tg ${signatureFilter ? 'on' : ''}`}
            onClick={() => setSignatureFilter(!signatureFilter)}
            role="switch"
            aria-checked={signatureFilter}
          />
        </div>
      </div>

      {/* Upstream and Alerts */}
      <div className="card" style={{ display: 'grid', gap: '20px' }}>
        <div className="ct">Upstream and alerts</div>

        <div>
          <label>Upstream URL</label>
          <div className={`fld mono ${isBadUpstream ? 'er' : ''}`}>
            <input
              value={upstreamUrl}
              onChange={(e) => setUpstreamUrl(e.target.value)}
              placeholder="https://api.example.com"
            />
          </div>
          <div className="hp" style={{ color: isBadUpstream ? 'var(--crit)' : 'var(--t3)' }}>
            {isBadUpstream ? 'Enter a valid public URL.' : 'The backend AegisGate forwards traffic to.'}
          </div>
        </div>

        <div>
          <label>
            Slack webhook URL <span className="cap" style={{ fontWeight: 400 }}>Optional</span>
          </label>
          <div className="fld mono">
            <input
              value={unmaskSlack ? slackWebhookUrl.replace('••••••••••', 'abc123XYZ0') : slackWebhookUrl}
              onChange={(e) => setSlackWebhookUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
            />
            <span
              style={{ cursor: 'pointer', display: 'flex', color: 'var(--t2)' }}
              onClick={() => setUnmaskSlack(!unmaskSlack)}
              title={unmaskSlack ? 'Mask token' : 'Unmask token'}
            >
              <EyeIcon size={16} />
            </span>
          </div>
          <div className="hp">Sends alerts for critical and high severity events.</div>
        </div>

        <div>
          <label>
            Discord webhook URL <span className="cap" style={{ fontWeight: 400 }}>Optional</span>
          </label>
          <div className="fld mono">
            <input
              value={unmaskDiscord ? discordWebhookUrl.replace('••••••••••', 'abc123XYZ0') : discordWebhookUrl}
              onChange={(e) => setDiscordWebhookUrl(e.target.value)}
              placeholder="https://discord.com/api/webhooks/..."
            />
            <span
              style={{ cursor: 'pointer', display: 'flex', color: 'var(--t2)' }}
              onClick={() => setUnmaskDiscord(!unmaskDiscord)}
              title={unmaskDiscord ? 'Mask token' : 'Unmask token'}
            >
              <EyeIcon size={16} />
            </span>
          </div>
          <div className="hp">Sends embed alerts for real-time threat notifications.</div>
        </div>
      </div>

      {!token && (
        <div className="nt" style={{ background: 'rgba(216, 194, 122, 0.14)', color: '#E6D6A0', margin: 0 }}>
          Read-only sample preview. Sign in to modify project settings.
        </div>
      )}
      {saveError && (
        <div className="nt" style={{ background: 'rgba(224, 112, 127, 0.14)', color: '#EDA0AA', margin: 0 }}>
          {saveError}
        </div>
      )}

      <div style={{ textAlign: 'right' }}>
        <button
          type="button"
          className="pr"
          disabled={!token || isBadUpstream || saving}
          onClick={() => handleSave()}
        >
          {saving ? 'Saving...' : 'Save changes'}
        </button>
      </div>
    </div>
  );
}
