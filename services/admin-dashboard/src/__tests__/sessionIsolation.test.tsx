import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';

// Configure DOM globals BEFORE importing React / components
const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
  url: 'http://localhost:5173'
});

(globalThis as any).window = dom.window;
(globalThis as any).document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', {
  value: dom.window.navigator,
  configurable: true
});
(globalThis as any).HTMLElement = dom.window.HTMLElement;
(globalThis as any).localStorage = dom.window.localStorage;
(globalThis as any).sessionStorage = dom.window.sessionStorage;
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const React = await import('react');
(globalThis as any).React = React;
const { act } = React;
const { createRoot } = await import('react-dom/client');

const { ToastProvider } = await import('../context/ToastContext');
const { AuthProvider } = await import('../context/AuthContext');
const { MemoryRouter } = await import('react-router-dom');
const { default: Dashboard } = await import('../components/Dashboard');
const { default: TenantProvisioning } = await import('../components/TenantProvisioning');
const { default: ProjectSettings } = await import('../components/ProjectSettings');
const { default: DLQMonitor } = await import('../components/DLQMonitor');
const { useThreatTelemetry } = await import('../hooks/useThreatTelemetry');
import type { Project } from '../services/api';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function flushMicrotasks(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 10));
}

let capturedFetches: Array<{ url: string; options?: RequestInit }> = [];
let fetchHandler: (url: string, options?: RequestInit) => Promise<Response> = async () =>
  new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });

(globalThis as any).fetch = async (url: string, options?: RequestInit) => {
  capturedFetches.push({ url, options });
  return fetchHandler(url, options);
};

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => Promise<void>) {
  capturedFetches = [];
  dom.window.localStorage.clear();
  dom.window.sessionStorage.clear();
  const container = document.createElement('div');
  document.body.innerHTML = '';
  document.body.appendChild(container);
  try {
    await fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (err: any) {
    console.error(`  FAIL: ${name}`);
    console.error(`    ${err?.message || err}`);
    failed++;
  } finally {
    document.body.innerHTML = '';
  }
}

async function renderInto(element: React.ReactElement) {
  const container = document.body.firstElementChild as HTMLElement;
  const root = createRoot(container);
  await act(async () => {
    root.render(element);
  });
  return {
    container,
    rerender: async (nextElement: React.ReactElement) => {
      await act(async () => {
        root.render(nextElement);
      });
    },
    unmount: async () => {
      await act(async () => {
        root.unmount();
      });
    }
  };
}

async function main() {
  console.log('Running Phase 1.2 Real React Component & Hook Regression Tests...\n');

  await test('sample mode performs zero authenticated requests even with stale storage tokens', async () => {
    dom.window.localStorage.setItem('aegis_token', 'stale_local_token');
    dom.window.sessionStorage.setItem('aegis_token', 'stale_session_token');

    let hookState: ReturnType<typeof useThreatTelemetry> | null = null;
    function Harness() {
      hookState = useThreatTelemetry('proj_1', null, 'operator');
      return React.createElement('div', null, hookState.connectionStatus);
    }

    const view = await renderInto(React.createElement(Harness));
    await act(async () => {
      await flushMicrotasks();
    });

    assert.equal(capturedFetches.length, 0, 'Sample mode must make zero live network requests');
    assert.equal(hookState!.connectionStatus, 'unauthenticated');
    await view.unmount();
  });

  await test('late provisioning response cannot repopulate a newer session or call onProjectCreated', async () => {
    const deferredCreate = createDeferred<Response>();
    fetchHandler = () => deferredCreate.promise;

    const createdProjects: Project[] = [];
    const onProjectCreated = (p: Project) => createdProjects.push(p);

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(TenantProvisioning, { token: 'token_session_A', onProjectCreated })
      )
    );

    const input = view.container.querySelector('input') as HTMLInputElement;
    const form = view.container.querySelector('form') as HTMLFormElement;
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value')!.set!;
      setter.call(input, 'Session A Secret Project');
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
    });
    await act(async () => {
      form.dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
    });

    assert.equal(capturedFetches.length, 1);

    // Switch to Session B BEFORE Session A provisioning resolves
    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(TenantProvisioning, { token: 'token_session_B', onProjectCreated })
      )
    );

    // Now resolve Session A's late response containing an API key
    await act(async () => {
      deferredCreate.resolve(
        new Response(
          JSON.stringify({
            project: {
              _id: 'proj_secret_a',
              projectName: 'Session A Secret Project',
              apiKeyPrefix: 'ag_live_',
              apiKeyLast4: 'on_a',
              apiKeyStatus: 'active',
              apiKeyVersion: 1,
              dryRun: false,
              enableLLMAudit: true,
              slackWebhookUrl: '',
              discordWebhookUrl: ''
            },
            apiKey: 'ag_live_secret_from_session_a'
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await flushMicrotasks();
    });

    assert.equal(createdProjects.length, 0, 'Stale onProjectCreated must not fire for Session B');
    assert.equal(view.container.textContent?.includes('ag_live_secret_from_session_a'), false);
    await view.unmount();
  });

  await test('logout clears provisioned API key state in TenantProvisioning', async () => {
    fetchHandler = async () =>
      new Response(
        JSON.stringify({
          project: {
            _id: 'proj_logout_test',
            projectName: 'Logout Project',
            apiKeyPrefix: 'ag_live_',
            apiKeyLast4: 'gout',
            apiKeyStatus: 'active',
            apiKeyVersion: 1,
            dryRun: false,
            enableLLMAudit: true,
            slackWebhookUrl: '',
            discordWebhookUrl: ''
          },
          apiKey: 'ag_live_should_disappear_on_logout'
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } }
      );

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(TenantProvisioning, { token: 'active_token' })
      )
    );

    const input = view.container.querySelector('input') as HTMLInputElement;
    const form = view.container.querySelector('form') as HTMLFormElement;
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value')!.set!;
      setter.call(input, 'Logout Project');
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
    });
    await act(async () => {
      form.dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
      await flushMicrotasks();
    });

    assert.equal(view.container.textContent?.includes('ag_live_should_disappear_on_logout'), true);

    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(TenantProvisioning, { token: null })
      )
    );

    assert.equal(view.container.textContent?.includes('ag_live_should_disappear_on_logout'), false);
    await view.unmount();
  });

  await test('old settings save response cannot update unrelated project after switching', async () => {
    const deferredSave = createDeferred<Response>();
    fetchHandler = () => deferredSave.promise;

    const projectA: Project = {
      _id: 'proj_a',
      projectName: 'Project A',
      apiKeyPrefix: 'ag_live_',
      apiKeyLast4: '000a',
      apiKeyStatus: 'active',
      targetUrl: 'https://a.example.com',
      dryRun: false,
      enableLLMAudit: true,
      slackWebhookUrl: '',
      discordWebhookUrl: ''
    };
    const projectB: Project = {
      _id: 'proj_b',
      projectName: 'Project B',
      apiKeyPrefix: 'ag_live_',
      apiKeyLast4: '000b',
      apiKeyStatus: 'active',
      targetUrl: 'https://b.example.com',
      dryRun: true,
      enableLLMAudit: false,
      slackWebhookUrl: '',
      discordWebhookUrl: ''
    };

    const updatedCalls: Project[] = [];
    const onProjectUpdated = (p: Project) => updatedCalls.push(p);

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(ProjectSettings, { activeProject: projectA, token: 'tok_1', onProjectUpdated })
      )
    );

    const saveBtn = Array.from(view.container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Save changes')
    ) as HTMLButtonElement;
    await act(async () => {
      saveBtn.click();
    });

    assert.equal(capturedFetches.length, 1);

    // Switch to Project B before Project A save completes
    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(ProjectSettings, { activeProject: projectB, token: 'tok_1', onProjectUpdated })
      )
    );

    // Resolve Project A's save response late
    await act(async () => {
      deferredSave.resolve(
        new Response(JSON.stringify({ ...projectA, targetUrl: 'https://stale-a.example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        })
      );
      await flushMicrotasks();
    });

    assert.equal(updatedCalls.length, 0, 'Old Project A save must not invoke onProjectUpdated after switching to Project B');
    await view.unmount();
  });

  await test('HTTP 401 from an obsolete telemetry request cannot log out a newer session', async () => {
    const deferredA = createDeferred<Response>();
    fetchHandler = (url, options) => {
      const auth = (options?.headers as Record<string, string>)?.Authorization || '';
      if (auth.includes('token_old')) {
        return deferredA.promise;
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({ totalBlocks: 2, criticalCount: 1, highCount: 0, logs: [] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
    };

    let logoutCalls = 0;
    const onUnauthorized = () => { logoutCalls++; };

    function Harness({ token }: { token: string }) {
      const state = useThreatTelemetry('proj_1', token, 'tenant', onUnauthorized);
      return React.createElement('div', null, `${state.connectionStatus}:${state.stats.totalBlocks}`);
    }

    const view = await renderInto(React.createElement(Harness, { token: 'token_old' }));
    // Switch to newer session before old request rejects with 401
    await view.rerender(React.createElement(Harness, { token: 'token_new' }));
    await act(async () => {
      await flushMicrotasks();
    });

    // Now resolve the obsolete session request with 401
    await act(async () => {
      deferredA.resolve(
        new Response(JSON.stringify({ message: 'Unauthorized' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' }
        })
      );
      await flushMicrotasks();
    });

    assert.equal(logoutCalls, 0, 'Obsolete 401 must not log out the newer session');
    await view.unmount();
  });

  await test('switching projects clears old DLQ records immediately and ignores stale responses', async () => {
    const deferredA = createDeferred<Response>();
    fetchHandler = (_url, options) => {
      const proj = (options?.headers as Record<string, string>)?.['X-Project-Id'] || '';
      if (proj === 'proj_a') return deferredA.promise;
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    };

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(DLQMonitor, { activeProjectId: 'proj_a', token: 'tok_dlq' })
      )
    );

    // Switch to Project B before Project A finishes
    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(DLQMonitor, { activeProjectId: 'proj_b', token: 'tok_dlq' })
      )
    );
    await act(async () => {
      await flushMicrotasks();
    });

    // Now resolve Project A's stale DLQ message
    await act(async () => {
      deferredA.resolve(
        new Response(
          JSON.stringify([
            {
              _id: 'dlq_stale_proj_a',
              projectId: 'proj_a',
              timestamp: new Date().toISOString(),
              errorReason: 'STALE_PROJECT_A_ERROR',
              retryCount: 3,
              rawBody: '{"secret":"stale"}'
            }
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await flushMicrotasks();
    });

    assert.equal(view.container.textContent?.includes('STALE_PROJECT_A_ERROR'), false);
    await view.unmount();
  });

  await test('failed telemetry refresh resolves ok=false (never falsely reports success)', async () => {
    fetchHandler = async () =>
      new Response(JSON.stringify({ message: 'Server error' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' }
      });

    let refetchFn: (() => Promise<{ ok: boolean; partial?: boolean; message?: string }>) | null = null;
    function Harness() {
      const state = useThreatTelemetry('proj_1', 'tok_fail', 'tenant');
      refetchFn = state.refetch;
      return React.createElement('div', null, state.connectionStatus);
    }

    const view = await renderInto(React.createElement(Harness));
    await act(async () => {
      await flushMicrotasks();
    });

    let result: { ok: boolean; partial?: boolean; message?: string } | null = null;
    await act(async () => {
      result = await refetchFn!();
      await flushMicrotasks();
    });

    assert.equal(result!.ok, false);
    await view.unmount();
  });

  await test('partial telemetry failure (project telemetry fails while admin requests succeed) reports ok=false, partial=true', async () => {
    fetchHandler = async (url) => {
      if (url.includes('/api/v1/analytics/telemetry')) {
        return new Response(JSON.stringify({ message: 'Telemetry down' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      if (url.includes('/api/v1/admin/circuit-breakers')) {
        return new Response(JSON.stringify({ circuitBreakers: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      return new Response(JSON.stringify({ jailedIps: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    };

    let refetchFn: (() => Promise<{ ok: boolean; partial?: boolean; message?: string }>) | null = null;
    function Harness() {
      const state = useThreatTelemetry('proj_1', 'tok_op', 'operator');
      refetchFn = state.refetch;
      return React.createElement('div', null, state.connectionStatus);
    }

    const view = await renderInto(React.createElement(Harness));
    await act(async () => {
      await flushMicrotasks();
    });

    let result: { ok: boolean; partial?: boolean; message?: string } | null = null;
    await act(async () => {
      result = await refetchFn!();
      await flushMicrotasks();
    });

    assert.equal(result!.ok, false);
    assert.equal(result!.partial, true);
    await view.unmount();
  });

  await test('unmounting useThreatTelemetry settles pending refresh promise cleanly', async () => {
    const deferred = createDeferred<Response>();
    fetchHandler = () => deferred.promise;

    let refetchFn: (() => Promise<{ ok: boolean; partial?: boolean; message?: string }>) | null = null;
    function Harness() {
      const state = useThreatTelemetry('proj_1', 'tok_unmount', 'tenant');
      refetchFn = state.refetch;
      return React.createElement('div', null, state.connectionStatus);
    }

    const view = await renderInto(React.createElement(Harness));
    let pendingPromise!: Promise<{ ok: boolean; partial?: boolean; message?: string }>;
    await act(async () => {
      pendingPromise = refetchFn!();
    });

    await view.unmount();
    const settled = await pendingPromise;
    assert.equal(settled.ok, false);
    assert.match(settled.message || '', /unmounted/i);
  });

  await test('R22: ProjectSettings rotate shows one-time key, sends expectedVersion, revoke clears it, and session change drops stale rotate', async () => {
    const projectV1: Project = {
      _id: 'proj_rot',
      projectName: 'Rotate Me',
      apiKeyPrefix: 'ag_live_',
      apiKeyLast4: '1111',
      apiKeyStatus: 'active',
      apiKeyVersion: 3,
      targetUrl: 'https://api.example.com',
      dryRun: false,
      enableLLMAudit: true,
      slackWebhookUrl: '',
      discordWebhookUrl: ''
    };

    const updatedProjects: Project[] = [];
    const deferredRotate = createDeferred<Response>();
    let capturedRotateBody: any = null;
    fetchHandler = async (url, options) => {
      if (url.endsWith('/rotate-key')) {
        capturedRotateBody = JSON.parse(String(options?.body || '{}'));
        return deferredRotate.promise;
      }
      if (url.endsWith('/revoke-key')) {
        return new Response(
          JSON.stringify({
            project: { ...projectV1, apiKeyStatus: 'revoked', apiKeyVersion: 5 }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    };

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(ProjectSettings, {
          activeProject: projectV1,
          token: 'tok_a',
          onProjectUpdated: (p) => updatedProjects.push(p)
        })
      )
    );

    const findButton = (label: string) =>
      Array.from(view.container.querySelectorAll('button')).find((b) => b.textContent?.trim() === label) as HTMLButtonElement;

    await act(async () => {
      findButton('Rotate API key').click();
    });
    await act(async () => {
      findButton('Confirm rotate').click();
    });
    assert.equal(capturedRotateBody?.expectedVersion, 3);

    await act(async () => {
      deferredRotate.resolve(
        new Response(
          JSON.stringify({
            project: { ...projectV1, apiKeyLast4: '2222', apiKeyVersion: 4 },
            apiKey: 'ag_live_onetime_rotated_secret'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await flushMicrotasks();
    });

    assert.equal(view.container.textContent?.includes('ag_live_onetime_rotated_secret'), true);
    assert.equal(updatedProjects.length, 1);
    assert.equal((updatedProjects[0] as any).apiKey, undefined);

    // Revoking clears the displayed one-time key
    await act(async () => {
      findButton('Revoke API key').click();
    });
    await act(async () => {
      findButton('Confirm revoke').click();
      await flushMicrotasks();
    });
    assert.equal(view.container.textContent?.includes('ag_live_onetime_rotated_secret'), false);
    assert.equal(updatedProjects[1]?.apiKeyStatus, 'revoked');

    // Session change ignores late rotate response
    const staleRotate = createDeferred<Response>();
    fetchHandler = async () => staleRotate.promise;
    await act(async () => {
      findButton('Rotate API key').click();
    });
    await act(async () => {
      findButton('Confirm rotate').click();
    });

    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(ProjectSettings, {
          activeProject: projectV1,
          token: 'tok_b',
          onProjectUpdated: (p) => updatedProjects.push(p)
        })
      )
    );

    await act(async () => {
      staleRotate.resolve(
        new Response(
          JSON.stringify({
            project: { ...projectV1, apiKeyVersion: 6 },
            apiKey: 'ag_live_stale_session_a_secret'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );
      await flushMicrotasks();
    });

    assert.equal(view.container.textContent?.includes('ag_live_stale_session_a_secret'), false);
    assert.equal(updatedProjects.length, 2, 'Stale rotate callback must not fire after session change');
    await view.unmount();
  });

  await test('R41: DLQMonitor wires retry/purge to actual _id and drops stale action completion on project change', async () => {
    const rowId = '66f000000000000000000001';
    let retryDeferred = createDeferred<Response>();
    const calledUrls: string[] = [];
    const origConfirm = (window as any).confirm;
    (window as any).confirm = () => true;

    fetchHandler = async (input, init) => {
      const url = String(input);
      const method = init?.method || 'GET';
      calledUrls.push(`${method} ${url}`);
      if (url.endsWith('/api/v1/analytics/dlq') && method === 'GET') {
        return new Response(
          JSON.stringify([
            {
              _id: rowId,
              projectId: 'proj_a',
              timestamp: '2026-12-23T12:00:00.000Z',
              errorReason: 'db_write_failed',
              retryCount: 3,
              status: 'pending',
              replayable: true,
              rawBody: 'safe preview'
            }
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes(`/dlq/${rowId}/retry`)) {
        return retryDeferred.promise;
      }
      if (url.includes(`/dlq/${rowId}`) && method === 'DELETE') {
        return new Response(JSON.stringify({ success: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    const view = await renderInto(
      React.createElement(ToastProvider, null,
        React.createElement(DLQMonitor, { activeProjectId: 'proj_a', token: 'tok_a' })
      )
    );
    await act(async () => {
      await flushMicrotasks();
    });

    const findBtn = (label: string) =>
      Array.from(view.container.querySelectorAll('button')).find((b) => b.textContent?.trim() === label) as HTMLButtonElement | undefined;

    const replayBtn = findBtn('Replay');
    assert.ok(replayBtn && !replayBtn.disabled, 'Replay button must be enabled for replayable v2 row');

    // Start retry on proj_a, then switch to proj_b before it resolves
    await act(async () => {
      replayBtn.click();
    });
    assert.ok(calledUrls.some((u) => u.includes(`POST`) && u.includes(`/dlq/${rowId}/retry`)));

    await view.rerender(
      React.createElement(ToastProvider, null,
        React.createElement(DLQMonitor, { activeProjectId: 'proj_b', token: 'tok_a' })
      )
    );
    await act(async () => {
      retryDeferred.resolve(new Response(JSON.stringify({ success: true, status: 'queued' }), { status: 202, headers: { 'Content-Type': 'application/json' } }));
      await flushMicrotasks();
    });
    assert.equal(view.container.textContent?.includes('Replay confirmed by broker'), false, 'Stale retry notice must not appear after project change');

    // Purge works when confirmed on active project
    retryDeferred = createDeferred<Response>();
    await act(async () => {
      const purgeBtn = findBtn('Purge');
      assert.ok(purgeBtn && !purgeBtn.disabled);
      purgeBtn.click();
      await flushMicrotasks();
    });
    assert.ok(calledUrls.some((u) => u.includes(`DELETE`) && u.includes(`/dlq/${rowId}`)));

    (window as any).confirm = origConfirm;
    await view.unmount();
  });

  await test('Phase 7A.2: useThreatTelemetry clears stale operator metrics on HTTP 429 and validates payload', async () => {
    let phase: 'ok' | 'rate_limited' = 'ok';
    fetchHandler = async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/admin/metrics')) {
        if (phase === 'rate_limited') {
          return new Response('rate limited', { status: 429, headers: { 'Retry-After': '15' } });
        }
        return new Response(
          JSON.stringify({ success: true, latency: { p50: 10, p95: 42.5, p99: 80, sampleCount: 12 } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/analytics/telemetry')) {
        return new Response(
          JSON.stringify({ totalBlocks: 250, criticalCount: 30, highCount: 40, tripwireCount: 0, logs: [] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/admin/circuit-breakers')) {
        return new Response(JSON.stringify({ circuitBreakers: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/api/v1/admin/jailed-ips')) {
        return new Response(JSON.stringify({ jailedIps: [], truncated: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    let hookState: ReturnType<typeof useThreatTelemetry> | null = null;
    function Harness() {
      hookState = useThreatTelemetry('proj_m', 'tok_op', 'operator');
      return React.createElement('div', null, hookState.metricsError ? 'metrics-err' : String(hookState.stats.overhead?.p95 ?? 'none'));
    }

    const view = await renderInto(React.createElement(Harness));
    await act(async () => { await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead?.p95, 42.5);
    assert.equal(hookState!.metricsError, false);

    phase = 'rate_limited';
    let refRes: any;
    await act(async () => {
      refRes = await hookState!.refetch();
      await flushMicrotasks();
    });
    assert.equal(refRes.ok, false);
    assert.equal(hookState!.stats.overhead, undefined, 'Stale latency must be cleared on HTTP 429');
    assert.equal(hookState!.metricsError, true, 'metricsError must be true on HTTP 429');
    await view.unmount();
  });

  await test('Phase 7A.2: useThreatTelemetry handles metrics 403, 503, malformed payloads, 401, and operator→tenant transition', async () => {
    let metricsResponseFactory = () =>
      new Response(
        JSON.stringify({ success: true, latency: { p50: 5, p95: 15, p99: 30, sampleCount: 4 } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    let metricsCallCount = 0;

    fetchHandler = async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/admin/metrics')) {
        metricsCallCount += 1;
        return metricsResponseFactory();
      }
      if (url.includes('/api/v1/analytics/telemetry')) {
        return new Response(
          JSON.stringify({ totalBlocks: 10, criticalCount: 1, highCount: 2, tripwireCount: 1, logs: [] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/admin/circuit-breakers')) {
        return new Response(JSON.stringify({ circuitBreakers: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/api/v1/admin/jailed-ips')) {
        return new Response(JSON.stringify({ jailedIps: [], truncated: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    let hookState: ReturnType<typeof useThreatTelemetry> | null = null;
    let role: 'operator' | 'tenant' = 'operator';
    let unauthorizedCount = 0;
    function Harness({ currentRole }: { currentRole: 'operator' | 'tenant' }) {
      hookState = useThreatTelemetry('proj_m2', 'tok_op2', currentRole, () => { unauthorizedCount += 1; });
      return React.createElement('div', null, hookState.metricsError ? 'err' : 'ok');
    }

    const view = await renderInto(React.createElement(Harness, { currentRole: role }));
    await act(async () => { await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead?.sampleCount, 4);
    assert.equal(hookState!.metricsError, false);

    // HTTP 403 clears metrics and sets metricsError
    metricsResponseFactory = () => new Response('forbidden', { status: 403 });
    await act(async () => { await hookState!.refetch(); await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead, undefined);
    assert.equal(hookState!.metricsError, true);

    // Recovery to valid zero-sample response clears metricsError
    metricsResponseFactory = () =>
      new Response(
        JSON.stringify({ success: true, latency: { p50: null, p95: null, p99: null, sampleCount: 0 } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    await act(async () => { await hookState!.refetch(); await flushMicrotasks(); });
    assert.equal(hookState!.metricsError, false);
    assert.equal(hookState!.stats.overhead?.sampleCount, 0);

    // HTTP 503 clears metrics and sets metricsError
    metricsResponseFactory = () => new Response('unavailable', { status: 503 });
    await act(async () => { await hookState!.refetch(); await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead, undefined);
    assert.equal(hookState!.metricsError, true);

    // Malformed payload (non-null quantile with sampleCount 0) is rejected
    metricsResponseFactory = () =>
      new Response(
        JSON.stringify({ success: true, latency: { p50: 12, p95: 20, p99: 30, sampleCount: 0 } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    await act(async () => { await hookState!.refetch(); await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead, undefined);
    assert.equal(hookState!.metricsError, true);

    // HTTP 401 on metrics invokes onUnauthorized
    metricsResponseFactory = () => new Response('unauthorized', { status: 401 });
    await act(async () => { await hookState!.refetch(); await flushMicrotasks(); });
    assert.ok(unauthorizedCount >= 1, `Expected onUnauthorized to be called, got ${unauthorizedCount}`);

    // Operator -> tenant role transition stops polling /api/v1/admin/metrics and clears metrics
    const beforeCalls = metricsCallCount;
    role = 'tenant';
    await view.rerender(React.createElement(Harness, { currentRole: role }));
    await act(async () => { await flushMicrotasks(); });
    assert.equal(hookState!.stats.overhead, undefined);
    assert.equal(metricsCallCount, beforeCalls, 'Tenant role must not poll /api/v1/admin/metrics');

    await view.unmount();
  });

  await test('Phase 7A.2: Dashboard renders authoritative backend KPIs (250/30/0) instead of latest-50 counts (50/5/1)', async () => {
    const fiftyLogs = Array.from({ length: 50 }, (_, i) => ({
      _id: `66f0000000000000000001${String(i).padStart(2, '0')}`,
      projectId: '66f0000000000000000000aa',
      clientIp: '',
      endpoint: '',
      method: '',
      timestamp: '',
      rawBody: '',
      attackVector: i === 0 ? 'SQLi legacy keyword' : 'other',
      severity: i < 5 ? 'CRITICAL' : 'HIGH',
      summary: '',
      classificationVerified: false
    }));

    dom.window.localStorage.setItem('aegis_token', 'tok_kpi_test');
    dom.window.localStorage.setItem('aegis_user', JSON.stringify({ id: 'u1', email: 't@example.test', role: 'tenant' }));

    fetchHandler = async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/projects')) {
        return new Response(
          JSON.stringify([{ _id: '66f0000000000000000000aa', projectName: 'KPI Test', dryRun: false, enableLLMAudit: false, slackWebhookUrl: '', discordWebhookUrl: '' }]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/analytics/telemetry')) {
        return new Response(
          JSON.stringify({ totalBlocks: 250, criticalCount: 30, highCount: 40, tripwireCount: 0, logs: fiftyLogs }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    const view = await renderInto(
      React.createElement(MemoryRouter, null,
        React.createElement(AuthProvider, null,
          React.createElement(ToastProvider, null,
            React.createElement(Dashboard)
          )
        )
      )
    );
    await act(async () => { await flushMicrotasks(); });
    await act(async () => { await flushMicrotasks(); });

    const kvvValues = Array.from(view.container.querySelectorAll('.kvv')).map((el) => el.textContent?.trim());
    assert.ok(kvvValues.includes('250'), `Expected total KPI 250, got ${JSON.stringify(kvvValues)}`);
    assert.ok(kvvValues.includes('30'), `Expected critical KPI 30, got ${JSON.stringify(kvvValues)}`);
    assert.ok(kvvValues.includes('0'), `Expected tripwire KPI 0, got ${JSON.stringify(kvvValues)}`);
    assert.equal(kvvValues.includes('50'), false, 'Must not display latest-50 count as total');
    assert.equal(kvvValues.includes('5'), false, 'Must not display latest-50 critical count');
    assert.equal(kvvValues.includes('1'), false, 'Must not display unverified legacy tripwire count');
    assert.ok(view.container.textContent?.includes('Unverified'), 'Unverified classification must be shown');

    dom.window.localStorage.removeItem('aegis_token');
    dom.window.localStorage.removeItem('aegis_user');
    await view.unmount();
  });

  console.log(`\n==================================================`);
  console.log(`Frontend Regression Tests: ${passed} passed, ${failed} failed`);
  console.log(`==================================================\n`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error('Fatal frontend regression test error:', err);
  process.exit(1);
});
