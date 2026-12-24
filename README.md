# 🛡️ AegisGate - Resilient API Security Gateway & Reverse Proxy

AegisGate is a lightweight reverse-proxy API gateway written in Node.js and TypeScript, designed to centralize critical perimeter concerns for microservice architectures: rate limiting, authentication verification, request pattern filtering, response caching, and upstream failure isolation.

Built as an educational and practical system-design implementation, it acts as a transparent boundary shield in front of backend containers without requiring application-level code modifications.

---

## 📐 System Architecture (Data & Telemetry Planes)

```mermaid
%%{init: {'flowchart': {'htmlLabels': true, 'curve': 'basis'}, 'theme': 'base', 'themeVariables': { 'primaryColor': '#1e293b', 'primaryTextColor': '#f8fafc', 'primaryBorderColor': '#334155', 'lineColor': '#94a3b8'}}}%%
flowchart LR
    %% Clients (Far Left)
    Client["🌐 Client API / Mobile App"]
    Admin["💻 React Admin Console"]

    %% Core Gateway Data Plane (Center Horizontal Track)
    subgraph DataPlane ["🔐 AegisGate Core (:8080 Data Plane)"]
        direction LR
        P1["1. Ingress & IP-Jail<br/>• 100KB Cap<br/>• /64 IPv6 Truncation<br/>• 10-Min Redis Ban"]
        P2["2. Auth & Rate Limiter<br/>• Stateless JWT / API Key<br/>• Atomic O(1) Lua Script"]
        P3["3. Tripwire & Cache<br/>• RE2 SQLi/XSS Scan<br/>• Whitelisted GET Cache"]
        P4["4. Resilience & Proxy<br/>• Per-Upstream Breaker<br/>• Bulkhead Cap (100)<br/>• Socket Pooling"]

        P1 --> P2 --> P3 --> P4
    end

    %% Protected Upstream (Far Right)
    Upstream[("🎯 Upstream Microservice<br/>(Protected Backend)")]

    %% Distributed State (Bottom Left)
    Redis[("💾 Redis 7<br/>• IP Jail State<br/>• Rate Limit Counters<br/>• Response Cache")]

    %% Telemetry Plane (Bottom Right - Flows Left to Right)
    subgraph TelemetryPlane ["⚙️ Async Telemetry Pipeline"]
        direction LR
        Queue[["RabbitMQ Broker<br/>(aegis.audit + DLQ)"]]
        Worker["async-audit-worker<br/>(Prefetch 50 / Batch 20)"]
        Mongo[("MongoDB Atlas<br/>(30-Day TTL Store)")]

        Queue --> Worker --> Mongo
    end

    %% Ingress Traffic
    Client -->|"HTTP Ingress"| P1
    Admin -.->|"Admin Ops / Unban"| P1

    %% State Lookups
    P2 <-->|"Jail & Counter State"| Redis

    %% Forwarding to Upstream
    P4 -->|"SSRF-Safe Proxy"| Upstream

    %% Async Telemetry Stream
    P3 -.->|"Pre-Queue Redacted"| Queue
```

---

## ⚡ Core Engineering Features (PRD v2.1 Hardened)

### 1. Ingress Safeguards & Anti-Spoofing Client IP Derivation
* **100KB Ingress Cap**: Rejects requests with Content-Length > 100KB with 413 `payload_too_large` before buffering bodies. Chunked transfer streams are aborted via a byte-counting transform stream.
* **Anti-Spoofing IP Resolution**: Uses socket IP (`req.socket.remoteAddress`) by default. Parses `X-Forwarded-For` right-to-left only when the peer belongs to configured `TRUSTED_PROXY_CIDRS`.
* **IPv6 /64 Prefix Masking**: Truncates native IPv6 addresses to their /64 subnet prefix, preventing attackers from rotating IPv6 host addresses to evade bans.

### 2. Proactive Redis IP-Jail (Abuse Scoring)
* **Abuse Scoring Tripwire**: Replaces fragile single-hit bans with a 60-second fixed-window abuse score (`abuse:<ip>`).
* **Ban Semantics**: Exceeding 3 abuse points (from repeated rate-limit violations or tripwire hits) sets `jail:<ip>` for 10 minutes (403 `ip_jailed`), dropping abusive clients at the ingress boundary in sub-millisecond time.
* **Operator Unban**: Full unban and manual release controls via React Admin Console (`POST /api/v1/admin/unban`).

### 3. Connect-Time SSRF Defense & DNS Pinning
* **Registration & Connect-Time Verification**: Blocks private RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local/cloud metadata (`169.254.169.254`), and dangerous ports (22, 25, 5432, 6379, 27017).
* **DNS Pinning**: Uses a custom DNS resolver on HTTP/HTTPS agents that resolves the destination hostname once and pins the validated IP directly to the socket, neutralizing DNS-rebinding (TOCTOU) exploits.

### 4. Per-Upstream Circuit Breaker & Bulkhead
* **Fault Isolation**: State machine (`CLOSED`, `OPEN`, `HALF_OPEN`) isolated per upstream target origin.
* **Bulkhead Concurrency Cap**: Rejects excess requests beyond `MAX_INFLIGHT_PER_UPSTREAM` (default: 100) with 503 `upstream_saturated` to prevent socket exhaustion during slow backend periods.
* **Fail-Fast & Synthetic Probe**: Trips to `OPEN` after 5 consecutive upstream failures (5xx or timeouts > 5,000ms), immediately responding with 503 `upstream_unavailable`. Uses a single synthetic `GET /` probe during `HALF_OPEN` before restoring live traffic.

### 5. Safe Response Caching (Anti-Leakage & Stampede Protection)
* **Strict Bypass Rules**: Bypasses cache if `Authorization` or `Cookie` headers are present, or if the upstream returns `Set-Cookie`, `no-store`, or `private`.
* **Canonical Key Formatting**: `cache:{projectId}:{routeId}:GET:{path}?{sortedQuery}` sorts allowed query parameters alphabetically and bypasses unlisted parameters to prevent cache-busting attacks.
* **Single-Flight Coalescing**: Consolidates concurrent cache misses for the same key into a single upstream request, preventing cache stampedes.

### 6. Pre-Queue Telemetry Redaction & Bounded Buffering
* **Edge PII Redaction**: Sensitive headers (`Authorization`, `Cookie`, `x-aegis-api-key`) and payload fields (`password`, `credit_card`, `ssn`, `email`) are scrubbed before messages reach RabbitMQ.
* **Bounded In-Process Buffer**: Buffers up to 1,000 events in memory during broker disconnects, applying a drop-oldest policy (`telemetry_dropped_total`) to prevent Node.js heap exhaustion.
* **Bulk Worker Ingestion**: Worker consumes via `prefetch(50)` and flushes to MongoDB Atlas in batches of 20 items or every 500ms using `insertMany({ ordered: false })`.

---

## ⚡ 5-Minute Developer Quickstart

AegisGate acts as a drop-in reverse proxy in front of your backend services:

### Step 1: Review Compose Topology

Use the maintained repository Compose files directly — do not copy legacy unauthenticated examples or set obsolete `UPSTREAM_TARGET_URL` / `ALLOW_PRIVATE_UPSTREAMS` flags:

- `docker-compose.yml` — local development stack (uses authenticated `redis:7.2-alpine` on `aegis_redis_auth_data_v2`, `rabbitmq:4.4.2-alpine` on `aegis_rabbitmq_44_data_v2`, and `mongo:7.0` with zero published dependency ports).
- `docker-compose.prod.yml` — production stack (uses `rabbitmq:3.12-management-alpine` until operator approves production 4.x migration, separate `aegis_prod_*` volumes, and explicit `CORS_ALLOWED_ORIGINS` / `VITE_GATEWAY_URL`).

Each service receives only its explicit allowlisted variables from the single root `.env`.

### Step 2: Boot Infrastructure (Single Root `.env`)

Copy `.env.example` to one private `.env` file at the **repository root** on each deployment host (restrict file permissions/ownership, e.g. `chmod 600 .env` on Linux/VPS). Do **not** maintain duplicate `.env` files under `services/`, do **not** commit `.env`, and do **not** print `docker compose config` with real secrets.

Populate strong, unique values for `JWT_SECRET`, `MONGO_INITDB_ROOT_USERNAME`, `MONGO_INITDB_ROOT_PASSWORD`, `MONGO_URI`, `REDIS_PASSWORD`, `RABBITMQ_USER`, `RABBITMQ_PASSWORD`, `VITE_GATEWAY_URL`, and `CORS_ALLOWED_ORIGINS`. Inside Compose, `REDIS_URL` and `RABBITMQ_URL` are derived automatically from the primary credentials, and each service receives only its explicit allowlisted variables (`gateway-core`: JWT/Mongo/Redis/RabbitMQ/CORS; `async-audit-worker`: Mongo/RabbitMQ only; `admin-dashboard` builder: `VITE_GATEWAY_URL` only).

- **`VITE_GATEWAY_URL`** is public **build-time** configuration baked into the dashboard bundle (rebuild `admin-dashboard` after changing it; never put secrets in `VITE_*`). Remote production origins must use HTTPS.
- **`CORS_ALLOWED_ORIGINS`** is the **runtime** gateway allowlist of dashboard browser origins permitted to call the gateway (no wildcards `*`).

> **Credential Migration for Existing Volumes**: MongoDB and RabbitMQ initialize root/default users only on an **empty** data volume. Do **not** run `docker compose down -v` on data you want to keep. To migrate existing volumes safely: (1) back up MongoDB (`mongodump`) and export RabbitMQ definitions, (2) update/create users inside the running instances (`db.changeUserPassword` / `rabbitmqctl add_user` & `delete_user guest`), (3) set matching credentials in `.env`, and (4) restart the application services. Redis picks up `--requirepass` immediately on restart.

```bash
# Development (uses fresh authenticated local v2 volumes: aegis_redis_auth_data_v2 & aegis_rabbitmq_44_data_v2 on rabbitmq:4.4.2-alpine; legacy volumes stay retained & detached)
docker compose --env-file .env -f docker-compose.yml up -d --build
# Optional localhost-only debugging ports (127.0.0.1 only, never 0.0.0.0):
# docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-ports.yml up -d

# Production
docker compose --env-file .env -f docker-compose.prod.yml up -d --build
```

### Step 3: Route Client Traffic

Point your frontend requests to the proxy host (`http://localhost:8080`), injecting your project API key:

```javascript
fetch('http://localhost:8080/api/v1/orders', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'x-aegis-api-key': '<YOUR_PROJECT_API_KEY>'
  },
  body: JSON.stringify({ item: 'Widget', qty: 2 })
})
.then(res => res.json())
.then(data => console.log('Proxied Response:', data))
.catch(err => console.error('Connection error:', err));
```

---

## 📦 Directory Structure

```text
aegis-gate/
├── services/
│   ├── gateway-core/           # Node.js/TS Edge Ingress Proxy & Middlewares (Port 8080)
│   ├── async-audit-worker/     # Node.js/TS RabbitMQ Batch Consumer & MongoDB Persister
│   └── admin-dashboard/        # React/Vite/Tailwind Control Console (Circuit & Jail Manager)
├── scripts/
│   └── vps-setup.sh            # Automated Cloud VPS Provisioning Script
├── docker-compose.yml          # Local Dev Environment Orchestration
├── docker-compose.prod.yml     # Production Mesh Configuration
├── PRD.md                      # Hardened System Design Specification (PRD v2.1)
└── README.md                   # System Operations Manual
```

---

## 🛡️ Standard Error Contract

All gateway-generated rejections return uniform JSON and set the `X-Request-Id` response header:

| Status Code | Error Code (`error`) | Trigger Condition |
| :--- | :--- | :--- |
| **401 Unauthorized** | `invalid_or_missing_credentials` | Missing or invalid `x-aegis-api-key` / JWT |
| **403 Forbidden** | `ip_jailed` | Client IP is currently in 10-minute Redis ban |
| **403 Forbidden** | `request_blocked` | Coarse SQLi / XSS pattern detected by tripwire |
| **413 Payload Too Large** | `payload_too_large` | Body size exceeds 100KB cap |
| **429 Too Many Requests** | `rate_limited` | Rate limit window exceeded (includes `Retry-After`) |
| **503 Service Unavailable** | `upstream_unavailable` | Target circuit breaker is in `OPEN` state |
| **503 Service Unavailable** | `upstream_saturated` | Upstream concurrent in-flight cap (100) reached |
| **503 Service Unavailable** | `auth_backend_unavailable` | Project credentials could not be loaded |
| **504 Gateway Timeout** | `upstream_timeout` | Upstream failed to respond within 5,000ms |

---

## 🔐 API-Key Lifecycle, Quotas & Ingress Limits (Phase 3)

### API Response Contracts
* `POST /api/v1/projects` returns `201` with `Cache-Control: no-store` and `{ project, apiKey }`. The plaintext `apiKey` is shown **once** and is never stored or returned again.
* `GET /api/v1/projects` and `PUT /api/v1/projects/:id` return public project DTOs containing only masked metadata (`apiKeyPrefix`, `apiKeyLast4`, `apiKeyStatus`, `apiKeyVersion`, lifecycle timestamps) — never raw keys or hashes.
* `POST /api/v1/projects/:id/rotate-key` (optional `{ expectedVersion }`) performs a version-aware atomic CAS rotation, returns `200` (`Cache-Control: no-store`) with `{ project, apiKey }`, or `409 conflict` on stale version.
* `POST /api/v1/projects/:id/revoke-key` (optional `{ expectedVersion }`) performs a version-aware atomic revocation, is idempotent on already-revoked projects (when `expectedVersion` matches or is omitted), and returns `409 conflict` on version mismatch.

### Credential Storage & MongoDB-Authoritative Resolution
* New keys use 32 random bytes (`ag_live_` + 64 lowercase hex). Migrated legacy 24-byte keys (`ag_live_` + 48 lowercase hex) remain accepted.
* Only SHA-256 digests (`apiKeyHash`, `select: false`) are stored in MongoDB, protected by the unique partial index `uniq_active_apiKeyHash`.
* Both the data-plane proxy and `POST /api/v1/analytics/telemetry` resolve keys directly against MongoDB via `resolveProjectMiddleware` with **no positive Redis auth cache** (trade-off: slightly higher DB read rate in exchange for immediate revocation/rotation consistency). Unknown key digests are negatively cached in-process only (`4096` entries, `5s` TTL).

### Explicit API-Key Migration Procedure (`scripts/migrate-api-keys.mjs`)
1. Schedule a maintenance window, **stop all existing application writers** (gateway and any other process writing to the `projects` collection), and back up MongoDB (`mongodump`).
2. Run a read-only preflight dry-run:
   ```bash
   MONGO_URI="<URI>" node scripts/migrate-api-keys.mjs
   ```
3. Run the migration explicitly with `--apply` (add `--fail-on-conflict` to abort before writes if duplicate legacy keys exist; otherwise ALL conflicting documents are marked `disabled` without picking a winner):
   ```bash
   MONGO_URI="<URI>" node scripts/migrate-api-keys.mjs --apply
   ```
   The script handles the original non-sparse unique `{ apiKey: 1 }` index safely in four resumable idempotent phases: (A) write hashed/status metadata while retaining `apiKey`, (B) create `uniq_active_apiKeyHash`, (C) drop legacy `{ apiKey: 1 }` index(es), (D) `$unset` plaintext `apiKey`.
4. Verify indexes (`uniq_active_apiKeyHash` present, legacy `apiKey_1` absent) and confirm zero documents still contain `apiKey`.
5. Delete any legacy plaintext `project:*` keys from Redis if present, and monitor rollback backup until post-migration checks pass.

### Fixed-Window Quotas & Redis Outage Policy
* Aligned 60-second Redis Lua fixed-window quotas (`Retry-After` reflects the remaining aligned window):
  * Pre-auth data plane: `PREAUTH_DATA_RATE_LIMIT` (default `120`/min per IP)
  * Verified data plane: `DATA_PLANE_RATE_LIMIT` (default `20`/min per `projectId + clientIp`)
  * Control auth (`/api/v1/auth/*`): `CONTROL_AUTH_RATE_LIMIT` (default `30`/min per IP)
  * Telemetry ingest pre-auth: `TELEMETRY_INGEST_RATE_LIMIT` (default `120`/min per IP)
  * Telemetry ingest verified tenant: `TELEMETRY_TENANT_RATE_LIMIT` (default `60`/min per `projectId + clientIp`)
  * Control plane: `CONTROL_PLANE_RATE_LIMIT` (default `120`/min per IP)
* On Redis outage: **auth and telemetry ingest fail closed (`503`)**. Data/control routes use a bounded per-process local fixed-window fallback (`MAX_LOCAL_FALLBACK_ENTRIES=10000`, `X-Aegis-Limiter-Degraded: true`) that never evicts unexpired counters.

### Body Size & Encoding Restrictions
* Exact ingress cap of **102,400 bytes (100 KiB)** across all methods and content types, with `413 payload_too_large` for oversize payloads, `415 unsupported_media_type` for non-identity `Content-Encoding`, and `400 bad_request` for malformed/conflicting `Content-Length` + `Transfer-Encoding` or control-plane JSON objects only. Accepted bodies are preserved byte-for-byte via `rawBodyBuffer`.

### Opt-In Public GET Response Cache & Upstream Resilience (Phase 4)
* **Disabled by default** for all projects. Enable per project only via owner-authenticated `POST`/`PUT /api/v1/projects`:
  ```json
  {
    "targetUrl": "https://api.example.com",
    "publicCacheRoutes": [
      { "path": "/v1/catalog", "ttlSec": 30, "allowedQueryParams": ["page", "lang"] }
    ]
  }
  ```
  "Public" means a genuinely non-personalized upstream representation — **never** unauthenticated gateway access. Every request still validates its API key in MongoDB before any cache read.
* **Exact identity & safety**: Uses exact raw path and query bytes (no query sorting or path collapsing), internal opaque `cacheRevision` (rotated on target, policy, or key changes; `409 conflict` on concurrent cache-affecting `PUT`), `apiKeyVersion`, canonical target, allowed representation headers (`Accept`, `Accept-Language`, `Accept-Encoding`, `User-Agent`, `Sec-Fetch-*`), verified full IP, and scheme.
* **Bounded single-Redis slots**: Stores entries in 128 fixed versioned slots (`cache:v4:slot:<0..127>`) in the existing Redis (max 256 KiB body, 8 KiB headers, 384 KiB encoded payload). Collisions lose efficiency only, never security state. Fails open on Redis errors.
* **RFC 9111 & downstream boundary**: Only complete `200` responses with explicit `Cache-Control: public` and positive `max-age`/`s-maxage` (no `no-store`/`private`/`no-cache`/`Set-Cookie`/compression/unsupported `Vary`) are cached. All authenticated data-plane responses emit downstream `Cache-Control: private, no-store` (`X-Aegis-Cache: HIT|MISS|BYPASS`).
* **Native upstream adapter & breaker/bulkhead**: Forwarding uses native `node:http`/`node:https` for synchronous `ClientRequest` cancellation before socket assignment, connect timeout (`UPSTREAM_CONNECT_TIMEOUT_MS`, default `2000ms`), and absolute response deadline (`UPSTREAM_TIMEOUT_MS`, default `5000ms`). Circuit breaker tracks generation-aware consecutive failures per canonical origin (`BREAKER_FAILURE_THRESHOLD=5`, `BREAKER_COOLDOWN_MS=30000`, `MAX_INFLIGHT_PER_UPSTREAM=100`, `MAX_INFLIGHT_GLOBAL=256`, `MAX_TRACKED_ORIGINS=1024`, `ORIGIN_IDLE_RETENTION_MS=600000`). Only one synthetic `GET /` probe runs during `HALF_OPEN`.

### Reliable Telemetry, RabbitMQ v2 Topology & DLQ Cutover (Phase 5)
* **Isolated v2 topology** (shared between `gateway-core` and `async-audit-worker`):
  * Exchanges (durable `direct`): `aegis_security_bus.v2`, `aegis_dlx.v2`
  * Queues (durable, `x-overflow: reject-publish`): `aegis.audit.v2` (`AUDIT_QUEUE_MAX_LENGTH=100000`, `AUDIT_QUEUE_MAX_BYTES=134217728`), `aegis.audit.dlq.v2` (`DLQ_QUEUE_MAX_LENGTH=10000`, `DLQ_QUEUE_MAX_BYTES=67108864`)
  * Bindings: `audit.v2` -> `aegis.audit.v2`, `dlq.v2` -> `aegis.audit.dlq.v2`
* **Delivery semantics**: **at-least-once** delivery of broker-confirmed events with idempotent MongoDB records (`(projectId, eventId)` unique partial indexes on `audit_logs`/`threat_logs`, `contentFingerprint` conflict check excluding `replayGeneration`, `deadLetterId` unique partial index on `dead_letters`). Not exactly-once. In-memory best-effort telemetry drops on saturation/outage/crash.
* **Ingest & DLQ endpoints**: `POST /api/v1/analytics/telemetry` returns `202` only after broker confirmation (`503` otherwise). `GET /api/v1/analytics/dlq` lists owner-scoped allowlisted DTOs (pending/retrying v2 + legacy rows). `POST /api/v1/analytics/dlq/:id/retry` uses atomic CAS claims with bounded `30s` leases, max `3` manual replay generations, and distinct definite vs ambiguous (`broker_confirmation_ambiguous`) responses; `DELETE /api/v1/analytics/dlq/:id` blocks active/ambiguous claims (`409`) and tombstones v2 rows (`purged`).
* **Legacy v1 cutover**: v2 does **not** delete, redeclare, or auto-replay legacy v1 queues (`aegis.audit`, `aegis.audit.dlq`, `blocked_threats_queue`). To cut over in an operator-approved maintenance window: (1) stop old writers/consumers, (2) inspect v1 queue depths and back up broker/MongoDB data, (3) start v2 gateway/worker, and (4) drain/migrate historical v1 backlogs separately if needed.

### Operational Correctness, Metrics, Enforcement & Retention (Phase 7A)
* **Operator-only data-plane latency (`GET /api/v1/admin/metrics`)**: Records completed authenticated data-plane requests **only** (excludes control-plane, health-check, and unauthenticated requests). Returns `{ p50, p95, p99, sampleCount, scope: 'total_request_latency_including_upstream' }` with `null` quantiles when `sampleCount === 0`. Removed global latency stats from tenant `GET /api/v1/analytics/telemetry`.
* **Effective security enforcement**: The signature tripwire is **always enforcing** (coarse SQLi/XSS filter — not a full WAF). Legacy project fields `dryRun` and `enableLLMAudit` are retained strictly as deprecated compatibility fields and **cannot** disable enforcement.
* **Dashboard API URL (`VITE_GATEWAY_URL`)**: For local development the dashboard falls back to `http://localhost:8080`. For deployed environments, explicitly set `VITE_GATEWAY_URL` at build time to the reachable HTTPS gateway origin so browsers do not silently target `localhost`.
* **Retention proposal (not auto-activated)**: Existing `audit_logs` uses a 30-day TTL index (`createdAt`). Proposed policy for operator approval: retain `audit_logs` 30d, `threat_logs` 90d, and DLQ tombstones (`replayed`/`purged`) at least through broker replay window; **never** auto-expire `pending` or `retrying` DLQ records.

---

## 🧪 Automated Test Suite & Verification

Validate all architectural requirements and failure behaviors locally:

```bash
# gateway-core: Test SSRF, Circuit Breaker, IP Jail, and Caching
cd services/gateway-core && npx tsx src/__tests__/hardening.test.ts

# async-audit-worker: Test Batch Ingestion, DLQ, and Outage Backoff
cd services/async-audit-worker && npx tsx src/__tests__/worker.test.ts

# Production build verification
cd services/gateway-core && npm run build
cd services/async-audit-worker && npm run build
cd services/admin-dashboard && npm run build
```

---

## ⚙️ Deployment, Lifecycle & Volume Migration (Phase 7B)

### Health Endpoints & Graceful Shutdown
- **Gateway (`gateway-core`)**:
  - `GET /livez` → `200` `{ status: "alive" }` (`Cache-Control: no-store`) while the HTTP listener is responsive.
  - `GET /readyz` → `200` `{ status: "ready", checks: { mongo, redis, rabbitmq } }` only when initialized, not shutting down, and all three dependencies are healthy; `503` otherwise (`Cache-Control: no-store`).
  - Reserved before IP jail, rate limits, telemetry, and latency tracking; unsupported methods (`405`) and subpaths (`404`) never fall through to tenant upstreams.
  - Bounded startup (`STARTUP_TIMEOUT_MS`, default `30000`) and single-deadline idempotent shutdown (`SHUTDOWN_TIMEOUT_MS`, default `10000`, max `60000`, `stop_grace_period: 65s`).
- **Audit Worker (`async-audit-worker`)**:
  - Internal-only listener bound to `127.0.0.1:${WORKER_HEALTH_PORT:-9091}` (never published to the host).
  - `/readyz` requires MongoDB connectivity, created indexes, active broker connection, main consumer, DLQ bridge consumer, and confirm channel.
  - Explicit `starting` → `accepting` → `draining` → `stopped` lifecycle cancels consumers on `SIGTERM`/`SIGINT`, allows already-admitted persistence to finish within the bounded deadline, and leaves unacked unfinished messages eligible for redelivery (`stop_grace_period: 12s`).
- **Admin Dashboard (`admin-dashboard`)**:
  - Runs Nginx as non-root `nginx` user (`uid=101`) on unprivileged port `8080`, mapped to `127.0.0.1:5173` on the host, with `/healthz`.
  - `VITE_GATEWAY_URL` is a **build-time** public origin baked into the static bundle (tells the browser where the gateway is); changing it requires rebuilding the dashboard image. Never store secrets in `VITE_*` variables. Remote production deployments must use HTTPS.
- **Control-Plane CORS (`CORS_ALLOWED_ORIGINS`)**:
  - Distinct from `VITE_GATEWAY_URL`: `CORS_ALLOWED_ORIGINS` is the gateway's comma-separated allowlist of dashboard browser origins allowed to make credentialed calls. Never use wildcards (`*`), credentials, paths, queries, or fragments; remote production origins must use HTTPS.
- **Analytics Query Timeout (`ANALYTICS_QUERY_TIMEOUT_MS`)**:
  - Bounded `maxTimeMS` execution budget (default `3000ms`, range `100..30000`) applied to telemetry and DLQ queries. Timeouts return `503` (`analytics_timeout`) rather than fabricated zero counts.

### Data Retention Assessment & Policy (Phase 7C)
- Run the read-only assessment tool against an explicitly provided database URI (no `.env` auto-loading, no `--apply` mode):
  ```bash
  MONGO_URI="mongodb://..." node scripts/audit-retention.mjs --threat-days=90 [--json]
  ```
- Current TTL status: `audit_logs` has an existing 30-day TTL; `threat_logs` and `dead_letters` have **no automatic TTL**.
- **Constraints**: Do not auto-expire `pending` or `retrying` DLQ records. Do not expire `replayed`/`purged` tombstones without an approved broker replay horizon. Note that uniqueness-based event idempotency depends on retained identity records — the existing 30-day `audit_logs` TTL means very late replay after 30 days can recreate expired audit records. Logical DLQ purge/tombstoning (`status: 'purged'`) is distinct from physical data erasure.
- **Recommended policy (requires explicit operator approval before enabling)**: keep 30-day `audit_logs` TTL (or extend if replay horizon exceeds 30d), consider 90-day `threat_logs` archival/TTL only after backup approval.

### RabbitMQ 4.x Compatibility & Migration Runbook (Phase 7C)
- **Local development (`docker-compose.yml`):** Uses a **fresh** `rabbitmq:4.4.2-alpine` (`sha256:7238c0fb55d0f18f338b675113e8d09222a2bf9749cd3bccc74e88a8fae99151`) broker on named volume `aegis_rabbitmq_44_data_v2` with dedicated non-guest credentials and no management plugin/port (legacy 3.12 volume `aegis_rabbitmq_data` stays retained and detached).
- **Production (`docker-compose.prod.yml`):** Remains on **`rabbitmq:3.12-management-alpine`** until explicit operator approval for production broker migration. The local fresh 4.4.2 cutover is **not** a production migration.
- Verified compatibility: `rabbitmq:4.4.2-alpine` passed the full **8/8** Phase 5 live integration suite, **11/11** dev Compose isolation rehearsal, and **5/5** disposable prod Compose rehearsal (RabbitMQ 4.x forbids `transient_nonexcl_queues` by default; all v2 application queues are durable).
- Migration runbook before any in-place broker upgrade: (1) inspect node identity (`rabbitmqctl eval 'node().'`) and mounted volume, (2) drain publishers and back up definitions (`rabbitmqctl export_definitions`) + `/var/lib/rabbitmq`, (3) verify official feature-flag & transition path at https://www.rabbitmq.com/docs/upgrade and https://www.rabbitmq.com/docs/backup, (4) never attach existing 3.12 volumes directly to 4.x without a verified upgrade path, (5) reconcile message counts and retain rollback backup until verified. Fresh-broker compatibility testing does **not** prove an in-place upgrade is safe.

### Non-Root Containers & Stable RabbitMQ Node Hostname
- All three application containers run as non-root users (`gateway-core`/`async-audit-worker` as `node` `uid=1000`, `admin-dashboard` as `nginx` `uid=101`) with `no-new-privileges:true` and `cap_drop: [ALL]`.
- `aegis-queue` defaults to `hostname: ${RABBITMQ_HOSTNAME:-aegis-queue}` in both Compose files so RabbitMQ keeps a stable Erlang node name (`rabbit@aegis-queue`) and durable queues/messages survive container recreation.
- **Existing RabbitMQ volume compatibility**: Before recreating an older `aegis-queue` container, check its current node identity and mounted volume:
  ```bash
  docker exec aegis_queue rabbitmqctl eval 'node().'
  docker exec aegis_queue hostname
  docker inspect aegis_queue --format '{{range .Mounts}}{{.Name}} -> {{.Destination}}{{println}}{{end}}'
  ```
  If the existing node name is not `rabbit@aegis-queue`, set `RABBITMQ_HOSTNAME=<existing-hostname>` in `.env` **before** recreating so RabbitMQ mounts the existing Mnesia directory cleanly. Always back up definitions (`rabbitmqctl export_definitions`) and `/var/lib/rabbitmq` first; never run `docker compose down -v` on data you want to retain.

### Migrating Anonymous Production Volumes to Named Volumes
Before adopting the updated `docker-compose.prod.yml` on an existing deployment that may use anonymous volumes:
1. Identify mounted volumes on the existing containers: `docker inspect aegis_db aegis_cache aegis_queue --format '{{.Name}}: {{range .Mounts}}{{.Name}} -> {{.Destination}}{{println}}{{end}}'`.
2. Stop application writers (`gateway_core`, `async_audit_worker`) and back up each store:
   - MongoDB: `mongodump` inside `aegis_db`
   - Redis: `BGSAVE` and copy `/data/appendonlydir` / `dump.rdb`
   - RabbitMQ: `rabbitmqctl export_definitions` (and back up `/var/lib/rabbitmq` if preserving queued messages)
3. **Do not** run `docker compose down -v`. Create/populate the new named volumes (`aegis_prod_mongo_data`, `aegis_prod_redis_data`, `aegis_prod_rabbitmq_data`), start the updated stack, verify `/readyz` on gateway and worker, and retain backups until verified.
