import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

import { cleanIpString, isIpInCidrList, parseIpv6 } from './ip.js';

// IANA IPv4 Special-Purpose Address Registry (conservative deny-list for egress)
export const IPV4_DENYLIST: string[] = [
  '0.0.0.0/8',        // "This host on this network" (RFC 1122)
  '10.0.0.0/8',       // Private-Use (RFC 1918)
  '100.64.0.0/10',    // Shared Address Space / CGNAT (RFC 6598)
  '127.0.0.0/8',      // Loopback (RFC 1122)
  '168.63.129.16/32', // Azure platform virtual IP (IMDS/wireserver/DNS)
  '169.254.0.0/16',   // Link Local / Cloud Metadata (RFC 3927)
  '172.16.0.0/12',    // Private-Use (RFC 1918)
  '192.0.0.0/24',     // IETF Protocol Assignments (RFC 6890)
  '192.0.2.0/24',     // Documentation TEST-NET-1 (RFC 5737)
  '192.88.99.0/24',   // 6to4 Relay Anycast deprecated (RFC 7526)
  '192.168.0.0/16',   // Private-Use (RFC 1918)
  '198.18.0.0/15',    // Benchmarking (RFC 2544)
  '198.51.100.0/24',  // Documentation TEST-NET-2 (RFC 5737)
  '203.0.113.0/24',   // Documentation TEST-NET-3 (RFC 5737)
  '224.0.0.0/4',      // Multicast (RFC 5771)
  '240.0.0.0/4'       // Reserved for Future Use + Broadcast (RFC 1112)
];

// Within IPv6 Global Unicast (2000::/3), still reject IANA special-use/transitional/documentation blocks
export const IPV6_GLOBAL_UNICAST_CIDR = '2000::/3';
export const IPV6_GLOBAL_EXCEPTIONS_DENYLIST: string[] = [
  '2001::/23',       // IETF Protocol Assignments (includes Teredo 2001::/32 & benchmarking 2001:2::/48)
  '2001:db8::/32',   // Documentation (RFC 3849)
  '2002::/16',       // 6to4 transition (RFC 3056)
  '3fff::/20'        // Documentation (RFC 9637)
];

// Kept exported for backward compatibility with existing tests/references
export const IPV6_DENYLIST: string[] = [
  '::/128',
  '::1/128',
  '::/96',
  '64:ff9b::/96',
  '64:ff9b:1::/48',
  '100::/64',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
  '::ffff:0:0/96',
  ...IPV6_GLOBAL_EXCEPTIONS_DENYLIST
];

export const DANGEROUS_PORTS = new Set<number>([
  20, 21,
  22,
  23,
  25,
  53,
  69,
  110, 143,
  161, 162,
  389, 636,
  2375, 2376,
  2379, 2380,
  3306,
  5432,
  5672,
  6379,
  6443,
  8500,
  9200, 9300,
  10250,
  11211,
  15671,
  15672,
  27017, 27018, 27019,
  28017
]);

const FORBIDDEN_HOSTNAMES = new Set<string>([
  'localhost',
  'localhost.localdomain',
  'metadata',
  'metadata.google.internal',
  'aegis-db',
  'aegis_db',
  'aegis-cache',
  'aegis_cache',
  'aegis-queue',
  'aegis_queue',
  'gateway-core',
  'gateway_core',
  'async-audit-worker',
  'async_audit_worker',
  'admin-dashboard',
  'admin_dashboard'
]);

const FORBIDDEN_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa'
];

export const DNS_LOOKUP_TIMEOUT_MS = 2000;

export type SsrfValidationResult =
  | { valid: true; canonicalUrl?: string; protocol?: string; hostname?: string; port?: number }
  | { valid: false; reason: string };

export type WebhookProvider = 'slack' | 'discord';

export type WebhookValidationResult =
  | { valid: true; normalized: string }
  | { valid: false; reason: string };

export interface ValidateTargetOptions {
  requireHttps?: boolean;
}

/**
 * Extracts embedded IPv4 address from ::ffff:a.b.c.d or ::ffff:xxxx:yyyy or ::a.b.c.d forms.
 */
function extractEmbeddedIpv4(ipStr: string): string | null {
  const dottedMapped = ipStr.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
  if (dottedMapped?.[1]) return dottedMapped[1];

  const hextets = parseIpv6(ipStr);
  if (!hextets) return null;

  // ::ffff:0:0/96 (IPv4-mapped IPv6 in pure hex form)
  if (
    hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 &&
    hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0xffff
  ) {
    const h6 = hextets[6]!;
    const h7 = hextets[7]!;
    return `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
  }

  return null;
}

/**
 * Returns true if the address is non-global, private, reserved, transitional,
 * malformed, or contains a zone identifier. Default deny.
 */
export function isPrivateOrReservedIp(ipStr: string): boolean {
  if (!ipStr || typeof ipStr !== 'string') return true;
  if (ipStr.includes('%')) return true; // Reject IPv6 zone IDs

  const clean = cleanIpString(ipStr);
  if (!clean || clean.includes('%')) return true;

  const embedded = extractEmbeddedIpv4(clean);
  if (embedded) {
    return isIpInCidrList(embedded, IPV4_DENYLIST);
  }

  if (net.isIPv4(clean)) {
    return isIpInCidrList(clean, IPV4_DENYLIST);
  }

  if (net.isIPv6(clean)) {
    // Allow ONLY global unicast 2000::/3, minus IANA special-use exceptions
    if (!isIpInCidrList(clean, [IPV6_GLOBAL_UNICAST_CIDR])) {
      return true;
    }
    if (isIpInCidrList(clean, IPV6_GLOBAL_EXCEPTIONS_DENYLIST)) {
      return true;
    }
    return false;
  }

  return true;
}

function isForbiddenHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.+$/, '');
  if (!lower) return true;
  if (FORBIDDEN_HOSTNAMES.has(lower)) return true;
  for (const suffix of FORBIDDEN_HOSTNAME_SUFFIXES) {
    if (lower.endsWith(suffix)) return true;
  }
  // Reject bare single-label internal DNS names (e.g., "redis", "mongo", "rabbitmq")
  if (net.isIP(lower) === 0 && !lower.includes('.')) {
    return true;
  }
  return false;
}

/**
 * Validates a tenant upstream target URL using WHATWG URL canonicalization.
 * Strictly public-only; never reads ALLOW_PRIVATE_UPSTREAMS.
 */
export function validateTargetUrl(rawUrl: string, options?: ValidateTargetOptions): SsrfValidationResult {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { valid: false, reason: 'Target URL is missing or empty.' };
  }
  if (rawUrl !== rawUrl.trim() || /[\x00-\x1f\x7f]/.test(rawUrl)) {
    return { valid: false, reason: 'Target URL contains invalid whitespace or control characters.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'Target URL is malformed.' };
  }

  const requireHttps = options?.requireHttps ?? process.env.NODE_ENV === 'production';
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      reason: `Invalid protocol '${parsed.protocol}'. Only HTTPS (and public HTTP outside production) is permitted.`
    };
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    return {
      valid: false,
      reason: 'HTTPS is required for upstream targets in production mode.'
    };
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return {
      valid: false,
      reason: 'URL credentials are strictly forbidden for upstream targets.'
    };
  }

  if (parsed.hash !== '') {
    return {
      valid: false,
      reason: 'URL fragments are not permitted for upstream targets.'
    };
  }

  const port = parsed.port ? parseInt(parsed.port, 10) : (parsed.protocol === 'https:' ? 443 : 80);
  if (isNaN(port) || port <= 0 || port > 65535) {
    return { valid: false, reason: `Invalid port number: ${parsed.port}` };
  }

  if (DANGEROUS_PORTS.has(port)) {
    return {
      valid: false,
      reason: `Port ${port} is blocked for security reasons.`
    };
  }

  // Strip IPv6 brackets from WHATWG URL hostname before IP/name validation
  const rawHost = parsed.hostname;
  const unbracketed = rawHost.startsWith('[') && rawHost.endsWith(']')
    ? rawHost.slice(1, -1)
    : rawHost;

  if (!unbracketed || unbracketed.includes('%')) {
    return { valid: false, reason: 'Target hostname is empty or contains a forbidden zone identifier.' };
  }

  if (net.isIP(unbracketed) !== 0) {
    if (isPrivateOrReservedIp(unbracketed)) {
      return {
        valid: false,
        reason: 'Target IP address is private, reserved, or non-global.'
      };
    }
  } else {
    if (isForbiddenHostname(unbracketed)) {
      return {
        valid: false,
        reason: 'Target hostname refers to a forbidden local or internal name.'
      };
    }
  }

  return {
    valid: true,
    canonicalUrl: parsed.toString(),
    protocol: parsed.protocol,
    hostname: unbracketed.toLowerCase(),
    port
  };
}

/**
 * Validates provider-specific HTTPS webhook destinations without exposing secret paths in error messages.
 */
export function validateWebhookUrl(rawUrl: unknown, provider: WebhookProvider): WebhookValidationResult {
  if (rawUrl === undefined || rawUrl === null || rawUrl === '') {
    return { valid: true, normalized: '' };
  }
  if (typeof rawUrl !== 'string') {
    return { valid: false, reason: `Invalid ${provider} webhook URL type.` };
  }
  const trimmed = rawUrl.trim();
  if (trimmed === '') {
    return { valid: true, normalized: '' };
  }
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    return { valid: false, reason: `Invalid ${provider} webhook URL format.` };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: `Invalid ${provider} webhook URL format.` };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: `${provider} webhook URL must use HTTPS.` };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { valid: false, reason: `${provider} webhook URL must not contain credentials.` };
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    return { valid: false, reason: `${provider} webhook URL must use default HTTPS port 443.` };
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    return { valid: false, reason: `${provider} webhook URL must not contain query parameters or fragments.` };
  }
  if (/%/i.test(parsed.pathname)) {
    return { valid: false, reason: `${provider} webhook URL path must not contain percent-encoded characters.` };
  }

  const host = parsed.hostname.toLowerCase();
  if (provider === 'slack') {
    if (host !== 'hooks.slack.com') {
      return { valid: false, reason: 'Slack webhook host must be exactly hooks.slack.com.' };
    }
    if (!/^\/services\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+$/.test(parsed.pathname)) {
      return { valid: false, reason: 'Slack webhook path must match /services/<id>/<id>/<token>.' };
    }
  } else {
    if (host !== 'discord.com') {
      return { valid: false, reason: 'Discord webhook host must be exactly discord.com.' };
    }
    if (!/^\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(parsed.pathname)) {
      return { valid: false, reason: 'Discord webhook path must match /api/webhooks/<numeric-id>/<token>.' };
    }
  }

  return { valid: true, normalized: parsed.toString() };
}

export interface SafeLookupOptions {
  /**
   * TEST-ONLY resolver override. Never wired from env, requests, or persisted tenant settings.
   */
  resolver?: (hostname: string) => Promise<dns.LookupAddress[]>;
  /**
   * TEST-ONLY address allow check. Defaults strictly to !isPrivateOrReservedIp(addr).
   */
  isAllowedAddress?: (address: string, hostname: string) => boolean;
  timeoutMs?: number;
}

function defaultResolveWithTimeout(hostname: string, timeoutMs: number): Promise<dns.LookupAddress[]> {
  return new Promise<dns.LookupAddress[]>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        const err: NodeJS.ErrnoException = new Error(`DNS lookup timed out for host '${hostname}'.`);
        err.code = 'ETIMEOUT';
        reject(err);
      }
    }, timeoutMs);

    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) return reject(err);
      resolve(addresses || []);
    });
  });
}

function resolveWithTimeout(
  hostname: string,
  timeoutMs: number,
  resolver?: (hostname: string) => Promise<dns.LookupAddress[]>
): Promise<dns.LookupAddress[]> {
  if (!resolver) {
    return defaultResolveWithTimeout(hostname, timeoutMs);
  }
  return new Promise<dns.LookupAddress[]>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        const err: NodeJS.ErrnoException = new Error(`DNS lookup timed out for host '${hostname}'.`);
        err.code = 'ETIMEOUT';
        reject(err);
      }
    }, timeoutMs);

    resolver(hostname).then(
      (addresses) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(addresses || []);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function isValidResolvedEntry(entry: dns.LookupAddress | undefined, isAllowed: (addr: string, host: string) => boolean, hostname: string): boolean {
  if (!entry || typeof entry.address !== 'string' || entry.address.length === 0) return false;
  const detectedFamily = net.isIP(entry.address);
  if (detectedFamily === 0) return false;
  if (entry.family !== detectedFamily) return false;
  return isAllowed(entry.address, hostname);
}

/**
 * Validates a target URL and resolves its DNS with bounded timeout,
 * rejecting empty/error/timeout/mixed/private/inconsistent-family results.
 */
export async function validateTargetUrlWithDns(
  rawUrl: string,
  options?: ValidateTargetOptions & SafeLookupOptions
): Promise<SsrfValidationResult & { addresses?: dns.LookupAddress[] }> {
  const urlCheck = validateTargetUrl(rawUrl, options);
  if (!urlCheck.valid) {
    return urlCheck;
  }

  const hostname = urlCheck.hostname!;
  const ipFamily = net.isIP(hostname);
  if (ipFamily !== 0) {
    return {
      ...urlCheck,
      addresses: [{ address: hostname, family: ipFamily }]
    };
  }

  const timeoutMs = options?.timeoutMs ?? DNS_LOOKUP_TIMEOUT_MS;
  const isAllowed = options?.isAllowedAddress ?? ((addr: string) => !isPrivateOrReservedIp(addr));

  let addresses: dns.LookupAddress[];
  try {
    addresses = await resolveWithTimeout(hostname, timeoutMs, options?.resolver);
  } catch (err: any) {
    return {
      valid: false,
      reason: err?.code === 'ETIMEOUT'
        ? 'DNS resolution timed out for target hostname.'
        : 'DNS resolution failed for target hostname.'
    };
  }

  if (!addresses || addresses.length === 0) {
    return { valid: false, reason: 'DNS resolution returned no addresses for target hostname.' };
  }

  for (const entry of addresses) {
    if (!isValidResolvedEntry(entry, isAllowed, hostname)) {
      return {
        valid: false,
        reason: 'Target hostname resolved to a forbidden private, reserved, malformed, or mixed address set.'
      };
    }
  }

  return { ...urlCheck, addresses };
}

/**
 * Creates a Node.js DNS lookup function that resolves once with a bounded timeout,
 * validates ALL returned addresses (rejecting mixed public/private sets),
 * and pins the validated address(es) to the socket connection.
 */
export function createSsrfSafeLookup(lookupOptions?: SafeLookupOptions) {
  const timeoutMs = lookupOptions?.timeoutMs ?? DNS_LOOKUP_TIMEOUT_MS;
  const isAllowed = lookupOptions?.isAllowedAddress ?? ((addr: string) => !isPrivateOrReservedIp(addr));

  return function ssrfSafeLookup(
    hostname: string,
    options: any,
    callback: (err: NodeJS.ErrnoException | null, address: any, family?: number) => void
  ): void {
    if (typeof options === 'function') {
      callback = options;
      options = {};
    }

    const cleanHost = hostname.startsWith('[') && hostname.endsWith(']')
      ? hostname.slice(1, -1)
      : hostname;

    if (!cleanHost || cleanHost.includes('%')) {
      const err: NodeJS.ErrnoException = new Error('SSRF Blocked: Invalid target hostname.');
      err.code = 'ERR_SSRF_DENIED';
      callback(err, '', 0);
      return;
    }

    const ipFamily = net.isIP(cleanHost);
    if (ipFamily !== 0) {
      if (!isAllowed(cleanHost, cleanHost)) {
        const err: NodeJS.ErrnoException = new Error('SSRF Blocked: Connection to private or reserved IP denied.');
        err.code = 'ERR_SSRF_DENIED';
        callback(err, '', 0);
        return;
      }
      if (options && options.all) {
        callback(null, [{ address: cleanHost, family: ipFamily }]);
        return;
      }
      callback(null, cleanHost, ipFamily);
      return;
    }

    if (!lookupOptions?.isAllowedAddress && isForbiddenHostname(cleanHost)) {
      const err: NodeJS.ErrnoException = new Error('SSRF Blocked: Forbidden local or internal hostname.');
      err.code = 'ERR_SSRF_DENIED';
      callback(err, '', 0);
      return;
    }

    resolveWithTimeout(cleanHost, timeoutMs, lookupOptions?.resolver)
      .then((addresses) => {
        if (!addresses || addresses.length === 0) {
          const noAddrErr: NodeJS.ErrnoException = new Error('DNS Resolution Failure: No address found.');
          noAddrErr.code = 'ENOTFOUND';
          callback(noAddrErr, '', 0);
          return;
        }

        // Validate ALL returned addresses and family consistency; reject mixed public/private sets
        for (const entry of addresses) {
          if (!isValidResolvedEntry(entry, isAllowed, cleanHost)) {
            const ssrfErr: NodeJS.ErrnoException = new Error(
              'SSRF Blocked: Host resolved to forbidden private, reserved, or malformed IP.'
            );
            ssrfErr.code = 'ERR_SSRF_DENIED';
            callback(ssrfErr, '', 0);
            return;
          }
        }

        const requestedFamily = options && typeof options === 'object' ? Number(options.family) : 0;
        const filtered = requestedFamily === 4 || requestedFamily === 6
          ? addresses.filter((a) => a.family === requestedFamily)
          : addresses;

        if (filtered.length === 0) {
          const noFamErr: NodeJS.ErrnoException = new Error('DNS Resolution Failure: No matching address family.');
          noFamErr.code = 'ENOTFOUND';
          callback(noFamErr, '', 0);
          return;
        }

        if (options && options.all) {
          callback(null, filtered);
          return;
        }
        const chosen = filtered[0]!;
        callback(null, chosen.address, chosen.family);
      })
      .catch((err) => {
        callback(err, '', 0);
      });
  };
}

export const ssrfSafeLookup = createSsrfSafeLookup();

export function createSsrfSafeHttpAgent(options?: http.AgentOptions): http.Agent {
  return new http.Agent({
    keepAlive: true,
    maxSockets: 100,
    maxTotalSockets: 256,
    maxFreeSockets: 20,
    timeout: 5000,
    lookup: ssrfSafeLookup,
    ...options
  });
}

export function createSsrfSafeHttpsAgent(options?: https.AgentOptions): https.Agent {
  return new https.Agent({
    keepAlive: true,
    maxSockets: 100,
    maxTotalSockets: 256,
    maxFreeSockets: 20,
    timeout: 5000,
    rejectUnauthorized: true,
    lookup: ssrfSafeLookup,
    ...options
  });
}

export const ssrfHttpAgent = createSsrfSafeHttpAgent();
export const ssrfHttpsAgent = createSsrfSafeHttpsAgent();

export function getSsrfSafeAgent(targetUrl?: string): http.Agent | https.Agent {
  if (targetUrl && targetUrl.startsWith('https:')) {
    return ssrfHttpsAgent;
  }
  return ssrfHttpAgent;
}
