import dns from 'node:dns';
import https from 'node:https';
import net from 'node:net';

import axios from 'axios';

export type WebhookProvider = 'slack' | 'discord';

export type WebhookValidationResult =
  | { valid: true; normalized: string }
  | { valid: false; reason: string };

export interface WebhookAlertPayload {
  projectId: string;
  clientIp: string;
  path: string;
  method: string;
  status: number;
  rule?: string;
  summary?: string;
  body?: any;
  timestamp?: string;
  slackWebhookUrl?: string;
  discordWebhookUrl?: string;
}

export interface WebhookDispatchOptions {
  /**
   * TEST-ONLY HTTPS agent override for local TLS fixture verification.
   * Never populated from env, queue payloads, or tenant settings.
   */
  testHttpsAgent?: https.Agent;
  /**
   * TEST-ONLY URL validation bypass strictly for local fixture server tests.
   */
  testSkipUrlValidation?: boolean;
}

const MAX_WEBHOOKS_PER_MINUTE = 5;
const WEBHOOK_WINDOW_MS = 60000;
const WEBHOOK_TIMEOUT_MS = 5000;
const WEBHOOK_MAX_RESPONSE_BYTES = 64 * 1024;
const DNS_TIMEOUT_MS = 2000;

const projectWebhookHistory = new Map<string, number[]>();

// IANA IPv4 Special-Purpose Address Registry (conservative deny-list)
const IPV4_DENYLIST: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['168.63.129.16', 32], // Azure platform virtual IP
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
];

function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!part || !/^\d+$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null;
    const octet = parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function parseIpv6(ipStr: string): number[] | null {
  if (!ipStr || ipStr.includes('%')) return null;
  if (ipStr.includes('::')) {
    const parts = ipStr.split('::');
    if (parts.length !== 2) return null;
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    const leftNums: number[] = [];
    const rightNums: number[] = [];
    for (const h of left) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
      leftNums.push(parseInt(h, 16));
    }
    for (const h of right) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
      rightNums.push(parseInt(h, 16));
    }
    const missing = 8 - (leftNums.length + rightNums.length);
    if (missing < 1) return null;
    return [...leftNums, ...new Array<number>(missing).fill(0), ...rightNums];
  }
  const parts = ipStr.split(':');
  if (parts.length !== 8) return null;
  const nums: number[] = [];
  for (const h of parts) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
    nums.push(parseInt(h, 16));
  }
  return nums;
}

function ipv6ToBigInt(hextets: number[]): bigint {
  let result = 0n;
  for (const h of hextets) result = (result << 16n) | BigInt(h);
  return result;
}

function isIpv6InPrefix(ip: bigint, cidr: string, len: number): boolean {
  const hextets = parseIpv6(cidr);
  if (!hextets) return false;
  const base = ipv6ToBigInt(hextets);
  const shift = 128n - BigInt(len);
  const mask = ((1n << 128n) - 1n) ^ ((1n << shift) - 1n);
  return (ip & mask) === (base & mask);
}

export function isNonPublicIp(rawIp: string): boolean {
  if (!rawIp || typeof rawIp !== 'string' || rawIp.includes('%')) return true;
  const mapped = rawIp.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
  const target = mapped?.[1] ?? rawIp;

  const v4 = parseIpv4(target);
  if (v4 !== null) {
    for (const [base, len] of IPV4_DENYLIST) {
      const b = parseIpv4(base)!;
      const mask = len === 32 ? 0xffffffff : (~((1 << (32 - len)) - 1)) >>> 0;
      if (((v4 & mask) >>> 0) === ((b & mask) >>> 0)) return true;
    }
    return false;
  }

  const v6 = parseIpv6(rawIp);
  if (v6 !== null) {
    // Unwrap pure-hex IPv4-mapped ::ffff:0:0/96
    if (v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff) {
      const embedded = `${(v6[6]! >> 8) & 0xff}.${v6[6]! & 0xff}.${(v6[7]! >> 8) & 0xff}.${v6[7]! & 0xff}`;
      return isNonPublicIp(embedded);
    }
    const val = ipv6ToBigInt(v6);
    if (!isIpv6InPrefix(val, '2000::', 3)) return true;
    if (isIpv6InPrefix(val, '2001::', 23)) return true;
    if (isIpv6InPrefix(val, '2001:db8::', 32)) return true;
    if (isIpv6InPrefix(val, '2002::', 16)) return true;
    if (isIpv6InPrefix(val, '3fff::', 20)) return true;
    return false;
  }

  return true;
}

/**
 * Validates provider-specific HTTPS webhook destinations without exposing secret paths/tokens.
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

export function createSafeWebhookLookup(
  resolver?: (hostname: string) => Promise<dns.LookupAddress[]>,
  isAllowedAddress: (address: string) => boolean = (addr) => !isNonPublicIp(addr)
) {
  return function webhookSafeLookup(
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

    const ipFamily = net.isIP(cleanHost);
    if (ipFamily !== 0) {
      if (!isAllowedAddress(cleanHost)) {
        const err: NodeJS.ErrnoException = new Error('Webhook SSRF blocked: non-public IP denied.');
        err.code = 'ERR_SSRF_DENIED';
        callback(err, '', 0);
        return;
      }
      if (options?.all) callback(null, [{ address: cleanHost, family: ipFamily }]);
      else callback(null, cleanHost, ipFamily);
      return;
    }

    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        const err: NodeJS.ErrnoException = new Error('Webhook DNS lookup timed out.');
        err.code = 'ETIMEOUT';
        callback(err, '', 0);
      }
    }, DNS_TIMEOUT_MS);

    const done = (err: NodeJS.ErrnoException | null, addresses?: dns.LookupAddress[]) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        callback(err, '', 0);
        return;
      }
      if (!addresses || addresses.length === 0) {
        const noAddr: NodeJS.ErrnoException = new Error('Webhook DNS lookup returned no addresses.');
        noAddr.code = 'ENOTFOUND';
        callback(noAddr, '', 0);
        return;
      }
      for (const entry of addresses) {
        const detectedFamily = entry && typeof entry.address === 'string' ? net.isIP(entry.address) : 0;
        if (detectedFamily === 0 || entry.family !== detectedFamily || !isAllowedAddress(entry.address)) {
          const denied: NodeJS.ErrnoException = new Error('Webhook SSRF blocked: resolved to non-public or invalid IP.');
          denied.code = 'ERR_SSRF_DENIED';
          callback(denied, '', 0);
          return;
        }
      }
      const requestedFamily = options && typeof options === 'object' ? Number(options.family) : 0;
      const filtered = requestedFamily === 4 || requestedFamily === 6
        ? addresses.filter((a) => a.family === requestedFamily)
        : addresses;
      if (filtered.length === 0) {
        const noFam: NodeJS.ErrnoException = new Error('Webhook DNS lookup returned no matching address family.');
        noFam.code = 'ENOTFOUND';
        callback(noFam, '', 0);
        return;
      }
      if (options?.all) callback(null, filtered);
      else callback(null, filtered[0]!.address, filtered[0]!.family);
    };

    if (resolver) {
      resolver(cleanHost).then(
        (addrs) => done(null, addrs),
        (err) => done(err)
      );
    } else {
      dns.lookup(cleanHost, { all: true, verbatim: true }, (err, addrs) => done(err, addrs));
    }
  };
}

export const safeWebhookHttpsAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 20,
  maxFreeSockets: 5,
  timeout: WEBHOOK_TIMEOUT_MS,
  rejectUnauthorized: true,
  lookup: createSafeWebhookLookup()
});

function sanitizeWebhookError(err: any): string {
  const code = typeof err?.code === 'string' ? err.code : '';
  const status = typeof err?.response?.status === 'number' ? err.response.status : undefined;
  if (code === 'ERR_SSRF_DENIED') return 'blocked_by_ssrf_policy';
  if (code === 'ETIMEOUT' || code === 'ECONNABORTED') return 'timeout';
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID' || code === 'DEPTH_ZERO_SELF_SIGNED_CERT' || code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE') {
    return 'tls_verification_failed';
  }
  if (status !== undefined) return `http_${status}`;
  if (code) return `network_${code}`;
  return 'dispatch_failed';
}

export function isWebhookRateLimited(projectId: string): boolean {
  const now = Date.now();
  const history = projectWebhookHistory.get(projectId) || [];
  const recent = history.filter(t => now - t < WEBHOOK_WINDOW_MS);

  if (recent.length >= MAX_WEBHOOKS_PER_MINUTE) {
    return true;
  }

  recent.push(now);
  projectWebhookHistory.set(projectId, recent);
  return false;
}

export function clearWebhookRateLimits(): void {
  projectWebhookHistory.clear();
}

// Neutralizes mentions and markdown code-block breakouts, truncating to max length
export function escapeWebhookContent(input?: any, maxLen = 500): string {
  if (input === undefined || input === null) {
    return '';
  }

  let text = typeof input === 'string' ? input : JSON.stringify(input);

  text = text.replace(/@(everyone|here)/gi, '@\u200b$1');
  text = text.replace(/<@&?\d+>/g, '[MENTION_REMOVED]');
  text = text.replace(/`/g, "'");
  text = text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');

  if (text.length > maxLen) {
    text = text.slice(0, maxLen) + '...[TRUNCATED]';
  }

  return text;
}

export const sendWebhookAlerts = async (
  alert: WebhookAlertPayload,
  dispatchOptions?: WebhookDispatchOptions
): Promise<void> => {
  const { status, rule, projectId, slackWebhookUrl, discordWebhookUrl } = alert;

  const isHighSeverity = rule === 'request_blocked' || status === 403;
  if (!isHighSeverity) {
    return;
  }

  const slackTrimmed = typeof slackWebhookUrl === 'string' ? slackWebhookUrl.trim() : '';
  const discordTrimmed = typeof discordWebhookUrl === 'string' ? discordWebhookUrl.trim() : '';
  if (!slackTrimmed && !discordTrimmed) {
    return;
  }

  if (isWebhookRateLimited(projectId)) {
    console.warn(`⚠️ [Webhook Throttled] Rate limit (5/min) exceeded for project '${projectId}'. Skipping alert.`);
    return;
  }

  const safePath = escapeWebhookContent(alert.path, 500);
  const safeBody = escapeWebhookContent(alert.body, 500);
  const safeMethod = escapeWebhookContent(alert.method, 10);
  const safeIp = escapeWebhookContent(alert.clientIp, 45);
  const safeRule = escapeWebhookContent(rule || 'Security Filter Violation', 100);
  const safeSummary = escapeWebhookContent(
    alert.summary || `Request blocked by security rule: ${safeRule}`,
    500
  );

  const httpsAgent = dispatchOptions?.testHttpsAgent ?? safeWebhookHttpsAgent;
  const axiosConfig = {
    headers: { 'Content-Type': 'application/json' },
    timeout: WEBHOOK_TIMEOUT_MS,
    maxRedirects: 0,
    proxy: false as const,
    maxContentLength: WEBHOOK_MAX_RESPONSE_BYTES,
    maxBodyLength: WEBHOOK_MAX_RESPONSE_BYTES,
    httpsAgent
  };

  if (slackTrimmed !== '') {
    const check = dispatchOptions?.testSkipUrlValidation
      ? { valid: true as const, normalized: slackTrimmed }
      : validateWebhookUrl(slackTrimmed, 'slack');
    if (!check.valid) {
      console.warn(`[Slack Webhook Rejected] project='${projectId}' reason='${check.reason}'`);
    } else {
      try {
        const blocks: any[] = [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: '🛡️ AegisGate Security Alert',
              emoji: true
            }
          },
          {
            type: 'section',
            fields: [
              { type: 'mrkdwn', text: `*Status:*\n\`${status}\`` },
              { type: 'mrkdwn', text: `*Rule:*\n\`${safeRule}\`` },
              { type: 'mrkdwn', text: `*Project ID:*\n\`${projectId}\`` },
              { type: 'mrkdwn', text: `*Client IP:*\n\`${safeIp}\`` },
              { type: 'mrkdwn', text: `*Endpoint:*\n\`${safeMethod} ${safePath}\`` }
            ]
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Security Threat Summary:*\n${safeSummary}`
            }
          }
        ];

        if (safeBody) {
          blocks.push({
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Body Preview:*\n\`\`\`${safeBody}\`\`\``
            }
          });
        }

        await axios.post(
          check.normalized,
          {
            text: `🚨 [AegisGate Alert] ${safeRule} detected on ${safePath}`,
            blocks
          },
          axiosConfig
        );
        console.log(`📣 [Slack Alert Sent] Dispatched notification for project '${projectId}'`);
      } catch (error: any) {
        console.error(`[Slack Webhook Error] project='${projectId}' code='${sanitizeWebhookError(error)}'`);
      }
    }
  }

  if (discordTrimmed !== '') {
    const check = dispatchOptions?.testSkipUrlValidation
      ? { valid: true as const, normalized: discordTrimmed }
      : validateWebhookUrl(discordTrimmed, 'discord');
    if (!check.valid) {
      console.warn(`[Discord Webhook Rejected] project='${projectId}' reason='${check.reason}'`);
    } else {
      try {
        const discordPayload = {
          username: 'AegisGate Security Shield',
          embeds: [
            {
              title: '🚨 AegisGate Threat Alert (403)',
              description: safeSummary,
              color: 15158332,
              fields: [
                { name: 'Status', value: String(status), inline: true },
                { name: 'Rule', value: safeRule, inline: true },
                { name: 'Project ID', value: projectId, inline: true },
                { name: 'Client IP', value: safeIp, inline: true },
                { name: 'Endpoint', value: `${safeMethod} ${safePath}`, inline: true }
              ],
              timestamp: new Date().toISOString()
            }
          ]
        };

        await axios.post(check.normalized, discordPayload, axiosConfig);
        console.log(`📣 [Discord Alert Sent] Dispatched notification for project '${projectId}'`);
      } catch (error: any) {
        console.error(`[Discord Webhook Error] project='${projectId}' code='${sanitizeWebhookError(error)}'`);
      }
    }
  }
};

export { sendWebhookAlerts as sendThreatAlert };
