const SENSITIVE_KEYS = [
  'password',
  'pass',
  'token',
  'auth',
  'authorization',
  'secret',
  'credit_card',
  'ssn',
  'cvv',
  'api_key',
  'apikey',
  'x-api-key',
  'x-aegis-api-key'
];

const SENSITIVE_STRING_REGEX = new RegExp(
  `(["']?(?:${SENSITIVE_KEYS.join('|')})["']?\\s*[:=]\\s*)(["']?)(?:[^\\s,"'\\}&]+)\\2`,
  'gi'
);

// Redact supported AegisGate API-key formats (32-byte 64-hex and legacy 24-byte 48-hex)
// anywhere in strings — including inside JSON property names or adjacent to other characters.
const AEGIS_API_KEY_REGEX = /ag_live_(?:[0-9a-f]{64}|[0-9a-f]{48})/gi;

const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/gi;
const CARD_REGEX = /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;

const isSensitiveKey = (key: string): boolean => {
  const lowerKey = key.toLowerCase();
  return SENSITIVE_KEYS.some((sensitive) => lowerKey === sensitive || lowerKey.includes(sensitive));
};

function scrubString(input: string): string {
  let result = input;
  result = result.replace(AEGIS_API_KEY_REGEX, '[REDACTED_API_KEY]');
  result = result.replace(SSN_REGEX, '[REDACTED_SSN]');
  result = result.replace(CARD_REGEX, '[REDACTED_CARD]');
  result = result.replace(EMAIL_REGEX, '[REDACTED_EMAIL]');
  result = result.replace(SENSITIVE_STRING_REGEX, '$1"[REDACTED]"');
  return result;
}

export function sanitizePayload(data: any): any {
  if (data === null || data === undefined) {
    return data;
  }

  if (typeof data === 'string') {
    const trimmed = data.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        const parsed = JSON.parse(data);
        const sanitized = sanitizePayload(parsed);
        return scrubString(JSON.stringify(sanitized));
      } catch {
        // Fall back to string regex replacement
      }
    }

    return scrubString(data);
  }

  if (Array.isArray(data)) {
    return data.map((item) => sanitizePayload(item));
  }

  if (typeof data === 'object') {
    const sanitizedObj: Record<string, any> = {};
    for (const [key, value] of Object.entries(data)) {
      const scrubbedKey = scrubString(key);
      if (isSensitiveKey(key)) {
        sanitizedObj[scrubbedKey] = '[REDACTED]';
      } else {
        sanitizedObj[scrubbedKey] = sanitizePayload(value);
      }
    }
    return sanitizedObj;
  }

  return data;
}
