import { Redis } from 'ioredis';

declare module 'ioredis' {
  interface Redis {
    slidingWindowRateLimit(
      key: string,
      now: string | number,
      windowStart: string | number,
      maxLimit: string | number,
      expiryInSeconds: string | number,
      memberId?: string
    ): Promise<number>;
    rateLimitIncr(
      key: string,
      expiryInSeconds: string | number,
      maxLimit: string | number
    ): Promise<[number, number, number]>;
    unbanJailAtomic(
      jailKey: string,
      abuseKey: string
    ): Promise<number>;
  }
}

const REDIS_URL = process.env.REDIS_URL;
const REDIS_HOST = process.env.REDIS_HOST || 'localhost';
const REDIS_PORT = Number(process.env.REDIS_PORT) || 6379;

const COMMON_REDIS_OPTIONS = {
  // Phase 7B closeout: Defer socket creation until runtime config is validated
  // and startup explicitly connects.
  lazyConnect: true,
  maxRetriesPerRequest: 3,
  enableOfflineQueue: false,
  commandTimeout: 1000,
  retryStrategy(times: number) {
    return Math.min(times * 50, 2000);
  }
};

export const redisClient = REDIS_URL
  ? new Redis(REDIS_URL, COMMON_REDIS_OPTIONS)
  : new Redis({
      host: REDIS_HOST,
      port: REDIS_PORT,
      ...COMMON_REDIS_OPTIONS
    });

// Atomic fixed-window counter: increments hit count, ensures TTL, returns { allowed, current, ttl }.
redisClient.defineCommand('rateLimitIncr', {
  numberOfKeys: 1,
  lua: `
    local expiry = tonumber(ARGV[1])
    local maxLimit = tonumber(ARGV[2])
    local current = redis.call("INCR", KEYS[1])
    local ttl = redis.call("TTL", KEYS[1])
    if tonumber(current) == 1 or tonumber(ttl) < 0 then
      redis.call("EXPIRE", KEYS[1], expiry)
      ttl = expiry
    end
    local allowed = 1
    if tonumber(current) > maxLimit then
      allowed = 0
    end
    return { allowed, current, ttl }
  `
});

// Atomic unban: deletes jail key and, only if present, clears companion abuse counter.
redisClient.defineCommand('unbanJailAtomic', {
  numberOfKeys: 2,
  lua: `
    local deleted = redis.call("DEL", KEYS[1])
    if tonumber(deleted) > 0 then
      redis.call("DEL", KEYS[2])
      return 1
    end
    return 0
  `
});

// Atomic sliding-window log (retained for compatibility)
redisClient.defineCommand('slidingWindowRateLimit', {
  numberOfKeys: 1,
  lua: `
    redis.call("ZREMRANGEBYSCORE", KEYS[1], 0, ARGV[2])
    local current_hits = redis.call("ZCARD", KEYS[1])
    if tonumber(current_hits) < tonumber(ARGV[3]) then
      local member = ARGV[5] or (ARGV[1] .. ":" .. tostring(current_hits + 1))
      redis.call("ZADD", KEYS[1], ARGV[1], member)
      redis.call("EXPIRE", KEYS[1], ARGV[4])
      return 1
    else
      return 0
    end
  `
});

redisClient.on('connect', () => {
  console.log('📦 Connected to Redis Cache Cluster Successfully');
});

redisClient.on('error', (err) => {
  console.error('❌ Redis Cache Cluster Connection Failure:', err.message);
});
