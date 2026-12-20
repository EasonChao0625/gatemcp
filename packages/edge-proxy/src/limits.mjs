/**
 * Storage-agnostic limit & circuit breaker manager.
 * Works with Cloudflare Workers KV (`env.GATEMCP_KV`) or in-memory Map fallback for tests/dev.
 */

export const PLAN_LIMITS = {
  free: { dailyRequests: 5000, maxIdenticalPerWindow: 4, maxSpendUsd: 25 },
  pro: { dailyRequests: 500000, maxIdenticalPerWindow: 4, maxSpendUsd: 500 },
  team: { dailyRequests: 5000000, maxIdenticalPerWindow: 6, maxSpendUsd: 5000 },
};

export function createMemoryStore() {
  const map = new Map();
  return {
    async get(key) {
      const entry = map.get(key);
      if (!entry) return null;
      if (entry.expiresAt && Date.now() > entry.expiresAt) {
        map.delete(key);
        return null;
      }
      return entry.value;
    },
    async put(key, value, options = {}) {
      const expiresAt = options.expirationTtl ? Date.now() + options.expirationTtl * 1000 : null;
      map.set(key, { value: String(value), expiresAt });
    },
    _dump() {
      return map;
    },
  };
}

function utcDayKey() {
  return new Date().toISOString().slice(0, 10);
}

export async function incrementCounter(store, key, ttlSeconds) {
  const current = Number((await store.get(key)) || '0');
  const next = current + 1;
  await store.put(key, String(next), { expirationTtl: ttlSeconds });
  return next;
}

/**
 * Enforces:
 *  1) Global daily request cap (protects operator from unexpected cloud bills / DDoS)
 *  2) Tenant daily quota
 *  3) OverServe rolling-window identical-call loop breaker
 */
export async function checkAndTrackLimits(store, { tenantId, plan = 'free', fingerprint, env = {} }) {
  const day = utcDayKey();
  const globalCap = Number(env.GLOBAL_DAILY_REQUEST_CAP || 85000);
  const planCfg = PLAN_LIMITS[plan] || PLAN_LIMITS.free;
  const maxIdentical = Number(env.DEFAULT_MAX_IDENTICAL_CALLS || planCfg.maxIdenticalPerWindow);
  const windowSec = Number(env.LOOP_WINDOW_SECONDS || 60);

  // 1. Global hard circuit breaker (prevents surprise Cloudflare bills)
  const globalCount = await incrementCounter(store, `global:day:${day}`, 90000);
  if (globalCount > globalCap) {
    return {
      allowed: false,
      status: 503,
      reason: 'global_daily_cap_reached',
      detail: 'GateMCP global safety circuit breaker reached for today.',
    };
  }

  // 2. Tenant daily quota
  const tenantDaily = await incrementCounter(store, `tenant:${tenantId}:day:${day}`, 90000);
  if (tenantDaily > planCfg.dailyRequests) {
    return {
      allowed: false,
      status: 429,
      reason: 'tenant_daily_quota_exceeded',
      detail: `Daily quota (${planCfg.dailyRequests}) reached for plan "${plan}". Upgrade at https://gatemcp.dev`,
    };
  }

  // 3. OverServe identical polling loop detector
  if (fingerprint) {
    const bucket = Math.floor(Date.now() / (windowSec * 1000));
    const loopKey = `loop:${tenantId}:${fingerprint}:${bucket}`;
    const loopHits = await incrementCounter(store, loopKey, windowSec * 2);

    if (loopHits > maxIdentical) {
      await incrementCounter(store, `stats:${tenantId}:blocked_loops`, 2592000);
      return {
        allowed: false,
        status: 429,
        reason: 'overserve_loop_detected',
        detail: `Blocked identical tool-call loop (${loopHits} hits in ${windowSec}s; limit=${maxIdentical}).`,
        loopHits,
      };
    }
    return { allowed: true, loopHits, tenantDaily, maxSpendUsd: planCfg.maxSpendUsd };
  }

  return { allowed: true, loopHits: 1, tenantDaily, maxSpendUsd: planCfg.maxSpendUsd };
}

export async function getTenantStats(store, tenantId) {
  const day = utcDayKey();
  const todayRequests = Number((await store.get(`tenant:${tenantId}:day:${day}`)) || '0');
  const blockedLoops = Number((await store.get(`stats:${tenantId}:blocked_loops`)) || '0');
  const redactedSecrets = Number((await store.get(`stats:${tenantId}:redacted_secrets`)) || '0');
  // Conservative estimate: each prevented OverServe loop cascade avoids ~15 downstream LLM+tool calls (~$0.35 avg)
  const estimatedSavedUsd = Number((blockedLoops * 0.35).toFixed(2));
  return {
    tenantId,
    date: day,
    todayRequests,
    blockedLoops,
    redactedSecrets,
    estimatedSavedUsd,
  };
}
