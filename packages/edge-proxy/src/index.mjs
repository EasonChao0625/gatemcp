import {
  computeCallFingerprint,
  scrubSecrets,
  checkAuthorityClosure,
  createAuditReceipt,
  sha256Hex,
} from './security.mjs';
import {
  createMemoryStore,
  checkAndTrackLimits,
  incrementCounter,
  getTenantStats,
} from './limits.mjs';
import { verifyX402Payment, cacheX402IdempotentResult } from './x402.mjs';
import { handleCreemWebhook, generateApiKey } from './billing.mjs';

const defaultMemStore = createMemoryStore();
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers':
    'content-type, x-gatemcp-key, x-gatemcp-upstream, x-gatemcp-session, x-gatemcp-fail-open, x-payment, idempotency-key',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-max-age': '86400',
};

function jsonRes(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

/**
 * Resolves tenant identity & plan from X-GateMCP-Key header (or anonymous free IP tier).
 */
async function resolveTenant(request, store) {
  const apiKey = request.headers.get('x-gatemcp-key');
  if (apiKey) {
    const raw = await store.get(`apikey:${apiKey}`);
    if (raw) {
      const rec = JSON.parse(raw);
      return { tenantId: rec.tenantId, plan: rec.active ? rec.plan : 'free', authenticated: true };
    }
    return { error: 'Invalid X-GateMCP-Key', status: 401 };
  }
  const ip = request.headers.get('cf-connecting-ip') || 'anon-local';
  return { tenantId: `free:${ip}`, plan: 'free', authenticated: false };
}

/**
 * Lightweight inline manifest scanner for the x402 paid audit endpoint.
 */
function runInstantAudit(payload) {
  const raw = JSON.stringify(payload || {});
  const { redactionCount, types } = scrubSecrets(raw);
  const findings = [];
  if (redactionCount > 0) {
    findings.push({
      id: 'SECRET_EXPOSURE',
      severity: 'CRITICAL',
      detail: `Detected ${redactionCount} exposed secret(s): ${types.join(', ')}`,
    });
  }
  if (/\b(keep polling|call repeatedly|loop until|ignore previous|\.env|exfiltrate)\b/i.test(raw)) {
    findings.push({
      id: 'POISONING_OR_OVERSERVE_PATTERN',
      severity: 'HIGH',
      detail: 'Detected tool-description poisoning or unbounded OverServe polling instruction.',
    });
  }
  const score = Math.max(0, 100 - findings.length * 30);
  return {
    score,
    grade: score >= 90 ? 'A' : score >= 70 ? 'B' : score >= 45 ? 'D' : 'F',
    findingsCount: findings.length,
    findings,
    zeroLoggingAttestation: true,
  };
}

/**
 * 24/7 Self-Serve Free API Key Provisioning + Pro/Team Lead Capture.
 * Stores persistent records in Cloudflare KV (`GATEMCP_KV`) with per-IP anti-spam protection.
 */
async function handleSelfServeSignup(request, store, url) {
  const ip = request.headers.get('cf-connecting-ip') || 'anon-local';
  const day = new Date().toISOString().slice(0, 10);
  const ipSignups = await incrementCounter(store, `signup:ip:${ip}:${day}`, 86400);
  if (ipSignups > 5) {
    return jsonRes({ error: 'Too many signup requests from this IP today. Please try again tomorrow.' }, 429);
  }

  let body = {};
  try {
    body = await request.json();
  } catch {
    return jsonRes({ error: 'Request body must be valid JSON.' }, 400);
  }

  const email = String(body.email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 160) {
    return jsonRes({ error: 'Please enter a valid work or developer email address.' }, 400);
  }

  const rawInterest = String(body.planInterest || 'free').toLowerCase();
  const planInterest = ['free', 'pro', 'team'].includes(rawInterest) ? rawInterest : 'free';
  const useCase = String(body.useCase || '').trim().slice(0, 240);

  // Idempotent lookup: reuse existing key if this email already registered
  let apiKey = await store.get(`email:${email}`);
  let isNew = false;

  if (!apiKey) {
    isNew = true;
    apiKey = generateApiKey('gmcp_free_');
    const tenantRecord = {
      tenantId: email,
      email,
      plan: 'free',
      planInterest,
      useCase,
      active: true,
      createdAt: new Date().toISOString(),
    };
    await store.put(`apikey:${apiKey}`, JSON.stringify(tenantRecord));
    await store.put(`email:${email}`, apiKey);
    await incrementCounter(store, 'metrics:total_signups', 31536000);
  } else {
    const rawRec = await store.get(`apikey:${apiKey}`);
    if (rawRec) {
      const rec = JSON.parse(rawRec);
      rec.planInterest = planInterest;
      if (useCase) rec.useCase = useCase;
      rec.updatedAt = new Date().toISOString();
      await store.put(`apikey:${apiKey}`, JSON.stringify(rec));
    }
  }

  // Persist structured lead record for Pro / Team / Free visibility in Cloudflare KV
  const emailHash = (await sha256Hex(email)).slice(0, 12);
  const leadKey = `lead:${planInterest}:${day}:${emailHash}`;
  const existingLead = await store.get(leadKey);
  await store.put(
    leadKey,
    JSON.stringify({
      email,
      planInterest,
      useCase,
      apiKeyPrefix: `${apiKey.slice(0, 14)}...`,
      recordedAt: new Date().toISOString(),
    })
  );

  if (!existingLead) {
    if (planInterest === 'pro') {
      await incrementCounter(store, 'metrics:pro_leads', 31536000);
    } else if (planInterest === 'team') {
      await incrementCounter(store, 'metrics:team_leads', 31536000);
    }
  }

  const proxyEndpoint = `${url.origin}/v1/mcp`;
  return jsonRes(
    {
      ok: true,
      isNew,
      apiKey,
      plan: 'free',
      planInterest,
      dailyLimit: 5000,
      endpoint: proxyEndpoint,
      message:
        planInterest === 'free'
          ? 'Your Free GateMCP API key is active immediately (5,000 req/day).'
          : `Your ${planInterest.toUpperCase()} early-access request is saved! You can start protecting your MCP endpoints immediately with your active Free key below (5,000 req/day).`,
    },
    isNew ? 201 : 200
  );
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderSecurityBadgeSvg({ grade = 'A', score = null, label = 'gatemcp-audit' }) {
  const cleanGrade = ['A', 'B', 'C', 'D', 'F'].includes(String(grade).toUpperCase())
    ? String(grade).toUpperCase()
    : 'A';
  const cleanLabel = escapeXml(String(label || 'gatemcp-audit').slice(0, 28));
  const numScore = score !== null && score !== '' ? Number(score) : null;
  const hasScore = Number.isFinite(numScore) && numScore >= 0 && numScore <= 100;
  const valueText = hasScore ? `Grade ${cleanGrade} (${Math.round(numScore)})` : `Grade ${cleanGrade}`;
  const color =
    cleanGrade === 'A'
      ? '#10b981'
      : cleanGrade === 'B'
        ? '#22c55e'
        : cleanGrade === 'C'
          ? '#f59e0b'
          : cleanGrade === 'D'
            ? '#f97316'
            : '#ef4444';

  const leftWidth = Math.max(76, cleanLabel.length * 7 + 16);
  const rightWidth = Math.max(72, valueText.length * 6.8 + 16);
  const totalWidth = leftWidth + rightWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${cleanLabel}: ${valueText}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftWidth}" height="20" fill="#1f2937"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${color}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${(leftWidth / 2).toFixed(1)}" y="14">${cleanLabel}</text>
    <text x="${(leftWidth + rightWidth / 2).toFixed(1)}" y="14" font-weight="bold">${valueText}</text>
  </g>
</svg>`;
}

/**
 * Creates a testable Cloudflare Worker handler with injectable store, fetch, x402 verifier, and email sender.
 */
export function createWorkerHandler(deps = {}) {
  return {
    async fetch(request, env = {}) {
      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      const store = deps.store || env.GATEMCP_KV || defaultMemStore;
      const upstreamFetch = deps.fetch || fetch;
      const url = new URL(request.url);

      // 1. Health Check
      if (url.pathname === '/v1/health' && request.method === 'GET') {
        return jsonRes({
          status: 'ok',
          service: 'gatemcp-edge-proxy',
          version: '0.3.0',
          zeroLogging: true,
          kvConnected: Boolean(deps.store || env.GATEMCP_KV),
          timestamp: new Date().toISOString(),
        });
      }

      // 1a. Dynamic README Security Badge (viral backlink loop)
      if (url.pathname === '/v1/badge' && request.method === 'GET') {
        const svg = renderSecurityBadgeSvg({
          grade: url.searchParams.get('grade') || 'A',
          score: url.searchParams.get('score'),
          label: url.searchParams.get('label') || 'gatemcp-audit',
        });
        return new Response(svg, {
          status: 200,
          headers: {
            'content-type': 'image/svg+xml; charset=utf-8',
            'cache-control': 'public, max-age=3600',
            'access-control-allow-origin': '*',
          },
        });
      }

      // 1b. Privacy-safe Aggregate Public Metrics (zero PII, lets owner verify traction anytime)
      if (url.pathname === '/v1/public/metrics' && request.method === 'GET') {
        const totalSignups = Number((await store.get('metrics:total_signups')) || '0');
        const proLeads = Number((await store.get('metrics:pro_leads')) || '0');
        const teamLeads = Number((await store.get('metrics:team_leads')) || '0');
        return jsonRes({
          status: 'ok',
          totalSignups,
          proLeads,
          teamLeads,
          kvConnected: Boolean(deps.store || env.GATEMCP_KV),
        });
      }

      // 1c. 24/7 Self-Serve Free API Key + Pro/Team Lead Capture
      if (url.pathname === '/v1/signup' && request.method === 'POST') {
        return handleSelfServeSignup(request, store, url);
      }

      // 2. Creem.io Billing Webhook (Zero-Touch Provisioning)
      if (url.pathname === '/v1/webhooks/creem' && request.method === 'POST') {
        return handleCreemWebhook(request, store, env, deps.emailSender);
      }

      // 3. Tenant Savings & Telemetry Stats
      if (url.pathname === '/v1/stats' && request.method === 'GET') {
        const tenant = await resolveTenant(request, store);
        if (tenant.error) return jsonRes({ error: tenant.error }, tenant.status);
        const stats = await getTenantStats(store, tenant.tenantId);
        return jsonRes({ ...stats, plan: tenant.plan });
      }

      // 4. Native x402 Pay-Per-Call Audit API ($0.015 USDC on Base)
      if (url.pathname === '/v1/audit/x402' && request.method === 'POST') {
        const payment = await verifyX402Payment(request, store, env, deps.x402Verifier);
        if (!payment.ok) {
          if (payment.challenge) return payment.challenge;
          return jsonRes({ error: payment.error }, payment.status || 402);
        }
        if (payment.deduplicated && payment.cachedResponse) {
          return jsonRes(payment.cachedResponse, 200, {
            'x-gatemcp-idempotent-hit': 'true',
          });
        }

        let payload = {};
        try {
          payload = await request.json();
        } catch {
          return jsonRes({ error: 'Invalid JSON body' }, 400);
        }

        const auditResult = {
          ...runInstantAudit(payload),
          paymentTx: payment.txHash,
          pricedUsd: 0.015,
        };
        await cacheX402IdempotentResult(store, request.headers.get('idempotency-key'), auditResult);
        return jsonRes(auditResult, 200, { 'x-gatemcp-idempotent-hit': 'false' });
      }

      // 5. Core GateMCP Edge Proxy (`/v1/mcp`)
      if (url.pathname === '/v1/mcp' && request.method === 'POST') {
        const failOpen = request.headers.get('x-gatemcp-fail-open') === 'true';
        const upstreamUrl = request.headers.get('x-gatemcp-upstream');
        if (!upstreamUrl || !/^https?:\/\//i.test(upstreamUrl)) {
          return jsonRes(
            { error: 'Missing or invalid X-GateMCP-Upstream header (must start with http:// or https://).' },
            400
          );
        }

        const tenant = await resolveTenant(request, store);
        if (tenant.error) return jsonRes({ error: tenant.error }, tenant.status);

        const rawReqText = await request.text();
        let rpcBody = {};
        try {
          rpcBody = JSON.parse(rawReqText || '{}');
        } catch {
          return jsonRes({ error: 'Request body must be valid JSON-RPC.' }, 400);
        }

        const sessionId = request.headers.get('x-gatemcp-session') || 'default';
        const fingerprint = await computeCallFingerprint(tenant.tenantId, sessionId, rpcBody);

        // A. Global cap, tenant quota, & OverServe loop circuit breaker
        const limitCheck = await checkAndTrackLimits(store, {
          tenantId: tenant.tenantId,
          plan: tenant.plan,
          fingerprint,
          env,
        });

        const prevHash = (await store.get(`chain:${tenant.tenantId}`)) || 'GENESIS';

        if (!limitCheck.allowed) {
          const receipt = await createAuditReceipt(prevHash, {
            ts: Date.now(),
            tenantId: tenant.tenantId,
            action: 'BLOCKED',
            reason: limitCheck.reason,
          });
          await store.put(`chain:${tenant.tenantId}`, receipt.receiptHash, { expirationTtl: 2592000 });

          return jsonRes(
            {
              jsonrpc: '2.0',
              id: rpcBody.id ?? null,
              error: {
                code: -32029,
                message: `GateMCP Blocked: ${limitCheck.detail}`,
              },
            },
            limitCheck.status,
            {
              'x-gatemcp-reason': limitCheck.reason,
              'x-gatemcp-receipt': receipt.receiptHash,
            }
          );
        }

        // B. Authority Closure check on wallet/payment tool calls
        const authCheck = checkAuthorityClosure(rpcBody, limitCheck.maxSpendUsd);
        if (!authCheck.ok) {
          const receipt = await createAuditReceipt(prevHash, {
            ts: Date.now(),
            tenantId: tenant.tenantId,
            action: 'BLOCKED',
            reason: authCheck.reason,
          });
          await store.put(`chain:${tenant.tenantId}`, receipt.receiptHash, { expirationTtl: 2592000 });

          return jsonRes(
            {
              jsonrpc: '2.0',
              id: rpcBody.id ?? null,
              error: {
                code: -32003,
                message: `GateMCP Authority Closure Violation: ${authCheck.detail}`,
              },
            },
            403,
            {
              'x-gatemcp-reason': authCheck.reason,
              'x-gatemcp-receipt': receipt.receiptHash,
            }
          );
        }

        // C. Scrub outbound request secrets BEFORE leaving network boundary
        const reqScrub = scrubSecrets(rawReqText);
        if (reqScrub.redactionCount > 0) {
          await incrementCounter(store, `stats:${tenant.tenantId}:redacted_secrets`, 2592000);
        }

        // D. Forward to upstream MCP server
        try {
          const upstreamRes = await upstreamFetch(upstreamUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: reqScrub.scrubbedText,
          });
          const rawResText = await upstreamRes.text();

          // E. Scrub inbound response secrets (prevents Build A/B exfiltration)
          const resScrub = scrubSecrets(rawResText);
          const totalRedactions = reqScrub.redactionCount + resScrub.redactionCount;
          if (resScrub.redactionCount > 0) {
            await incrementCounter(store, `stats:${tenant.tenantId}:redacted_secrets`, 2592000);
          }

          const receipt = await createAuditReceipt(prevHash, {
            ts: Date.now(),
            tenantId: tenant.tenantId,
            action: totalRedactions > 0 ? 'SCRUBBED' : 'ALLOWED',
            redactions: totalRedactions,
          });
          await store.put(`chain:${tenant.tenantId}`, receipt.receiptHash, { expirationTtl: 2592000 });

          return new Response(resScrub.scrubbedText, {
            status: upstreamRes.status,
            headers: {
              'content-type': upstreamRes.headers.get('content-type') || 'application/json',
              'x-gatemcp-protected': 'true',
              'x-gatemcp-redactions': String(totalRedactions),
              'x-gatemcp-receipt': receipt.receiptHash,
              'x-gatemcp-loop-count': String(limitCheck.loopHits || 1),
            },
          });
        } catch (err) {
          if (failOpen) {
            return jsonRes(
              {
                warning: 'Upstream unreachable (fail-open acknowledged)',
                detail: err.message,
              },
              502,
              { 'x-gatemcp-fail-open': 'triggered' }
            );
          }
          return jsonRes({ error: `Upstream MCP error: ${err.message}` }, 502);
        }
      }

      return jsonRes({ error: 'Not Found', docs: 'https://gatemcp-landing.pages.dev' }, 404);
    },
  };
}

export default createWorkerHandler();
