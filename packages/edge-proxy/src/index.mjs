import {
  computeCallFingerprint,
  scrubSecrets,
  checkAuthorityClosure,
  createAuditReceipt,
} from './security.mjs';
import {
  createMemoryStore,
  checkAndTrackLimits,
  incrementCounter,
  getTenantStats,
} from './limits.mjs';
import { verifyX402Payment, cacheX402IdempotentResult } from './x402.mjs';
import { handleCreemWebhook } from './billing.mjs';

const defaultMemStore = createMemoryStore();

function jsonRes(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json',
      'access-control-allow-origin': '*',
      'access-control-allow-headers':
        'content-type, x-gatemcp-key, x-gatemcp-upstream, x-gatemcp-session, x-gatemcp-fail-open, x-payment, idempotency-key',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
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
 * Creates a testable Cloudflare Worker handler with injectable store, fetch, x402 verifier, and email sender.
 */
export function createWorkerHandler(deps = {}) {
  return {
    async fetch(request, env = {}) {
      if (request.method === 'OPTIONS') {
        return jsonRes({ ok: true }, 204);
      }

      const store = deps.store || env.GATEMCP_KV || defaultMemStore;
      const upstreamFetch = deps.fetch || fetch;
      const url = new URL(request.url);

      // 1. Health Check
      if (url.pathname === '/v1/health' && request.method === 'GET') {
        return jsonRes({
          status: 'ok',
          service: 'gatemcp-edge-proxy',
          version: '0.1.0',
          zeroLogging: true,
          timestamp: new Date().toISOString(),
        });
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

      return jsonRes({ error: 'Not Found', docs: 'https://gatemcp.dev' }, 404);
    },
  };
}

export default createWorkerHandler();
