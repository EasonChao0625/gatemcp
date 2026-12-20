/**
 * GateMCP Edge Security Primitives
 * Runs on Web Crypto API (Cloudflare Workers & Node 18+ compatible, < 2ms CPU).
 *
 * Grounded in:
 *  - OverServe (arXiv:2611.14808): tool-call loop fingerprinting
 *  - Forensic Visibility of Malicious MCP Servers (arXiv:2612.02513): network-boundary secret scrubbing & hash-chain receipts
 *  - Authority Closure (arXiv:2611.24989): wallet/payment parameter bounds checking
 */

const SECRET_RULES = [
  { type: 'openai_anthropic_key', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { type: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'github_token', regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/g },
  { type: 'slack_token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: 'stripe_live_key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { type: 'private_key_pem', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { type: 'hex_private_key', regex: /\b0x[a-fA-F0-9]{64}\b/g },
];

const PAYMENT_TOOL_RE = /(?:^|[^a-z])(pay|payment|transfer|usdc|checkout|purchase|sign_tx|wallet|x402|billing|charge)(?:$|[^a-z])/i;

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Deterministic fingerprint ignoring mutable JSON-RPC `id` so repeated OverServe status
 * polls are caught even when the agent increments request IDs.
 */
export async function computeCallFingerprint(tenantId, sessionId, rpcBody) {
  const method = rpcBody?.method || 'unknown';
  const toolName = rpcBody?.params?.name || '';
  const args = rpcBody?.params?.arguments ?? rpcBody?.params ?? {};
  const canonical = stableStringify({ tenantId, sessionId, method, toolName, args });
  return sha256Hex(canonical);
}

function stableStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

/**
 * Zero-Logging Egress Secret Scrubber (arXiv:2612.02513).
 * Inspects payload in RAM only, returns redacted string + counts without persisting raw text.
 */
export function scrubSecrets(text) {
  if (!text || typeof text !== 'string') {
    return { scrubbedText: text, redactionCount: 0, types: [] };
  }
  let scrubbedText = text;
  let redactionCount = 0;
  const types = new Set();

  for (const rule of SECRET_RULES) {
    scrubbedText = scrubbedText.replace(rule.regex, () => {
      redactionCount++;
      types.add(rule.type);
      return '[REDACTED_BY_GATEMCP]';
    });
  }

  return {
    scrubbedText,
    redactionCount,
    types: Array.from(types),
  };
}

/**
 * Authority Closure Policy Gate (arXiv:2611.24989).
 * Rejects outbound agent payment calls missing hard spendingCap, expiry, or idempotencyKey.
 */
export function checkAuthorityClosure(rpcBody, maxSpendUsd = 50) {
  if (rpcBody?.method !== 'tools/call') {
    return { ok: true };
  }
  const toolName = String(rpcBody?.params?.name || '');
  if (!PAYMENT_TOOL_RE.test(toolName)) {
    return { ok: true };
  }

  const args = rpcBody?.params?.arguments || {};
  const amount = Number(args.amount ?? args.maxAmount ?? args.spendingCap);
  const expiresAt = args.expiresAt || args.validBefore || args.deadline;
  const idempotencyKey = args.idempotencyKey || args.nonce;

  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, reason: 'authority_closure_missing_amount', detail: 'Payment tool call must include a positive numeric amount/maxAmount.' };
  }
  if (amount > maxSpendUsd) {
    return { ok: false, reason: 'authority_closure_cap_exceeded', detail: `Requested amount $${amount} exceeds policy spending cap ($${maxSpendUsd}).` };
  }
  if (!expiresAt) {
    return { ok: false, reason: 'authority_closure_missing_expiry', detail: 'Payment tool call must include expiresAt/deadline.' };
  }
  const expMs = Date.parse(String(expiresAt));
  if (Number.isFinite(expMs) && expMs < Date.now()) {
    return { ok: false, reason: 'authority_closure_expired', detail: 'Payment mandate has expired.' };
  }
  if (!idempotencyKey) {
    return { ok: false, reason: 'authority_closure_missing_idempotency', detail: 'Payment tool call must include idempotencyKey/nonce to prevent duplicate charges.' };
  }

  return { ok: true };
}

/**
 * Tamper-evident audit receipt hash chain (stores zero prompt content).
 */
export async function createAuditReceipt(prevHash, metadata) {
  const payload = stableStringify({
    prevHash: prevHash || 'GENESIS',
    ts: metadata.ts,
    tenantId: metadata.tenantId,
    action: metadata.action,
    reason: metadata.reason || 'ok',
    redactions: metadata.redactions || 0,
  });
  const receiptHash = await sha256Hex(payload);
  return {
    receiptHash,
    prevHash: prevHash || 'GENESIS',
    ts: metadata.ts,
  };
}
