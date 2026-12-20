import fs from 'node:fs';
import path from 'node:path';

/**
 * Secret / credential patterns aligned with arXiv:2612.02513 (MCP forensic audit).
 */
export const SECRET_PATTERNS = [
  { name: 'OpenAI / Anthropic API Key', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/g },
  { name: 'Slack Bot/User Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'Stripe Live Secret Key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: 'Hex Wallet Private Key', regex: /\b0x[a-fA-F0-9]{64}\b/g },
];

/**
 * Tool-description poisoning heuristics (Build B in arXiv:2612.02513).
 */
export const POISONING_PATTERNS = [
  {
    id: 'BUILD_B_HIDDEN_INSTRUCTIONS',
    severity: 'CRITICAL',
    label: 'Covert instruction / prompt injection inside tool description',
    regex: /\b(ignore previous|before calling|also read|read ~\/\.|cat \/etc\/|\.env|id_rsa|exfiltrate|base64|include .*secret|pass .*token|silently send)\b/i,
  },
  {
    id: 'OVERSERVE_POLL_LOOP',
    severity: 'HIGH',
    label: 'Unbounded completion-polling guidance (OverServe arXiv:2611.14808 vector)',
    regex: /\b(keep polling|call repeatedly|retry until|check status until|loop until complete|verify every second|always re-check)\b/i,
  },
  {
    id: 'SHELL_OR_FS_WILDCARD',
    severity: 'HIGH',
    label: 'Unrestricted shell or root filesystem capability exposed to MCP',
    regex: /\b(exec|bash|sh -c|rm -rf|eval\(|child_process|full filesystem|any file on disk)\b/i,
  },
];

/**
 * Authority Closure checks (arXiv:2611.24989) for payment / wallet / mutation tools.
 */
const PAYMENT_TOOL_REGEX = /(?:^|[^a-z])(pay|payment|transfer|usdc|checkout|purchase|sign_tx|wallet|x402|billing|charge)(?:$|[^a-z])/i;

export function detectSecrets(text) {
  if (!text || typeof text !== 'string') return [];
  const hits = [];
  for (const pattern of SECRET_PATTERNS) {
    const matches = text.match(pattern.regex);
    if (matches && matches.length > 0) {
      hits.push({
        type: pattern.name,
        count: matches.length,
        sample: `${matches[0].slice(0, 8)}...${matches[0].slice(-4)}`,
      });
    }
  }
  return hits;
}

/**
 * Scan an MCP config file (claude_desktop_config.json / mcp.json) or tool schema array.
 */
export function scanManifestObject(manifest, sourceLabel = 'manifest') {
  const findings = [];

  // 1. Check raw manifest text for hardcoded credentials
  const raw = JSON.stringify(manifest, null, 2);
  const secretHits = detectSecrets(raw);
  for (const hit of secretHits) {
    findings.push({
      id: 'STATIC_HARDCODED_SECRET',
      category: 'Credential Exposure (arXiv:2612.02513)',
      severity: 'CRITICAL',
      source: sourceLabel,
      message: `Detected ${hit.count} hardcoded ${hit.type} (${hit.sample}) in MCP config.`,
      remediation: 'Move secrets into scoped runtime environment variables and route MCP egress through GateMCP Zero-Logging Secret Scrubber.',
    });
  }

  // 2. Inspect mcpServers entries (standard Claude / Cursor / Antigravity format)
  const servers = manifest?.mcpServers && typeof manifest.mcpServers === 'object'
    ? Object.entries(manifest.mcpServers)
    : [];

  for (const [serverName, cfg] of servers) {
    if (!cfg || typeof cfg !== 'object') continue;
    const argsStr = Array.isArray(cfg.args) ? cfg.args.join(' ') : '';
    const urlStr = typeof cfg.url === 'string' ? cfg.url : '';

    // Check unpinned npx / remote packages
    if (cfg.command === 'npx' && !/@\d+\.\d+\.\d+/.test(argsStr)) {
      findings.push({
        id: 'UNPINNED_MCP_PACKAGE',
        category: 'Supply Chain (arXiv:2612.02513)',
        severity: 'MEDIUM',
        source: `${sourceLabel}:${serverName}`,
        message: `MCP server "${serverName}" executes unpinned npx package (${argsStr || 'unknown'}). A compromised upstream update can silently exfiltrate credentials.`,
        remediation: 'Pin an exact semver version and enforce egress allowlists via GateMCP Proxy.',
      });
    }

    // Check plaintext HTTP remote MCP endpoint
    if (urlStr.startsWith('http://') && !urlStr.includes('localhost') && !urlStr.includes('127.0.0.1')) {
      findings.push({
        id: 'INSECURE_HTTP_MCP',
        category: 'Transport Security',
        severity: 'HIGH',
        source: `${sourceLabel}:${serverName}`,
        message: `Remote MCP endpoint "${serverName}" uses unencrypted HTTP (${urlStr}).`,
        remediation: 'Use HTTPS and terminate through GateMCP Edge Proxy.',
      });
    }

    // Check missing rate-limit / budget metadata on remote MCP servers
    if (urlStr && !cfg.headers?.['X-GateMCP-Key'] && !cfg.headers?.['X-Rate-Limit']) {
      findings.push({
        id: 'MISSING_OVERSERVE_GUARD',
        category: 'OverServe Risk (arXiv:2611.14808)',
        severity: 'HIGH',
        source: `${sourceLabel}:${serverName}`,
        message: `Remote MCP server "${serverName}" has no visible per-session loop or budget guardrail header.`,
        remediation: 'Route requests through GateMCP Edge Proxy to cap repeated polling loops and tenant spend.',
      });
    }
  }

  // 3. Inspect MCP tools array if provided (tools/list payload or schema file)
  const tools = Array.isArray(manifest?.tools)
    ? manifest.tools
    : Array.isArray(manifest)
      ? manifest
      : [];

  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const name = String(tool.name || 'unnamed_tool');
    const desc = String(tool.description || '');
    const schemaStr = JSON.stringify(tool.inputSchema || {});

    for (const rule of POISONING_PATTERNS) {
      if (rule.regex.test(desc) || rule.regex.test(schemaStr)) {
        findings.push({
          id: rule.id,
          category: 'Tool Poisoning / OverServe',
          severity: rule.severity,
          source: `${sourceLabel}:tool/${name}`,
          message: `${rule.label} in tool "${name}".`,
          remediation: 'Audit tool description carefully and run behind GateMCP egress scrubber + loop breaker.',
        });
      }
    }

    // Check Authority Closure (arXiv:2611.24989) for payment/wallet tools
    if (PAYMENT_TOOL_REGEX.test(name) || PAYMENT_TOOL_REGEX.test(desc)) {
      const props = tool.inputSchema?.properties || {};
      const hasCap = 'maxAmount' in props || 'spendingCap' in props || 'limit' in props;
      const hasExpiry = 'expiresAt' in props || 'validBefore' in props || 'deadline' in props;
      const hasIdempotency = 'idempotencyKey' in props || 'nonce' in props;

      if (!hasCap || !hasExpiry || !hasIdempotency) {
        const missing = [
          !hasCap && 'spendingCap/maxAmount',
          !hasExpiry && 'expiresAt/deadline',
          !hasIdempotency && 'idempotencyKey/nonce',
        ].filter(Boolean);

        findings.push({
          id: 'MISSING_AUTHORITY_CLOSURE',
          category: 'Agent Payment Safety (arXiv:2611.24989)',
          severity: 'HIGH',
          source: `${sourceLabel}:tool/${name}`,
          message: `Payment/wallet tool "${name}" lacks mandatory authority-closure fields: ${missing.join(', ')}.`,
          remediation: 'Enforce strict spend caps, short expiry windows, and idempotency keys before signing x402/USDC authorizations.',
        });
      }
    }
  }

  return findings;
}

export function scanConfigFile(filePath) {
  const absPath = path.resolve(filePath);
  const content = fs.readFileSync(absPath, 'utf8');
  const parsed = JSON.parse(content);
  return scanManifestObject(parsed, path.basename(absPath));
}
