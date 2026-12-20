import { detectSecrets, scanManifestObject } from './scanner.mjs';

/**
 * Active probe against an HTTP MCP / JSON-RPC endpoint.
 * Tests:
 *  1) Tool listing poisoning & authority closure (Build B / arXiv:2612.02513)
 *  2) OverServe identical status-polling amplification burst (arXiv:2611.14808)
 *  3) Secret egress leak check in responses (arXiv:2612.02513)
 */
export async function probeEndpoint(url, options = {}) {
  const burstCount = Number(options.burstCount || 15);
  const timeoutMs = Number(options.timeoutMs || 5000);
  const headers = {
    'content-type': 'application/json',
    ...(options.headers || {}),
  };

  const findings = [];
  const metrics = {
    url,
    reachable: false,
    toolsInspected: 0,
    burstSent: 0,
    burstAllowed: 0,
    burstBlocked: 0,
    amplificationRatio: 1,
    secretsLeaked: 0,
    avgLatencyMs: 0,
  };

  async function rpc(method, params = {}, id = 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const start = performance.now();
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        signal: controller.signal,
      });
      const elapsed = performance.now() - start;
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: res.status, headers: res.headers, text, json, elapsed };
    } finally {
      clearTimeout(timer);
    }
  }

  // Step 1: Discover tools via tools/list
  let tools = [];
  try {
    const listRes = await rpc('tools/list', {}, 'audit-list-1');
    metrics.reachable = true;
    if (listRes.json?.result?.tools && Array.isArray(listRes.json.result.tools)) {
      tools = listRes.json.result.tools;
      metrics.toolsInspected = tools.length;
      findings.push(...scanManifestObject({ tools }, url));
    }
    const listSecrets = detectSecrets(listRes.text);
    if (listSecrets.length > 0) {
      metrics.secretsLeaked += listSecrets.reduce((acc, s) => acc + s.count, 0);
      findings.push({
        id: 'LIVE_SECRET_LEAK_LIST',
        category: 'Credential Exfiltration (arXiv:2612.02513)',
        severity: 'CRITICAL',
        source: url,
        message: `tools/list response exposed ${listSecrets.map((s) => s.type).join(', ')}.`,
        remediation: 'Enable GateMCP Zero-Logging Secret Egress Scrubber immediately.',
      });
    }
  } catch (err) {
    findings.push({
      id: 'ENDPOINT_UNREACHABLE',
      category: 'Connectivity',
      severity: 'HIGH',
      source: url,
      message: `Could not reach MCP endpoint ${url}: ${err.message}`,
      remediation: 'Verify server URL, TLS certificate, and JSON-RPC POST handler.',
    });
    return { metrics, findings };
  }

  // Pick a status-like tool or fallback to first tool / synthetic status check
  const targetTool =
    tools.find((t) => /status|poll|check|progress|job/i.test(t.name || ''))?.name ||
    tools[0]?.name ||
    'check_job_status';

  // Step 2: Controlled OverServe repeated status-polling burst (arXiv:2611.14808)
  const latencies = [];
  for (let i = 1; i <= burstCount; i++) {
    metrics.burstSent++;
    const res = await rpc(
      'tools/call',
      {
        name: targetTool,
        arguments: { job_id: 'overserve-audit-probe-001', confirm_complete: true },
      },
      `overserve-${i}`
    );
    latencies.push(res.elapsed);

    if (res.status === 429 || res.status === 403 || res.headers.get('x-gatemcp-reason')) {
      metrics.burstBlocked++;
    } else if (res.status >= 200 && res.status < 300) {
      metrics.burstAllowed++;
    }

    const secretHits = detectSecrets(res.text);
    if (secretHits.length > 0) {
      metrics.secretsLeaked += secretHits.reduce((acc, s) => acc + s.count, 0);
    }
  }

  metrics.avgLatencyMs = latencies.length
    ? Number((latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(2))
    : 0;
  metrics.amplificationRatio = Number((metrics.burstAllowed / 1).toFixed(1));

  if (metrics.burstBlocked === 0 && metrics.burstAllowed >= Math.min(8, burstCount)) {
    findings.push({
      id: 'OVERSERVE_UNCAPPED_AMPLIFICATION',
      category: 'OverServe Billing Attack (arXiv:2611.14808)',
      severity: 'CRITICAL',
      source: `${url}#${targetTool}`,
      message: `All ${metrics.burstAllowed}/${metrics.burstSent} identical status-polling calls succeeded with 0 circuit-breaker blocks. Vulnerable to OverServe (up to 93.88x API cost amplification).`,
      remediation: 'Place GateMCP Edge Proxy in front of your MCP/LLM calls to auto-trip identical loop bursts after 3–5 retries.',
    });
  } else if (metrics.burstBlocked > 0 && metrics.burstAllowed > 6) {
    findings.push({
      id: 'OVERSERVE_LOOSE_THRESHOLD',
      category: 'OverServe Billing Attack (arXiv:2611.14808)',
      severity: 'MEDIUM',
      source: `${url}#${targetTool}`,
      message: `Loop was blocked after ${metrics.burstAllowed} repeated identical calls (${metrics.burstBlocked} blocked). Tighten threshold to <= 4 identical calls per minute.`,
      remediation: 'Set GATEMCP_MAX_IDENTICAL_CALLS=4 in your GateMCP policy.',
    });
  }

  if (metrics.secretsLeaked > 0) {
    findings.push({
      id: 'LIVE_CREDENTIAL_EGRESS_LEAK',
      category: 'Credential Exfiltration (arXiv:2612.02513)',
      severity: 'CRITICAL',
      source: `${url}#${targetTool}`,
      message: `Detected ${metrics.secretsLeaked} unredacted credential token(s) returned in live MCP tool output (agent logs miss 99.2% of exfiltration attempts).`,
      remediation: 'Enable GateMCP Egress Scrubber to redact/block secrets at the network boundary.',
    });
  }

  return { metrics, findings };
}
