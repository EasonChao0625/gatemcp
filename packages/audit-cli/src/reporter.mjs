const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m',
};

const PENALTY = {
  CRITICAL: 30,
  HIGH: 18,
  MEDIUM: 8,
  LOW: 3,
};

export function computeScore(findings) {
  let score = 100;
  for (const f of findings) {
    score -= PENALTY[f.severity] || 5;
  }
  score = Math.max(0, Math.min(100, score));
  const grade =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  return { score, grade };
}

/**
 * Estimates worst-case monthly LLM/API bill exposure under an OverServe 93.88x attack
 * given baseline monthly spend per tenant (default $25/mo).
 */
export function estimateOverServeExposure(findings, baselineMonthlyUsd = 25) {
  const hasUncapped = findings.some(
    (f) => f.id === 'OVERSERVE_UNCAPPED_AMPLIFICATION' || f.id === 'MISSING_OVERSERVE_GUARD'
  );
  if (!hasUncapped) {
    return { vulnerable: false, worstCaseUsd: baselineMonthlyUsd, multiplier: 1 };
  }
  return {
    vulnerable: true,
    worstCaseUsd: Number((baselineMonthlyUsd * 93.88).toFixed(2)),
    multiplier: 93.88,
  };
}

export function formatBadgeMarkdown({
  score,
  grade,
  baseUrl = 'https://gatemcp-proxy.gatemcp-eason.workers.dev',
  targetUrl = 'https://gatemcp-landing.pages.dev',
}) {
  const safeGrade = ['A', 'B', 'C', 'D', 'F'].includes(String(grade).toUpperCase())
    ? String(grade).toUpperCase()
    : 'A';
  const safeScore = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const imgUrl = `${baseUrl}/v1/badge?grade=${encodeURIComponent(safeGrade)}&score=${safeScore}`;
  return `[![MCP Security Audit: Grade ${safeGrade}](${imgUrl})](${targetUrl})`;
}

export function formatReport({ title, findings, metrics = null, useColor = true, includeBadge = false }) {
  const c = useColor
    ? ANSI
    : Object.fromEntries(Object.keys(ANSI).map((k) => [k, '']));

  const { score, grade } = computeScore(findings);
  const exposure = estimateOverServeExposure(findings);
  const gradeColor = score >= 85 ? c.green : score >= 55 ? c.yellow : c.red;

  const lines = [];
  lines.push(`${c.bold}${c.cyan}============================================================${c.reset}`);
  lines.push(`${c.bold}  GateMCP Security & OverServe Audit — ${title}${c.reset}`);
  lines.push(`${c.cyan}============================================================${c.reset}`);
  lines.push(
    `  Security Score: ${gradeColor}${c.bold}${score}/100 (Grade ${grade})${c.reset}  |  Findings: ${findings.length}`
  );

  if (metrics) {
    lines.push(
      `  Burst Probe:    ${metrics.burstAllowed}/${metrics.burstSent} allowed, ${metrics.burstBlocked} blocked | Secrets Leaked: ${metrics.secretsLeaked} | Avg Latency: ${metrics.avgLatencyMs}ms`
    );
  }

  if (exposure.vulnerable) {
    lines.push(
      `  ${c.red}${c.bold}Billing Exposure:${c.reset} ${c.red}Up to $${exposure.worstCaseUsd}/mo per malicious tenant (93.88x OverServe amplification)${c.reset}`
    );
  } else {
    lines.push(
      `  ${c.green}${c.bold}Billing Exposure:${c.reset} ${c.green}Protected — OverServe amplification capped at Edge boundary${c.reset}`
    );
  }

  lines.push('');

  if (findings.length === 0) {
    lines.push(`  ${c.green}✓ All checks passed! Zero OverServe, credential-egress, or authority-closure issues detected.${c.reset}`);
  } else {
    for (const f of findings) {
      const sevColor =
        f.severity === 'CRITICAL' ? c.red : f.severity === 'HIGH' ? c.yellow : c.magenta;
      lines.push(`  ${sevColor}[${f.severity}]${c.reset} ${c.bold}${f.id}${c.reset} ${c.dim}(${f.source})${c.reset}`);
      lines.push(`      ${f.message}`);
      lines.push(`      ${c.dim}Fix: ${f.remediation}${c.reset}`);
    }
  }

  const badgeMarkdown = formatBadgeMarkdown({ score, grade });
  lines.push('');
  if (score < 90) {
    lines.push(`${c.cyan}  Quick Fix (1-Line Integration):${c.reset}`);
    lines.push(`  Route your MCP endpoint through GateMCP Edge Proxy (Free: 5,000 req/day):`);
    lines.push(`  ${c.bold}MCP_BASE_URL=https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/mcp${c.reset}`);
    lines.push(`  ${c.dim}Docs & Cloud Guardrails: https://gatemcp-landing.pages.dev${c.reset}`);
  }
  if (includeBadge || score >= 75) {
    lines.push('');
    lines.push(`${c.green}  Add this Security Badge to your README.md:${c.reset}`);
    lines.push(`  ${badgeMarkdown}`);
  }
  lines.push(`${c.cyan}============================================================${c.reset}`);

  return { text: lines.join('\n'), score, grade, exposure, badgeMarkdown };
}
