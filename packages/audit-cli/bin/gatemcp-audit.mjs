#!/usr/bin/env node
import {
  scanConfigFile,
  probeEndpoint,
  startDemoServers,
  formatBadgeMarkdown,
  formatReport,
  computeScore,
} from '../src/index.mjs';

function parseArgs(argv) {
  const args = {
    demo: false,
    json: false,
    badge: false,
    help: false,
    config: null,
    url: null,
    burst: 15,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--demo') args.demo = true;
    else if (a === '--json') args.json = true;
    else if (a === '--badge') args.badge = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--config' || a === '-c') args.config = argv[++i];
    else if (a === '--url' || a === '-u') args.url = argv[++i];
    else if (a === '--burst' || a === '-b') args.burst = Number(argv[++i] || 15);
  }
  return args;
}

function printHelp() {
  console.log(`
GateMCP Audit CLI (v0.2.0) — OverServe & MCP Security Audit
Audit MCP servers against OverServe (arXiv:2611.14808), covert credential exfiltration (arXiv:2612.02513), and missing authority closure (arXiv:2611.24989).

Usage:
  npx gatemcp-audit --demo                      Run side-by-side Vulnerable vs. GateMCP Protected simulation
  npx gatemcp-audit --config ./mcp.json         Static audit of Claude/Cursor/MCP JSON config
  npx gatemcp-audit --url https://your/mcp      Active OverServe burst & egress audit on a live MCP endpoint

Options:
  --burst <n>   Number of identical status-poll calls to probe (default: 15)
  --badge       Print a copy-paste README.md security badge snippet
  --json        Output machine-readable JSON report
  -h, --help    Show this help message
`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || (!args.demo && !args.config && !args.url)) {
    printHelp();
    process.exit(0);
  }

  if (args.demo) {
    const demo = await startDemoServers();
    try {
      const before = await probeEndpoint(demo.vulnerableUrl, { burstCount: args.burst });
      const after = await probeEndpoint(demo.protectedUrl, { burstCount: args.burst });

      if (args.json) {
        console.log(
          JSON.stringify(
            {
              mode: 'demo',
              before: { ...before, ...computeScore(before.findings) },
              after: { ...after, ...computeScore(after.findings) },
            },
            null,
            2
          )
        );
        return;
      }

      console.log(
        formatReport({
          title: 'BEFORE (Unprotected MCP Server)',
          findings: before.findings,
          metrics: before.metrics,
        }).text
      );
      console.log('');
      console.log(
        formatReport({
          title: 'AFTER (Protected by GateMCP Edge Proxy)',
          findings: after.findings,
          metrics: after.metrics,
        }).text
      );
    } finally {
      await demo.close();
    }
    return;
  }

  const allFindings = [];
  let liveMetrics = null;

  if (args.config) {
    allFindings.push(...scanConfigFile(args.config));
  }
  if (args.url) {
    const res = await probeEndpoint(args.url, { burstCount: args.burst });
    liveMetrics = res.metrics;
    allFindings.push(...res.findings);
  }

  if (args.json) {
    const scoreInfo = computeScore(allFindings);
    console.log(
      JSON.stringify(
        {
          ...scoreInfo,
          badgeMarkdown: formatBadgeMarkdown(scoreInfo),
          metrics: liveMetrics,
          findings: allFindings,
        },
        null,
        2
      )
    );
  } else {
    const report = formatReport({
      title: args.url || args.config,
      findings: allFindings,
      metrics: liveMetrics,
      includeBadge: args.badge,
    });
    console.log(report.text);
    if (report.score < 70) {
      process.exitCode = 2;
    }
  }
}

main().catch((err) => {
  console.error('gatemcp-audit error:', err.message);
  process.exit(1);
});
