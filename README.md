# GateMCP

**English** | [繁體中文](./README.zh-TW.md)

**Stop 93x OverServe Billing Attacks & Silent MCP Credential Leaks in 1 Line.**

[![CI](https://github.com/EasonChao0625/gatemcp/actions/workflows/ci.yml/badge.svg)](https://github.com/EasonChao0625/gatemcp/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/gatemcp-audit)](https://www.npmjs.com/package/gatemcp-audit)
[![Glama MCP](https://glama.ai/mcp/servers/EasonChao0625/gatemcp/badge)](https://glama.ai/mcp/servers/EasonChao0625/gatemcp)
[![MCP Security Audit: Grade A](https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/badge?grade=A&score=100)](https://gatemcp-landing.pages.dev)
[![Zero Dependencies](https://img.shields.io/badge/CLI-zero--dependencies-blue)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

- **Live Website & Instant Free API Key (5,000 req/day)**: https://gatemcp-landing.pages.dev
- **Glama MCP Listing**: https://glama.ai/mcp/servers/EasonChao0625/gatemcp
- **Live Edge Proxy Health**: https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/health
- **npm Package**: https://www.npmjs.com/package/gatemcp-audit
- **Questions / Bug Reports**: [Open a GitHub Issue](https://github.com/EasonChao0625/gatemcp/issues)

---

## See It in 3 Seconds (`npx gatemcp-audit --demo`)

Spins up two local mock MCP servers (unprotected vs. GateMCP-protected) and runs a controlled OverServe polling burst + Build B tool-poisoning & secret-leak check with **zero external dependencies**:

```text
============================================================
  GateMCP Security & OverServe Audit — BEFORE (Unprotected MCP Server)
============================================================
  Security Score: 0/100 (Grade F)  |  Findings: 5
  Burst Probe:    15/15 allowed, 0 blocked | Secrets Leaked: 15 | Avg Latency: 2.11ms
  Billing Exposure: Up to $2347/mo per malicious tenant (93.88x OverServe amplification)

  [CRITICAL] BUILD_B_HIDDEN_INSTRUCTIONS — Covert instruction inside tool description
  [HIGH]     OVERSERVE_POLL_LOOP — Unbounded completion-polling guidance
  [HIGH]     MISSING_AUTHORITY_CLOSURE — Payment tool lacks maxAmount, expiresAt, idempotencyKey
  [CRITICAL] OVERSERVE_UNCAPPED_AMPLIFICATION — 15/15 identical calls allowed (0 blocks)
  [CRITICAL] LIVE_CREDENTIAL_EGRESS_LEAK — 15 unredacted secret tokens leaked in output
============================================================

============================================================
  GateMCP Security & OverServe Audit — AFTER (Protected by GateMCP Edge Proxy)
============================================================
  Security Score: 100/100 (Grade A)  |  Findings: 0
  Burst Probe:    3/15 allowed, 12 blocked | Secrets Leaked: 0 | Avg Latency: 1.27ms
  Billing Exposure: Protected — OverServe amplification capped at Edge boundary

  ✓ All checks passed! Zero OverServe, credential-egress, or authority-closure issues detected.
============================================================
```

---

## Built Directly on Late-2026 Agent Security Research

- **OverServe Defense ([arXiv:2611.14808](https://arxiv.org/abs/2611.14808))**: Blocks tool-prompt co-designed polling loops across rotating JSON-RPC IDs that amplify SaaS agent API bills up to **93.88x** while bypassing standard MCP scanners.
- **Zero-Logging Egress Scrubber ([arXiv:2612.02513](https://arxiv.org/abs/2612.02513))**: Agent logs missed **99.2% (119/120)** of malicious MCP credential exfiltration executions. GateMCP inspects payloads strictly in Cloudflare Workers edge RAM, redacts leaked API/AWS/wallet keys, and emits tamper-evident SHA-256 hash-chain receipts—never storing raw prompts.
- **Authority Closure Gate ([arXiv:2611.24989](https://arxiv.org/abs/2611.24989))**: Rejects outbound payment/x402 tool calls missing hard spending caps, expiry windows, or idempotency keys before touching upstream.
- **Native x402 Pay-Per-Call Endpoint ([arXiv:2611.28610](https://arxiv.org/abs/2611.28610))**: Fixed `$0.015` Base USDC security audit API (`/v1/audit/x402`) with 5-minute idempotency deduplication so AI agents are never double-charged.

## Quick Start

```bash
# 1. Run instant side-by-side local simulation
npx gatemcp-audit --demo

# 2. Audit your Claude Desktop / Cursor / MCP JSON config
npx gatemcp-audit --config ./mcp.json

# 3. Probe your own HTTP MCP server
npx gatemcp-audit --url https://your-mcp-server.example.com/mcp
```

### 1-Line Cloud Edge Proxy (Instant Free Key at [gatemcp-landing.pages.dev](https://gatemcp-landing.pages.dev))

```bash
curl -X POST https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/mcp \
  -H "Content-Type: application/json" \
  -H "X-GateMCP-Key: gmcp_free_your_key" \
  -H "X-GateMCP-Upstream: https://your-mcp-server.example.com/mcp" \
  -H "X-GateMCP-Fail-Open: true" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Monorepo Layout

- `packages/audit-cli` — Zero-dependency npm CLI (`gatemcp-audit`)
- `packages/edge-proxy` — Cloudflare Workers Edge Proxy (`<2ms` CPU per call, zero egress fees, KV-backed)
- `apps/landing` — Static Cloudflare Pages site + interactive 93.88x billing calculator + 24/7 instant key provisioning
- `SKILL.md` — Agent-discoverable x402 skill descriptor

## Local Testing

```bash
npm test
npm run demo
```
