# GateMCP 零廣告冷啟動發文彈藥包（Step 4 複製貼上專用）

> **最佳發文時段（台灣時間）**：週二至週四 **晚上 21:00 – 23:00**（對應美東早上 08:00 – 10:00，Hacker News 與 Reddit 流量高峰）。

---

## 1. Hacker News (`Show HN`)
- **Title**: `Show HN: GateMCP – Open-source CLI & Edge Proxy to stop 93x OverServe MCP billing loops`
- **URL**: `https://github.com/EasonChao0625/gatemcp`
- **First Comment (發文後立刻補上第一則留言)**:
```text
Hi HN,

Two recent papers caught my attention this month:
1. OverServe (arXiv:2611.14808) showed that co-designed MCP status tools and completion prompts can amplify a SaaS agent's API bill by up to 93.88x while passing task checks and triggering zero alerts in existing MCP scanners.
2. Forensic Visibility of Malicious MCP Servers (arXiv:2612.02513) showed agent logs missed 119 out of 120 network credential exfiltration executions.

I built GateMCP to make it trivial to test and mitigate both:
- `npx gatemcp-audit --demo` spins up two local mock MCP servers (vulnerable vs. protected) so you can see the OverServe loop burst & secret redaction in 3 seconds, zero dependencies.
- `packages/edge-proxy` is a lightweight Cloudflare Worker (<2ms CPU, zero prompt logging) that fingerprints repeated polling loops across changing JSON-RPC IDs, scrubs leaked API/wallet keys in RAM, enforces payment authority-closure bounds (arXiv:2611.24989), and emits SHA-256 hash-chain receipts.

Live demo & interactive 93.88x billing calculator: https://gatemcp-landing.pages.dev
npm package: https://www.npmjs.com/package/gatemcp-audit
The CLI and core proxy are MIT open-source. Would love brutal feedback from anyone running MCP servers in production—especially around false-positive thresholds for legitimate long-running polling tools.
```

---

## 2. Reddit (`r/MCP`, `r/SaaS`, `r/ClaudeAI`)
- **Title**: `I built a zero-dependency CLI to test if your MCP setup is vulnerable to the 93x OverServe billing attack (arXiv:2611.14808)`
- **Body**:
```text
If you're shipping a subscription SaaS with AI agents + MCP servers, two Nov/Dec 2026 papers are worth a quick look:
- **OverServe (arXiv:2611.14808)**: a single tenant can trigger up to **93.88x API request amplification** via status-polling loops without tripping current scanners.
- **MCP Forensics (arXiv:2612.02513)**: agent-level logs missed **99.2% (119/120)** of credential theft executions from compromised MCP servers.

I put together an open-source, zero-dependency CLI so you can audit your `mcp.json` or live endpoint locally in 30 seconds:

    npx gatemcp-audit --demo
    npx gatemcp-audit --config ./mcp.json

Repo (MIT): https://github.com/EasonChao0625/gatemcp

It checks for:
1. Uncapped identical tool-call polling loops (OverServe vector)
2. Covert prompt instructions hidden in tool descriptions (Build B poisoning) & exposed API keys
3. Unbounded wallet/x402 payment tools missing spending caps or idempotency keys

Happy to share the edge circuit-breaker architecture too—curious how everyone here is capping per-tenant agent spend right now?
```

---

## 3. X (Twitter) 技術短串文
```text
1/ A new paper (OverServe, arXiv:2611.14808) showed a single user on an AI SaaS can amplify your agent's API bill by 93.88x with ZERO scanner alerts.

Another paper (arXiv:2612.02513) showed agent logs miss 99.2% of MCP credential theft.

So I built an open-source 3-second audit CLI:

npx gatemcp-audit --demo

2/ What it catches immediately:
• Uncapped polling loops across changing JSON-RPC IDs
• Covert tool-description poisoning + leaked OpenAI/AWS/wallet keys
• Payment tools missing spending caps & idempotency keys

3/ Plus a drop-in Cloudflare Edge Proxy (<2ms CPU, zero prompt logging) so one runaway agent can't nuke your monthly bill.

MIT open-source repo: https://github.com/EasonChao0625/gatemcp
```
