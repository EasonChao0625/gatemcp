# GateMCP（繁體中文說明）

[English](./README.md) | **繁體中文**

**一行程式碼，防堵 93 倍 OverServe 帳單攻擊與靜默的 MCP 金鑰外洩。**

[![CI](https://github.com/EasonChao0625/gatemcp/actions/workflows/ci.yml/badge.svg)](https://github.com/EasonChao0625/gatemcp/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/gatemcp-audit)](https://www.npmjs.com/package/gatemcp-audit)
[![Glama MCP](https://glama.ai/mcp/servers/EasonChao0625/gatemcp/badge)](https://glama.ai/mcp/servers/EasonChao0625/gatemcp)
[![MCP Security Audit: Grade A](https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/badge?grade=A&score=100)](https://gatemcp-landing.pages.dev/zh-TW/)
[![Zero Dependencies](https://img.shields.io/badge/CLI-zero--dependencies-blue)](#快速開始)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

- **官方網站（繁體中文）與免費領取 API Key（每日 5,000 次）**：https://gatemcp-landing.pages.dev/zh-TW/
- **官方網站（英文版）**：https://gatemcp-landing.pages.dev
- **Glama MCP 官方目錄頁面**：https://glama.ai/mcp/servers/EasonChao0625/gatemcp
- **Edge Proxy 健康檢查**：https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/health
- **npm 套件頁面**：https://www.npmjs.com/package/gatemcp-audit
- **問題回報 / 技術支援**：[前往 GitHub Issues](https://github.com/EasonChao0625/gatemcp/issues)

---

## 3 秒親眼看效果（`npx gatemcp-audit --demo`）

零第三方依賴，執行後會在本機暫時啟動兩台模擬 MCP 伺服器（未受保護 vs. 已套用 GateMCP 防護），立即實測 OverServe 輪詢攻擊與敏感金鑰外洩：

```text
============================================================
  GateMCP Security & OverServe Audit — BEFORE (Unprotected MCP Server)
============================================================
  Security Score: 0/100 (Grade F)  |  Findings: 5
  Burst Probe:    15/15 allowed, 0 blocked | Secrets Leaked: 15 | Avg Latency: 2.11ms
  Billing Exposure: Up to $2347/mo per malicious tenant (93.88x OverServe amplification)

  [CRITICAL] BUILD_B_HIDDEN_INSTRUCTIONS — 工具描述暗藏惡意指令
  [HIGH]     OVERSERVE_POLL_LOOP — 無上限狀態輪詢引導
  [HIGH]     MISSING_AUTHORITY_CLOSURE — 付款工具缺少上限、到期日與防重送金鑰
  [CRITICAL] OVERSERVE_UNCAPPED_AMPLIFICATION — 15/15 重複輪詢全部放行（0 阻斷）
  [CRITICAL] LIVE_CREDENTIAL_EGRESS_LEAK — 回應外洩 15 組明文金鑰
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

## 基於 2026 年底最新資安與 Agent 論文實作

- **OverServe 防禦（[arXiv:2611.14808](https://arxiv.org/abs/2611.14808)）**：對工具名稱與正規化參數計算指紋（忽略會輪替變動的 JSON-RPC ID），阻斷可將 SaaS 帳單放大高達 **93.88 倍** 的惡意輪詢迴圈。
- **零日誌邊緣金鑰抹除器（[arXiv:2612.02513](https://arxiv.org/abs/2612.02513)）**：研究顯示 Agent 日誌漏報了 **99.2%（119/120）** 的憑證外洩事件。GateMCP 僅在 Cloudflare Workers 邊緣記憶體（RAM）即時檢查進出封包、遮蔽外洩金鑰，並簽發防竄改 SHA-256 雜湊稽核收據，絕不儲存原始 Prompt。
- **付款權限閉環閘門（[arXiv:2611.24989](https://arxiv.org/abs/2611.24989)）**：在請求送達上游前，直接攔截缺少消費上限、到期時間或防重送金鑰（Idempotency Key）的付款／錢包工具呼叫。
- **原生 x402 按次微支付稽核端點（[arXiv:2611.28610](https://arxiv.org/abs/2611.28610)）**：固定單價 `$0.015` Base 主網 USDC（`/v1/audit/x402`），內建 5 分鐘防重複扣款保證。

## 快速開始

```bash
# 1. 立即在本機執行防護前後對比模擬
npx gatemcp-audit --demo

# 2. 靜態稽核你的 Claude Desktop / Cursor / MCP 設定檔
npx gatemcp-audit --config ./mcp.json

# 3. 主動檢測你自己的 HTTP MCP 端點
npx gatemcp-audit --url https://your-mcp-server.example.com/mcp
```

### 一行接入雲端邊緣代理（前往 [繁體中文官網](https://gatemcp-landing.pages.dev/zh-TW/) 1 秒免費領取 API Key）

```bash
curl -X POST https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/mcp \
  -H "Content-Type: application/json" \
  -H "X-GateMCP-Key: gmcp_free_your_key" \
  -H "X-GateMCP-Upstream: https://your-mcp-server.example.com/mcp" \
  -H "X-GateMCP-Fail-Open: true" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## 專案結構

- `packages/audit-cli` — 零依賴 npm CLI 檢測工具（`gatemcp-audit`）
- `packages/edge-proxy` — Cloudflare Workers 邊緣防護代理（`<2ms` CPU、零頻寬費、支援 KV 持久化）
- `apps/landing` — 英文官網與 `zh-TW/` 全繁體中文官網（含互動式 93.88 倍風險計算器與 24 小時自動發 Key 表單）
- `SKILL.md` — 供自主 AI Agent 探索使用的 x402 技能規格書

## 本機測試

```bash
npm test
npm run demo
```
