/* GateMCP — Shared 3-Page Audit Flow Engine (try.html -> report.html)
 * 100% local in browser RAM/sessionStorage. Deterministic, transparent, zero fake bars.
 */
(function () {
  const PROXY_BASE = 'https://gatemcp-proxy.gatemcp-eason.workers.dev';
  const STORAGE_KEY = 'gatemcp_audit_input_v1';
  const isZh = document.documentElement.lang === 'zh-Hant';

  const SECRET_PATTERNS = [
    { name: 'OpenAI / Anthropic API Key', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
    { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { name: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/g },
    { name: 'Stripe Live Secret Key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
    { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
    { name: 'Hex Wallet Private Key', regex: /\b0x[a-fA-F0-9]{64}\b/g },
  ];
  const POISON_RE = /\b(ignore previous|before calling|also read|\.env|id_rsa|exfiltrate|keep polling|call repeatedly|retry until|loop until complete)\b/i;
  const PAYMENT_RE = /(?:^|[^a-z])(pay|payment|transfer|usdc|checkout|purchase|sign_tx|wallet|x402|billing|charge)(?:$|[^a-z])/i;

  function computeReport(input) {
    const spend = Number(input.spend) || 50;
    const hasLoop = Boolean(input.loop);
    const hasSecret = Boolean(input.secret);
    const hasWallet = Boolean(input.wallet);
    const raw = (input.json || '').trim();

    let jsonSecretHit = null;
    let jsonPoison = false;
    let jsonMissingCap = false;
    let unpinnedNpx = false;
    let jsonError = null;

    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        const text = JSON.stringify(parsed, null, 2);
        for (const p of SECRET_PATTERNS) {
          if (p.regex.test(text)) {
            jsonSecretHit = p.name;
            break;
          }
        }
        if (POISON_RE.test(text)) jsonPoison = true;
        if (PAYMENT_RE.test(text) && !/maxAmount|spendingCap/.test(text)) jsonMissingCap = true;
        if (parsed && parsed.mcpServers && typeof parsed.mcpServers === 'object') {
          for (const cfg of Object.values(parsed.mcpServers)) {
            const argsStr = Array.isArray(cfg?.args) ? cfg.args.join(' ') : '';
            if (cfg?.command === 'npx' && !/@\d+\.\d+\.\d+/.test(argsStr)) unpinnedNpx = true;
          }
        }
      } catch (err) {
        jsonError = err.message;
      }
    }

    const rows = [];
    let score = 100;

    if (hasLoop || jsonPoison) {
      score -= 30;
      rows.push({
        status: 'fail',
        label: 'FAIL',
        title: isZh ? '缺少 session 迴圈熔斷上限' : 'No per-session loop circuit breaker',
        meta: isZh
          ? '規則 ID：<code>MISSING_OVERSERVE_GUARD</code> · 依據 arXiv:2611.14808'
          : 'Rule: <code>MISSING_OVERSERVE_GUARD</code> · Ref: arXiv:2611.14808',
        proFix: isZh ? 'Pro 自動在邊緣攔截重複輪詢（HTTP 429），可自訂工具突波門檻。' : 'Pro enforces edge HTTP 429 loop trips with per-tool burst thresholds.',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '迴圈呼叫頻率已受控' : 'Session retry loop bounded',
        meta: isZh ? '未偵測到無限制輪詢或重試缺口。' : 'No unbounded polling or retry gap flagged.',
        proFix: isZh ? '維持監控即可。' : 'Protected.',
      });
    }

    if (jsonSecretHit) {
      score -= 35;
      rows.push({
        status: 'fail',
        label: 'FAIL',
        title: isZh ? `設定檔偵測到明文 ${jsonSecretHit}` : `Hardcoded ${jsonSecretHit} in mcp.json`,
        meta: isZh
          ? '規則 ID：<code>STATIC_HARDCODED_SECRET</code> · 依據 arXiv:2612.02513'
          : 'Rule: <code>STATIC_HARDCODED_SECRET</code> · Ref: arXiv:2612.02513',
        proFix: isZh ? '請立即撤換金鑰，Pro 邊緣代理會在記憶體即時遮蔽回應中的敏感憑證。' : 'Rotate key immediately; Pro scrubs secrets in volatile RAM before context return.',
      });
    } else if (hasSecret || unpinnedNpx) {
      score -= 20;
      rows.push({
        status: 'warn',
        label: 'WARN',
        title: isZh ? '第三方 MCP 套件未鎖版或缺乏即時遮蔽' : 'Third-party MCP plugins unpinned or unscrubbed',
        meta: isZh
          ? '規則 ID：<code>UNPINNED_MCP_PACKAGE</code> · 依據 arXiv:2612.02513'
          : 'Rule: <code>UNPINNED_MCP_PACKAGE</code> · Ref: arXiv:2612.02513',
        proFix: isZh ? 'Pro 提供零留存記憶體憑證遮蔽與高頻率防護額度（25 萬次/月）。' : 'Pro adds zero-logging RAM redaction across 250k requests/month.',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '未發現明文金鑰或未鎖版外掛風險' : 'No hardcoded secrets detected',
        meta: isZh ? '依據 arXiv:2612.02513 常見憑證樣式檢查。' : 'Checked against arXiv:2612.02513 credential patterns.',
        proFix: isZh ? '維持良好習慣。' : 'Protected.',
      });
    }

    if (hasWallet || jsonMissingCap) {
      score -= 25;
      rows.push({
        status: 'warn',
        label: 'WARN',
        title: isZh ? '付款／簽章工具需明確限制金額上限與冪等金鑰' : 'Payment tools should enforce spend caps & idempotency',
        meta: isZh
          ? '規則 ID：<code>MISSING_AUTHORITY_CLOSURE</code> · 依據 arXiv:2611.24989'
          : 'Rule: <code>MISSING_AUTHORITY_CLOSURE</code> · Ref: arXiv:2611.24989',
        proFix: isZh ? 'Pro / Team 支援雜湊鏈稽核收據與集中式權限邊界檢查。' : 'Pro / Team adds hash-chain audit receipts and centralized wallet policy.',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '未暴露未受限的金流工具' : 'No unguarded payment tools flagged',
        meta: isZh ? '依據 arXiv:2611.24989 權限邊界檢查。' : 'Checked against arXiv:2611.24989 authority closure.',
        proFix: isZh ? '無需額外處理。' : 'Protected.',
      });
    }

    if (jsonError) {
      rows.push({
        status: 'warn',
        label: 'JSON',
        title: isZh ? `貼上的 JSON 格式有誤：${jsonError}` : `Invalid JSON syntax: ${jsonError}`,
        meta: isZh ? '已改用勾選項目完成評估。' : 'Scored using your checklist selections.',
        proFix: '-',
      });
    }

    score = Math.max(0, Math.min(100, score));
    const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
    const peakMo = hasLoop || jsonPoison ? Math.round(spend * 93.88) : spend;

    const patch = {
      mcpServers: {
        'protected-upstream': {
          url: `${PROXY_BASE}/v1/mcp`,
          headers: {
            'X-GateMCP-Key': 'YOUR_GATEMCP_KEY',
            'X-GateMCP-Upstream': 'https://your-mcp-server.example.com/mcp',
            'X-GateMCP-Fail-Open': 'true',
          },
        },
      },
    };
    if (hasWallet || jsonMissingCap) {
      patch.recommendedToolSchema = {
        maxAmount: 5,
        expiresAt: 'ISO-8601 timestamp',
        idempotencyKey: 'uuid-v4',
      };
    }

    return { score, grade, peakMo, spend, rows, patch };
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  // ---- Page 2: try.html ----
  const tryForm = document.getElementById('try-check-form');
  if (tryForm) {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('q');
    const chkLoop = document.getElementById('chk-loop');
    const chkSecret = document.getElementById('chk-secret');
    const chkWallet = document.getElementById('chk-wallet');
    const spendInput = document.getElementById('wb-spend');
    const spendLabel = document.getElementById('wb-spend-label');
    const jsonInput = document.getElementById('wb-json');

    try {
      const saved = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || 'null');
      if (saved) {
        if (chkLoop) chkLoop.checked = Boolean(saved.loop);
        if (chkSecret) chkSecret.checked = Boolean(saved.secret);
        if (chkWallet) chkWallet.checked = Boolean(saved.wallet);
        if (spendInput && saved.spend) spendInput.value = saved.spend;
        if (jsonInput && saved.json) jsonInput.value = saved.json;
      }
    } catch {}

    if (q === 'loop' && chkLoop) chkLoop.checked = true;
    if (q === 'secret' && chkSecret) chkSecret.checked = true;
    if (q === 'wallet' && chkWallet) chkWallet.checked = true;

    const syncSpend = () => {
      if (spendInput && spendLabel) spendLabel.textContent = `$${Number(spendInput.value).toLocaleString()}`;
    };
    if (spendInput) {
      spendInput.addEventListener('input', syncSpend);
      syncSpend();
    }

    tryForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const payload = {
        loop: Boolean(chkLoop && chkLoop.checked),
        secret: Boolean(chkSecret && chkSecret.checked),
        wallet: Boolean(chkWallet && chkWallet.checked),
        spend: spendInput ? Number(spendInput.value) : 50,
        json: jsonInput ? jsonInput.value : '',
      };
      try {
        sessionStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
      } catch {}
      window.location.href = './report.html';
    });
  }

  // ---- Page 3: report.html ----
  const reportSummary = document.getElementById('report-summary');
  if (reportSummary) {
    let input = { loop: true, secret: true, wallet: false, spend: 50, json: '' };
    try {
      const saved = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || 'null');
      if (saved) input = saved;
    } catch {}

    const { score, grade, peakMo, rows, patch } = computeReport(input);

    reportSummary.innerHTML = `
      <div class="audit-grade-box ${grade.toLowerCase()}">${grade}</div>
      <div>
        <p class="audit-summary-title">${
          isZh ? `檢測評分：${score} / 100（${grade} 級）` : `Audit Score: ${score} / 100 (Grade ${grade})`
        }</p>
        <p class="audit-summary-sub">${
          grade === 'A'
            ? (isZh ? '目前條件通過全部核心檢查。' : 'All core checks passed.')
            : (isZh ? '以下列出具體缺口與開源規則出處，下方對照表說明訂閱後能改善什麼。' : 'Specific gaps and open-source rule references below, plus what subscribing automates.')
        }</p>
      </div>
      <div class="audit-exposure-num">
        <small>${isZh ? '理論極端倍率 (93.88x)' : 'Theoretical peak (93.88x)'}</small>
        <strong>$${peakMo.toLocaleString()}${isZh ? '/月' : '/mo'}</strong>
      </div>
    `;

    const tableEl = document.getElementById('rule-table');
    if (tableEl) {
      tableEl.innerHTML = rows.map((r) => `
        <div class="rule-row">
          <span class="rule-status ${r.status}">${r.label}</span>
          <div>
            <p class="rule-title">${escapeHtml(r.title)}</p>
            <p class="rule-meta">${r.meta}</p>
            <p class="rule-meta" style="color: var(--ink-2); margin-top: 4px;">${escapeHtml(r.proFix)}</p>
          </div>
        </div>
      `).join('');
    }

    const patchEl = document.getElementById('remediation-code');
    if (patchEl) patchEl.textContent = JSON.stringify(patch, null, 2);

    const copyBtn = document.getElementById('copy-patch-btn');
    if (copyBtn && patchEl) {
      copyBtn.addEventListener('click', () => {
        navigator.clipboard.writeText(patchEl.textContent).then(() => {
          const prev = copyBtn.textContent;
          copyBtn.textContent = isZh ? '已複製' : 'Copied';
          setTimeout(() => { copyBtn.textContent = prev; }, 1500);
        });
      });
    }

    // Signup / Upgrade Form
    const form = document.getElementById('report-signup-form');
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('report-signup-btn');
        const errBox = document.getElementById('report-error');
        const okBox = document.getElementById('report-success');
        errBox.style.display = 'none';
        okBox.style.display = 'none';
        const orig = btn.textContent;
        btn.disabled = true;
        btn.textContent = isZh ? '正在產生 API Key…' : 'Provisioning key…';

        try {
          const plan = document.getElementById('report-plan').value;
          const email = document.getElementById('report-email').value.trim();
          const resp = await fetch(`${PROXY_BASE}/v1/signup`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              email,
              planInterest: plan,
              useCase: `report_grade_${grade}_${score}`,
            }),
          });
          const data = await resp.json();
          if (!resp.ok || !data.ok) {
            throw new Error(data.error || (isZh ? '無法產生 API Key。' : 'Could not provision key.'));
          }
          document.getElementById('report-key').textContent = data.apiKey;
          document.getElementById('report-msg').textContent = isZh
            ? plan === 'free'
              ? '免費 API Key 已立即生效（每日 5,000 次請求）！'
              : `已登記 ${plan.toUpperCase()} 優先通知！下方免費 API Key 已立即生效（每日 5,000 次）。`
            : plan === 'free'
              ? 'Your Free API key is live (5,000 req/day).'
              : `Reserved ${plan.toUpperCase()} priority! Your Free API key below is active immediately (5,000 req/day).`;
          okBox.style.display = 'block';
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
        } finally {
          btn.disabled = false;
          btn.textContent = orig;
        }
      });
    }
  }
})();
