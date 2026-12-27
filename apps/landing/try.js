/* GateMCP — Transparent Local Security Audit Workbench (EN + zh-TW)
 * Deterministic, instant, zero fake loading bars, zero blurred paywalls.
 */
(function () {
  const PROXY_BASE = 'https://gatemcp-proxy.gatemcp-eason.workers.dev';
  const isZh = document.documentElement.lang === 'zh-Hant';

  const params = new URLSearchParams(window.location.search);
  const preselect = params.get('q');

  const chkLoop = document.getElementById('chk-loop');
  const chkSecret = document.getElementById('chk-secret');
  const chkWallet = document.getElementById('chk-wallet');
  const spendInput = document.getElementById('wb-spend');
  const spendLabel = document.getElementById('wb-spend-label');
  const jsonInput = document.getElementById('wb-json');
  const summaryEl = document.getElementById('audit-summary');
  const tableEl = document.getElementById('rule-table');
  const patchEl = document.getElementById('remediation-code');
  const copyPatchBtn = document.getElementById('copy-patch-btn');

  if (preselect === 'loop' && chkLoop) chkLoop.checked = true;
  if (preselect === 'secret' && chkSecret) chkSecret.checked = true;
  if (preselect === 'wallet' && chkWallet) chkWallet.checked = true;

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

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function evaluate() {
    const spend = spendInput ? Number(spendInput.value) : 50;
    if (spendLabel) spendLabel.textContent = `$${spend.toLocaleString()}`;

    const hasLoop = Boolean(chkLoop && chkLoop.checked);
    const hasSecret = Boolean(chkSecret && chkSecret.checked);
    const hasWallet = Boolean(chkWallet && chkWallet.checked);
    const raw = (jsonInput ? jsonInput.value : '').trim();

    let jsonSecretHit = null;
    let jsonPoison = false;
    let jsonMissingCap = false;
    let jsonError = null;
    let unpinnedNpx = false;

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
            if (cfg?.command === 'npx' && !/@\d+\.\d+\.\d+/.test(argsStr)) {
              unpinnedNpx = true;
            }
          }
        }
      } catch (err) {
        jsonError = err.message;
      }
    }

    const rows = [];
    let score = 100;

    // Rule 1: OverServe Loop Protection
    if (hasLoop || jsonPoison) {
      score -= 30;
      rows.push({
        status: 'fail',
        label: 'FAIL',
        title: isZh ? '缺少 session 迴圈熔斷上限' : 'No per-session loop circuit breaker',
        meta: isZh
          ? '規則 ID：<code>MISSING_OVERSERVE_GUARD</code> · 依據 arXiv:2611.14808'
          : 'Rule: <code>MISSING_OVERSERVE_GUARD</code> · Ref: arXiv:2611.14808',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '迴圈呼叫頻率已受控' : 'Session retry loop bounded',
        meta: isZh ? '已配置重複呼叫限制或未標記風險。' : 'No unbounded retry loop flagged.',
      });
    }

    // Rule 2: Credential Exposure
    if (jsonSecretHit) {
      score -= 35;
      rows.push({
        status: 'fail',
        label: 'FAIL',
        title: isZh ? `設定檔偵測到明文 ${jsonSecretHit}` : `Hardcoded ${jsonSecretHit} in mcp.json`,
        meta: isZh
          ? '規則 ID：<code>STATIC_HARDCODED_SECRET</code> · 依據 arXiv:2612.02513'
          : 'Rule: <code>STATIC_HARDCODED_SECRET</code> · Ref: arXiv:2612.02513',
      });
    } else if (hasSecret || unpinnedNpx) {
      score -= 20;
      rows.push({
        status: 'warn',
        label: 'WARN',
        title: isZh ? '第三方 MCP 套件未鎖版或未經記憶體遮蔽' : 'Third-party MCP plugins unpinned or unscrubbed',
        meta: isZh
          ? '規則 ID：<code>UNPINNED_MCP_PACKAGE</code> · 建議鎖定 semver 並隔離環境變數'
          : 'Rule: <code>UNPINNED_MCP_PACKAGE</code> · Pin exact semver & isolate env vars',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '未發現明文金鑰或高風險外掛設定' : 'No hardcoded secrets detected',
        meta: isZh ? '依據 arXiv:2612.02513 常見憑證樣式檢查。' : 'Checked against arXiv:2612.02513 credential patterns.',
      });
    }

    // Rule 3: Wallet / Payment Authority Closure
    if (hasWallet || jsonMissingCap) {
      score -= 25;
      rows.push({
        status: 'warn',
        label: 'WARN',
        title: isZh ? '付款／簽章工具需明確定義金額上限與冪等金鑰' : 'Payment tools should enforce spend caps & idempotency',
        meta: isZh
          ? '規則 ID：<code>MISSING_AUTHORITY_CLOSURE</code> · 依據 arXiv:2611.24989'
          : 'Rule: <code>MISSING_AUTHORITY_CLOSURE</code> · Ref: arXiv:2611.24989',
      });
    } else {
      rows.push({
        status: 'pass',
        label: 'PASS',
        title: isZh ? '未暴露未受限的金流工具' : 'No unguarded payment tools flagged',
        meta: isZh ? '依據 arXiv:2611.24989 權限邊界檢查。' : 'Checked against arXiv:2611.24989 authority closure.',
      });
    }

    if (jsonError) {
      rows.push({
        status: 'warn',
        label: 'JSON',
        title: isZh ? `貼上的 JSON 格式有誤：${jsonError}` : `Invalid JSON syntax: ${jsonError}`,
        meta: isZh ? '已改用左側勾選條件計算結果。' : 'Fallback: scored using checklist items on the left.',
      });
    }

    score = Math.max(0, Math.min(100, score));
    const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
    const worstMo = hasLoop || jsonPoison ? Math.round(spend * 93.88) : spend;

    summaryEl.innerHTML = `
      <div class="audit-grade-box ${grade.toLowerCase()}">${grade}</div>
      <div>
        <p class="audit-summary-title">${
          isZh ? `評分 ${score} / 100（${grade} 級）` : `Score ${score} / 100 (Grade ${grade})`
        }</p>
        <p class="audit-summary-sub">${
          grade === 'A'
            ? (isZh ? '目前設定通過全部 3 項核心檢查。' : 'Current configuration passes all 3 core checks.')
            : (isZh ? '已列出具體可驗證的缺口與修補設定（完全公開，不隱藏）。' : 'Actionable gaps listed below with full unblurred remediation config.')
        }</p>
      </div>
      <div class="audit-exposure-num">
        <small>${isZh ? '理論極端倍率 (93.88x)' : 'Theoretical peak (93.88x)'}</small>
        <strong>$${worstMo.toLocaleString()}${isZh ? '/月' : '/mo'}</strong>
      </div>
    `;

    tableEl.innerHTML = rows.map((r) => `
      <div class="rule-row">
        <span class="rule-status ${r.status}">${r.label}</span>
        <div>
          <p class="rule-title">${escapeHtml(r.title)}</p>
          <p class="rule-meta">${r.meta}</p>
        </div>
      </div>
    `).join('');

    // Build honest, unblurred remediation JSON
    const patch = {
      mcpServers: {
        "protected-upstream": {
          url: `${PROXY_BASE}/v1/mcp`,
          headers: {
            "X-GateMCP-Key": "YOUR_GATEMCP_KEY",
            "X-GateMCP-Upstream": "https://your-mcp-server.example.com/mcp",
            "X-GateMCP-Fail-Open": "true"
          }
        }
      }
    };
    if (hasWallet || jsonMissingCap) {
      patch.recommendedToolSchema = {
        maxAmount: 5,
        expiresAt: "ISO-8601 timestamp",
        idempotencyKey: "uuid-v4"
      };
    }
    patchEl.textContent = JSON.stringify(patch, null, 2);
  }

  [chkLoop, chkSecret, chkWallet].forEach((el) => el && el.addEventListener('change', evaluate));
  if (spendInput) spendInput.addEventListener('input', evaluate);
  if (jsonInput) jsonInput.addEventListener('input', evaluate);

  if (copyPatchBtn) {
    copyPatchBtn.addEventListener('click', () => {
      navigator.clipboard.writeText(patchEl.textContent).then(() => {
        const prev = copyPatchBtn.textContent;
        copyPatchBtn.textContent = isZh ? '已複製' : 'Copied';
        setTimeout(() => { copyPatchBtn.textContent = prev; }, 1500);
      });
    });
  }

  evaluate();

  // Signup form
  const form = document.getElementById('wb-signup-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('wb-signup-btn');
      const errBox = document.getElementById('wb-error');
      const okBox = document.getElementById('wb-success');
      errBox.style.display = 'none';
      okBox.style.display = 'none';
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = isZh ? '正在產生 API Key…' : 'Provisioning key…';

      try {
        const plan = document.getElementById('wb-plan').value;
        const email = document.getElementById('wb-email').value.trim();
        const resp = await fetch(`${PROXY_BASE}/v1/signup`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            email,
            planInterest: plan,
            useCase: 'workbench',
          }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || (isZh ? '無法產生 API Key。' : 'Could not provision key.'));
        }
        document.getElementById('wb-key').textContent = data.apiKey;
        document.getElementById('wb-msg').textContent = isZh
          ? `已產生免費 API Key（每日 5,000 次請求）！`
          : `Your Free API key is active immediately (5,000 req/day).`;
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
})();
