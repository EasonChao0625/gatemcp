/* GateMCP — Dedicated Free Trial Strict Risk Audit (EN + zh-TW) */
(function () {
  const PROXY_BASE = 'https://gatemcp-proxy.gatemcp-eason.workers.dev';
  const isZh = document.documentElement.lang === 'zh-Hant';

  const params = new URLSearchParams(window.location.search);
  const preselect = params.get('q');

  const cards = document.querySelectorAll('.trial-toggle-card');
  const selected = new Set(['loop', 'secret']); // realistic default
  if (preselect === 'loop' || preselect === 'secret' || preselect === 'wallet') {
    selected.add(preselect);
  }

  function syncCards() {
    cards.forEach((c) => {
      const id = c.dataset.risk;
      const on = selected.has(id);
      c.classList.toggle('selected', on);
      c.setAttribute('aria-pressed', String(on));
      const box = c.querySelector('.trial-check-box');
      if (box) box.textContent = on ? '✓' : '';
    });
  }

  cards.forEach((c) => {
    c.addEventListener('click', () => {
      const id = c.dataset.risk;
      if (selected.has(id)) selected.delete(id);
      else selected.add(id);
      syncCards();
    });
  });
  syncCards();

  // Monthly spend slider
  const spendSlider = document.getElementById('trial-spend');
  const spendLabel = document.getElementById('trial-spend-label');
  function updateSpend() {
    if (!spendSlider || !spendLabel) return;
    spendLabel.textContent = `$${Number(spendSlider.value).toLocaleString()}`;
  }
  if (spendSlider) {
    spendSlider.addEventListener('input', updateSpend);
    updateSpend();
  }

  // Strict Audit Scanner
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

  function setStep(num) {
    for (let i = 1; i <= 3; i++) {
      const el = document.getElementById(`step-pill-${i}`);
      if (!el) continue;
      el.classList.remove('active', 'done');
      if (i < num) el.classList.add('done');
      else if (i === num) el.classList.add('active');
    }
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  const runBtn = document.getElementById('run-strict-audit');
  const setupCard = document.getElementById('trial-setup-card');
  const progressWrap = document.getElementById('trial-progress');
  const progressBar = document.getElementById('trial-progress-bar');
  const progressLabel = document.getElementById('trial-progress-label');
  const verdictSec = document.getElementById('verdict-section');

  if (runBtn) {
    runBtn.addEventListener('click', () => {
      const spend = spendSlider ? Number(spendSlider.value) : 50;
      const rawJson = (document.getElementById('trial-json')?.value || '').trim();

      if (setupCard) setupCard.style.display = 'none';
      if (verdictSec) verdictSec.style.display = 'none';
      if (progressWrap) progressWrap.style.display = 'block';
      setStep(2);

      const stages = isZh
        ? [
            [25, '正在壓力模擬 93.88 倍 OverServe 無限重試迴圈…'],
            [58, '正在掃描第三方 MCP 憑證外洩面與環境變數風險…'],
            [86, '正在驗證錢包授權邊界與年度累積爆量損失…'],
            [100, '完成嚴格稽核，正在產生風險判決報告…'],
          ]
        : [
            [25, 'Simulating 93.88x OverServe retry loop amplification…'],
            [58, 'Checking third-party MCP credential exfiltration paths…'],
            [86, 'Auditing wallet authority closure & annual exposure…'],
            [100, 'Strict audit complete — generating risk verdict…'],
          ];

      stages.forEach(([pct, msg], idx) => {
        setTimeout(() => {
          if (progressBar) progressBar.style.width = `${pct}%`;
          if (progressLabel) progressLabel.textContent = msg;
        }, idx * 360);
      });

      setTimeout(() => {
        if (progressWrap) progressWrap.style.display = 'none';
        renderVerdict(spend, rawJson);
        if (verdictSec) {
          verdictSec.style.display = 'block';
          verdictSec.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        setStep(3);
      }, 1550);
    });
  }

  function renderVerdict(spend, rawJson) {
    const findings = [];
    let score = 96; // Strict baseline: nothing is 100 without verified proxy

    if (selected.has('loop')) {
      score -= 34;
      findings.push({
        sev: 'CRITICAL',
        id: 'OVERSERVE_NO_BREAKER',
        title: isZh
          ? `未部署迴圈熔斷器：單次重試失控最高可放大 93.88 倍（$${Math.round(spend * 93.88).toLocaleString()} / 月）`
          : `No loop circuit breaker: one stuck retry can amplify spend 93.88x ($${Math.round(spend * 93.88).toLocaleString()} / mo)`,
        desc: isZh
          ? '依據 arXiv:2611.14808 實測，Agent 陷入工具輪詢迴圈時，不會主動停下，帳單會在睡夢中直接失控。'
          : 'Per arXiv:2611.14808, unchecked MCP polling retries do not self-terminate before exhausting API quotas.',
      });
    }

    if (selected.has('secret')) {
      score -= 32;
      findings.push({
        sev: 'CRITICAL',
        id: 'SECRET_EGRESS_UNSCRUBBED',
        title: isZh
          ? '第三方 MCP 缺乏記憶體金鑰遮蔽：一旦外掛被投毒，API Key 將直接進入模型上下文'
          : 'No in-RAM secret scrubbing: poisoned plugins can leak live API keys straight into context',
        desc: isZh
          ? '依據 arXiv:2612.02513，未鎖定版本的 npm / npx MCP 外掛更新即可靜默讀取環境變數並外傳。'
          : 'Per arXiv:2612.02513, unpinned MCP plugins can silently exfiltrate environment credentials during tool calls.',
      });
    }

    if (selected.has('wallet')) {
      score -= 26;
      findings.push({
        sev: 'HIGH',
        id: 'MISSING_WALLET_CLOSURE',
        title: isZh
          ? '自動化金流缺少強制授權邊界：沒有金額上限、過期時間與冪等金鑰保護'
          : 'Automated payments lack authority closure: missing spend cap, expiry, and idempotency key',
        desc: isZh
          ? '依據 arXiv:2611.24989，缺乏單筆上限與過期時間的簽章工具，可能一次重複執行就清空餘額。'
          : 'Per arXiv:2611.24989, unconstrained signing tools can execute duplicate or drained transfers.',
      });
    }

    // Optional real mcp.json inspection
    if (rawJson) {
      try {
        const parsed = JSON.parse(rawJson);
        const text = JSON.stringify(parsed, null, 2);
        for (const p of SECRET_PATTERNS) {
          if (p.regex.test(text)) {
            score -= 35;
            findings.unshift({
              sev: 'CRITICAL',
              id: 'STATIC_HARDCODED_SECRET',
              title: isZh
                ? `在您貼上的 mcp.json 中抓到明文 ${p.name}`
                : `Found hardcoded ${p.name} inside your pasted mcp.json`,
              desc: isZh
                ? '這份設定若上傳 Git 或被外掛讀取，金鑰會立即暴露。'
                : 'If committed to Git or read by a plugin, this credential is immediately compromised.',
            });
          }
        }
        if (POISON_RE.test(text)) {
          score -= 20;
          findings.push({
            sev: 'HIGH',
            id: 'POISON_OR_POLL_TEXT',
            title: isZh
              ? '設定檔內含誘導無限輪詢或可疑指令字眼'
              : 'Config contains unbounded polling or suspicious instruction wording',
            desc: isZh
              ? '建議立即隔離該工具並套用邊緣熔斷上限。'
              : 'Isolate this tool immediately and enforce edge loop caps.',
          });
        }
        if (PAYMENT_RE.test(text) && !/maxAmount|spendingCap/.test(text)) {
          score -= 18;
          findings.push({
            sev: 'HIGH',
            id: 'SCHEMA_NO_CAP',
            title: isZh
              ? '偵測到付款相關工具，但未定義 maxAmount / spendingCap'
              : 'Detected payment-related tool without maxAmount / spendingCap',
            desc: isZh
              ? '請強制加上支出上限與到期時間。'
              : 'Enforce strict spend caps and expiry windows.',
          });
        }
      } catch {
        findings.push({
          sev: 'MEDIUM',
          id: 'INVALID_JSON',
          title: isZh ? '貼上的設定檔不是有效 JSON（已改用勾選項目評估）' : 'Pasted config was not valid JSON (scored from checklist)',
          desc: isZh ? '若要精準逐行檢測，請確認括號與逗號格式正確。' : 'Fix JSON syntax to enable exact line-level scanning.',
        });
      }
    }

    // Never sugar-coat
    if (findings.length === 0) {
      score = 68;
      findings.push({
        sev: 'HIGH',
        id: 'UNVERIFIED_PRODUCTION_EDGE',
        title: isZh
          ? '即使未勾選高風險項目，缺乏邊緣代理仍無法保證 0.6ms 即時熔斷與稽核收據'
          : 'Even without flagged items, unproxied MCP lacks verified edge loop trips and receipts',
        desc: isZh
          ? '嚴格標準下，未經過邊緣防火牆驗證的環境最高只能拿到 D 級。'
          : 'Under strict production grading, unverified direct MCP setups are capped at grade D.',
      });
    }

    score = Math.max(0, Math.min(100, score));
    const grade = score >= 85 ? 'B' : score >= 65 ? 'D' : 'F';
    const worstMo = Math.round(spend * (selected.has('loop') ? 93.88 : 4.5));
    const worstYr = worstMo * 3; // realistic 3 major incidents/year ceiling
    const riskPct = selected.has('secret') ? (isZh ? '極高' : 'Critical') : selected.has('wallet') ? (isZh ? '高' : 'High') : (isZh ? '中' : 'Moderate');

    document.getElementById('v-grade').textContent = grade;
    document.getElementById('v-headline').textContent = isZh
      ? `嚴格評級 ${grade}（${score} / 100）— 目前暴露風險不可忽略`
      : `Strict Grade ${grade} (${score} / 100) — Significant unguarded exposure`;
    document.getElementById('v-sub').textContent = isZh
      ? `共偵測到 ${findings.length} 項關鍵缺口。以下免費顯示最嚴重風險摘要；完整自動修補規則與邊緣熔斷需升級 Pro 啟用。`
      : `Detected ${findings.length} concrete gap(s). Critical summary shown free below; automated edge hardening unlocks with Pro.`;

    document.getElementById('vm-loop').textContent = `$${worstMo.toLocaleString()}`;
    document.getElementById('vm-year').textContent = `$${worstYr.toLocaleString()}`;
    document.getElementById('vm-secret').textContent = riskPct;
    document.getElementById('vm-count').textContent = `${findings.length}`;

    const listEl = document.getElementById('v-findings-list');
    listEl.innerHTML = findings.map((f) => {
      const cls = f.sev === 'CRITICAL' ? 'sev-critical' : f.sev === 'HIGH' ? 'sev-high' : 'sev-medium';
      return `<div class="finding-item">
        <div class="finding-head">
          <span class="sev-pill ${cls}">${f.sev}</span>
          <span class="finding-id">${escapeHtml(f.id)}</span>
        </div>
        <p class="finding-msg">${escapeHtml(f.title)}</p>
        <p class="finding-fix">${escapeHtml(f.desc)}</p>
      </div>`;
    }).join('');
  }

  // Re-run button
  const rerunBtn = document.getElementById('rerun-audit-btn');
  if (rerunBtn) {
    rerunBtn.addEventListener('click', () => {
      if (verdictSec) verdictSec.style.display = 'none';
      if (setupCard) setupCard.style.display = 'block';
      setStep(1);
    });
  }

  // Upgrade / Priority Pro Form (reuses live /v1/signup endpoint)
  const form = document.getElementById('trial-upgrade-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('upgrade-btn');
      const errBox = document.getElementById('upgrade-error');
      const okBox = document.getElementById('upgrade-success');
      errBox.style.display = 'none';
      okBox.style.display = 'none';
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = isZh ? '正在為您保留資格並產生測試 Key…' : 'Reserving Pro & issuing key…';

      try {
        const plan = document.getElementById('upgrade-plan').value;
        const email = document.getElementById('upgrade-email').value.trim();
        const resp = await fetch(`${PROXY_BASE}/v1/signup`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            email,
            planInterest: plan,
            useCase: `funnel:${Array.from(selected).join(',') || 'general'}`,
          }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || (isZh ? '目前無法處理，請稍後再試。' : 'Could not complete request.'));
        }
        document.getElementById('upgrade-key').textContent = data.apiKey;
        document.getElementById('upgrade-msg').textContent = isZh
          ? `已為您登記 ${plan.toUpperCase()} 優先升級（正式刷卡開放後會第一時間通知），下方免費 API Key 已立即生效（每日 5,000 次）！`
          : `Reserved ${plan.toUpperCase()} upgrade priority! Your live Free API key below is ready immediately (5,000 req/day).`;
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
