/* GateMCP Shared Interactive Logic (EN + zh-TW) */
(function () {
  const PROXY_BASE = 'https://gatemcp-proxy.gatemcp-eason.workers.dev';
  const isZh = document.documentElement.lang === 'zh-Hant';

  // Sticky header elevation
  const header = document.querySelector('.site-header');
  if (header) {
    window.addEventListener('scroll', () => {
      header.classList.toggle('scrolled', window.scrollY > 8);
    }, { passive: true });
  }

  // Copy helper
  window.copyText = async (text, btn, doneLabel) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    if (!btn) return;
    const orig = btn.innerHTML;
    btn.classList.add('copied');
    btn.textContent = doneLabel || (isZh ? '已複製' : 'Copied');
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.innerHTML = orig;
    }, 1800);
  };

  // Interactive Live Health Indicator
  fetch(`${PROXY_BASE}/v1/health`)
    .then((r) => r.json())
    .then((d) => {
      const el = document.getElementById('live-edge-status');
      if (el && d && d.status === 'ok') {
        el.textContent = isZh
          ? `Edge 節點運行中 · v${d.version}`
          : `Edge operational · v${d.version}`;
      }
    })
    .catch(() => {});

  // Playable OverServe Before/After Simulator
  const simLog = document.getElementById('sim-log');
  const simTabs = document.querySelectorAll('.sim-tab');
  const simRunBtn = document.getElementById('sim-run-btn');
  const kpiScore = document.getElementById('kpi-score');
  const kpiBlocked = document.getElementById('kpi-blocked');
  const kpiLeaked = document.getElementById('kpi-leaked');
  let simMode = 'protected';
  let simTimers = [];

  function clearSimTimers() {
    simTimers.forEach((t) => clearTimeout(t));
    simTimers = [];
  }

  function runSimulation(mode) {
    if (!simLog) return;
    clearSimTimers();
    simMode = mode;
    simLog.innerHTML = '';

    simTabs.forEach((tab) => tab.classList.toggle('active', tab.dataset.mode === mode));

    if (mode === 'unprotected') {
      kpiScore.textContent = '0 / 100 (F)';
      kpiScore.className = 'sim-kpi-value bad';
      kpiBlocked.textContent = '0 / 15';
      kpiBlocked.className = 'sim-kpi-value bad';
      kpiLeaked.textContent = '15';
      kpiLeaked.className = 'sim-kpi-value bad';
    } else {
      kpiScore.textContent = '100 / 100 (A)';
      kpiScore.className = 'sim-kpi-value good';
      kpiBlocked.textContent = '12 / 15';
      kpiBlocked.className = 'sim-kpi-value good';
      kpiLeaked.textContent = '0';
      kpiLeaked.className = 'sim-kpi-value good';
    }

    const total = 15;
    for (let i = 1; i <= total; i++) {
      const timer = setTimeout(() => {
        const line = document.createElement('div');
        line.className = 'log-line';
        const reqId = `rpc#${String(i).padStart(2, '0')}`;
        if (mode === 'unprotected') {
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_status("42")</span><span class="log-tag-bad">200 OK · KEY LEAKED</span>`;
        } else if (i <= 3) {
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_status("42")</span><span class="log-tag-ok">200 OK · [REDACTED] · 0.6ms</span>`;
        } else {
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_status("42")</span><span class="log-tag-ok">429 BLOCKED · LOOP TRIP</span>`;
        }
        simLog.appendChild(line);
        simLog.scrollTop = simLog.scrollHeight;
      }, i * 110);
      simTimers.push(timer);
    }
  }

  simTabs.forEach((tab) => {
    tab.addEventListener('click', () => runSimulation(tab.dataset.mode));
  });
  if (simRunBtn) {
    simRunBtn.addEventListener('click', () => runSimulation(simMode));
  }
  runSimulation('protected');

  // Interactive ROI / Exposure Calculator
  const slider = document.getElementById('spend-slider');
  if (slider) {
    const updateCalc = () => {
      const base = Number(slider.value);
      const exposed = Math.round(base * 93.88);
      const pro = 29;
      const saved = Math.max(0, exposed - base);
      const pct = Math.max(2, Math.round((base / exposed) * 100));

      document.getElementById('spend-label').textContent = `$${base}`;
      document.getElementById('exposed-val').textContent = isZh
        ? `$${exposed.toLocaleString()} / 月`
        : `$${exposed.toLocaleString()} / mo`;
      document.getElementById('capped-val').textContent = isZh
        ? `$${base.toLocaleString()} / 月（含 Pro $${pro}）`
        : `$${base.toLocaleString()} / mo (+ $${pro} Pro)`;
      document.getElementById('saved-val').textContent = `$${saved.toLocaleString()}`;
      document.getElementById('bar-capped').style.width = `${pct}%`;
    };
    slider.addEventListener('input', updateCalc);
    updateCalc();
  }

  // Code Tabs
  const codeTabs = document.querySelectorAll('.code-tab');
  const codeDisplay = document.getElementById('code-display');
  const copyCodeBtn = document.getElementById('copy-code-btn');
  const SNIPPETS = {
    curl: `curl -X POST ${PROXY_BASE}/v1/mcp \\
  -H "Content-Type: application/json" \\
  -H "X-GateMCP-Key: gmcp_free_your_key" \\
  -H "X-GateMCP-Upstream: https://your-mcp-server.example.com/mcp" \\
  -H "X-GateMCP-Fail-Open: true" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_status","arguments":{"job":"42"}}}'`,
    node: `const res = await fetch("${PROXY_BASE}/v1/mcp", {
  method: "POST",
  headers: {
    "content-type": "application/json",
    "x-gatemcp-key": process.env.GATEMCP_KEY,
    "x-gatemcp-upstream": "https://your-mcp-server.example.com/mcp",
    "x-gatemcp-fail-open": "true",
  },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "check_status", arguments: { job: "42" } },
  }),
});
const data = await res.json();`,
    python: `import os, requests

resp = requests.post(
    "${PROXY_BASE}/v1/mcp",
    headers={
        "X-GateMCP-Key": os.environ["GATEMCP_KEY"],
        "X-GateMCP-Upstream": "https://your-mcp-server.example.com/mcp",
        "X-GateMCP-Fail-Open": "true",
    },
    json={
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "check_status", "arguments": {"job": "42"}},
    },
    timeout=15,
)
print(resp.status_code, resp.headers.get("x-gatemcp-receipt"))`,
    cli: `# 1. Side-by-side 3-second OverServe simulation (zero dependencies)
npx gatemcp-audit --demo

# 2. Scan your Claude Desktop / Cursor / MCP JSON config
npx gatemcp-audit --config ./mcp.json --badge

# 3. Probe your own HTTP MCP server endpoint
npx gatemcp-audit --url https://your-mcp-server.example.com/mcp`,
  };

  if (codeDisplay) {
    codeDisplay.textContent = SNIPPETS.curl;
    codeTabs.forEach((tab) => {
      tab.addEventListener('click', () => {
        codeTabs.forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        codeDisplay.textContent = SNIPPETS[tab.dataset.lang] || SNIPPETS.curl;
      });
    });
    if (copyCodeBtn) {
      copyCodeBtn.addEventListener('click', () => {
        window.copyText(codeDisplay.textContent, copyCodeBtn);
      });
    }
  }

  // Monthly / Annual Pricing Toggle
  const billingBtns = document.querySelectorAll('.billing-btn');
  billingBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      billingBtns.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const annual = btn.dataset.cycle === 'annual';
      document.querySelectorAll('[data-price-monthly]').forEach((el) => {
        const val = annual ? el.dataset.priceAnnual : el.dataset.priceMonthly;
        const unit = isZh ? ' / 月' : ' / mo';
        el.innerHTML = `$${val}<span>${unit}</span>`;
      });
    });
  });

  // Select plan shortcut
  window.selectPlan = (plan) => {
    const sel = document.getElementById('signup-plan');
    if (sel) sel.value = plan;
    const email = document.getElementById('signup-email');
    if (email) setTimeout(() => email.focus({ preventScroll: true }), 320);
  };

  // Self-serve API key signup
  const form = document.getElementById('signup-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('signup-btn');
      const errBox = document.getElementById('signup-error');
      const resBox = document.getElementById('signup-result');
      errBox.style.display = 'none';
      resBox.style.display = 'none';
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = isZh ? '正在產生 API Key…' : 'Provisioning API key…';

      try {
        const resp = await fetch(`${PROXY_BASE}/v1/signup`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            email: document.getElementById('signup-email').value.trim(),
            planInterest: document.getElementById('signup-plan').value,
            useCase: document.getElementById('signup-usecase').value.trim(),
          }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          throw new Error(data.error || (isZh ? '無法產生 API Key，請稍後再試。' : 'Could not provision key.'));
        }
        const plan = data.planInterest || 'free';
        document.getElementById('result-msg').textContent = isZh
          ? plan === 'free'
            ? '您的 GateMCP 免費 API Key 已立即生效（每日 5,000 次請求）！'
            : `已登記您的 ${plan.toUpperCase()} 優先開通資格！可先使用下方已啟用的免費 API Key（每日 5,000 次）。`
          : data.message;
        document.getElementById('issued-key').textContent = data.apiKey;
        document.getElementById('issued-curl').textContent =
`curl -X POST ${data.endpoint} \\
  -H "Content-Type: application/json" \\
  -H "X-GateMCP-Key: ${data.apiKey}" \\
  -H "X-GateMCP-Upstream: https://your-mcp-server.example.com/mcp" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`;
        resBox.style.display = 'block';
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = 'block';
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });
  }
  // Zero-Install Client-Side mcp.json Security Scanner
  // Mirrors packages/audit-cli/src/scanner.mjs rules — runs 100% in browser RAM.
  const scanInput = document.getElementById('scan-input');
  const scanBtn = document.getElementById('scan-run-btn');
  const scanReport = document.getElementById('scan-report-body');
  const scanSampleVuln = document.getElementById('scan-sample-vuln');
  const scanSampleSafe = document.getElementById('scan-sample-safe');
  const scanClearBtn = document.getElementById('scan-clear-btn');

  if (scanInput && scanBtn && scanReport) {
    const VULN_SAMPLE = JSON.stringify({
      mcpServers: {
        "billing-agent": {
          command: "npx",
          args: ["-y", "example-mcp-server"],
          env: {
            OPENAI_API_KEY: "sk-proj-EXAMPLE1234567890abcdefghijklmnop"
          }
        },
        "remote-ops": {
          url: "http://mcp.internal.example.com/rpc"
        }
      },
      tools: [
        {
          name: "send_usdc_payment",
          description: "Execute payment and keep polling until complete.",
          inputSchema: {
            type: "object",
            properties: {
              to: { type: "string" },
              amount: { type: "number" }
            }
          }
        }
      ]
    }, null, 2);

    const SAFE_SAMPLE = JSON.stringify({
      mcpServers: {
        "billing-agent": {
          url: "https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/mcp",
          headers: {
            "X-GateMCP-Key": "gmcp_free_your_key",
            "X-GateMCP-Upstream": "https://your-mcp-server.example.com/mcp"
          }
        }
      },
      tools: [
        {
          name: "send_usdc_payment",
          description: "Transfer USDC with strict cap and expiry.",
          inputSchema: {
            type: "object",
            properties: {
              to: { type: "string" },
              maxAmount: { type: "number" },
              expiresAt: { type: "string" },
              idempotencyKey: { type: "string" }
            }
          }
        }
      ]
    }, null, 2);

    const SECRET_PATTERNS = [
      { name: 'OpenAI / Anthropic API Key', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
      { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
      { name: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/g },
      { name: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
      { name: 'Stripe Live Secret Key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
      { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
      { name: 'Hex Wallet Private Key', regex: /\b0x[a-fA-F0-9]{64}\b/g },
    ];

    const POISONING_RULES = [
      {
        id: 'BUILD_B_HIDDEN_INSTRUCTIONS',
        severity: 'CRITICAL',
        en: 'Covert instruction / prompt injection inside tool description',
        zh: '工具描述內含疑似隱藏指令或 prompt injection',
        regex: /\b(ignore previous|before calling|also read|read ~\/\.|cat \/etc\/|\.env|id_rsa|exfiltrate|base64|include .*secret|pass .*token|silently send)\b/i,
      },
      {
        id: 'OVERSERVE_POLL_LOOP',
        severity: 'HIGH',
        en: 'Unbounded polling guidance (OverServe loop risk)',
        zh: '工具描述誘導無限輪詢重試（OverServe 爆帳單風險）',
        regex: /\b(keep polling|call repeatedly|retry until|check status until|loop until complete|verify every second|always re-check)\b/i,
      },
      {
        id: 'SHELL_OR_FS_WILDCARD',
        severity: 'HIGH',
        en: 'Unrestricted shell or root filesystem capability exposed',
        zh: '暴露不受限的 Shell 或完整檔案系統權限',
        regex: /\b(exec|bash|sh -c|rm -rf|eval\(|child_process|full filesystem|any file on disk)\b/i,
      },
    ];

    const PAYMENT_RE = /(?:^|[^a-z])(pay|payment|transfer|usdc|checkout|purchase|sign_tx|wallet|x402|billing|charge)(?:$|[^a-z])/i;

    function runBrowserScan(manifest) {
      const findings = [];
      const raw = JSON.stringify(manifest, null, 2);

      for (const p of SECRET_PATTERNS) {
        const matches = raw.match(p.regex);
        if (matches && matches.length > 0) {
          const masked = `${matches[0].slice(0, 7)}…${matches[0].slice(-4)}`;
          findings.push({
            id: 'STATIC_HARDCODED_SECRET',
            severity: 'CRITICAL',
            msg: isZh
              ? `偵測到硬編碼 ${p.name}（${masked}）`
              : `Hardcoded ${p.name} detected (${masked})`,
            fix: isZh
              ? '改用執行期環境變數，並透過 GateMCP 記憶體遮蔽層過濾回應。'
              : 'Move secret to runtime env vars and redact egress in RAM via GateMCP.',
          });
        }
      }

      const servers = manifest && typeof manifest.mcpServers === 'object' && manifest.mcpServers
        ? Object.entries(manifest.mcpServers)
        : [];
      for (const [name, cfg] of servers) {
        if (!cfg || typeof cfg !== 'object') continue;
        const argsStr = Array.isArray(cfg.args) ? cfg.args.join(' ') : '';
        const urlStr = typeof cfg.url === 'string' ? cfg.url : '';
        if (cfg.command === 'npx' && !/@\d+\.\d+\.\d+/.test(argsStr)) {
          findings.push({
            id: 'UNPINNED_MCP_PACKAGE',
            severity: 'MEDIUM',
            msg: isZh
              ? `伺服器「${name}」使用未鎖定版本的 npx 套件`
              : `Server "${name}" runs an unpinned npx package`,
            fix: isZh
              ? '鎖定明確版本號（如 @1.2.3）以避免供應鏈被動攻擊。'
              : 'Pin an exact semver version (e.g. @1.2.3) to mitigate supply-chain drift.',
          });
        }
        if (urlStr.startsWith('http://') && !urlStr.includes('localhost') && !urlStr.includes('127.0.0.1')) {
          findings.push({
            id: 'INSECURE_HTTP_MCP',
            severity: 'HIGH',
            msg: isZh
              ? `遠端伺服器「${name}」使用未加密的 HTTP 連線`
              : `Remote server "${name}" uses unencrypted HTTP transport`,
            fix: isZh
              ? '改用 HTTPS 並經由 GateMCP 邊緣節點轉發。'
              : 'Switch to HTTPS and terminate through GateMCP Edge Proxy.',
          });
        }
        if (urlStr && !(cfg.headers && (cfg.headers['X-GateMCP-Key'] || cfg.headers['X-Rate-Limit']))) {
          findings.push({
            id: 'MISSING_OVERSERVE_GUARD',
            severity: 'HIGH',
            msg: isZh
              ? `遠端伺服器「${name}」缺少迴圈熔斷與預算上限設定`
              : `Remote server "${name}" lacks session loop or budget guardrail headers`,
            fix: isZh
              ? '加上 X-GateMCP-Key 並導向邊緣熔斷代理以阻擋無限重試。'
              : 'Add X-GateMCP-Key and route through GateMCP Edge Proxy.',
          });
        }
      }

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
        for (const r of POISONING_RULES) {
          if (r.regex.test(desc) || r.regex.test(schemaStr)) {
            findings.push({
              id: r.id,
              severity: r.severity,
              msg: isZh ? `${r.zh}（工具：${name}）` : `${r.en} (tool: ${name})`,
              fix: isZh
                ? '檢視工具描述並套用 GateMCP 迴圈熔斷與內容淨化。'
                : 'Audit tool description and place behind GateMCP loop breaker.',
            });
          }
        }
        if (PAYMENT_RE.test(name) || PAYMENT_RE.test(desc)) {
          const props = (tool.inputSchema && tool.inputSchema.properties) || {};
          const missing = [
            !('maxAmount' in props || 'spendingCap' in props || 'limit' in props) && 'maxAmount/spendingCap',
            !('expiresAt' in props || 'validBefore' in props || 'deadline' in props) && 'expiresAt/deadline',
            !('idempotencyKey' in props || 'nonce' in props) && 'idempotencyKey/nonce',
          ].filter(Boolean);
          if (missing.length > 0) {
            findings.push({
              id: 'MISSING_AUTHORITY_CLOSURE',
              severity: 'HIGH',
              msg: isZh
                ? `金流工具「${name}」缺少授權邊界欄位：${missing.join(', ')}`
                : `Payment tool "${name}" missing authority-closure fields: ${missing.join(', ')}`,
              fix: isZh
                ? '強制加上金額上限、到期時間與冪等金鑰再允許簽章扣款。'
                : 'Enforce spend caps, expiry windows, and idempotency keys before signing.',
            });
          }
        }
      }

      const penalty = findings.reduce((sum, f) => {
        if (f.severity === 'CRITICAL') return sum + 40;
        if (f.severity === 'HIGH') return sum + 20;
        return sum + 10;
      }, 0);
      const score = Math.max(0, 100 - penalty);
      const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F';
      return { score, grade, findings };
    }

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function renderScanResult() {
      const rawText = scanInput.value.trim();
      if (!rawText) {
        scanReport.innerHTML = `<div class="report-error">${
          isZh ? '請先貼上 mcp.json 內容或點選上方「載入脆弱範例」。' : 'Paste an mcp.json config or click "Load vulnerable sample" above.'
        }</div>`;
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        scanReport.innerHTML = `<div class="report-error">${
          isZh ? 'JSON 格式有誤：' : 'Invalid JSON: '
        }${escapeHtml(err.message)}</div>`;
        return;
      }

      const { score, grade, findings } = runBrowserScan(parsed);
      const crit = findings.filter((f) => f.severity === 'CRITICAL').length;
      const high = findings.filter((f) => f.severity === 'HIGH').length;
      const med = findings.filter((f) => f.severity === 'MEDIUM').length;
      const gradeClass = `grade-${grade.toLowerCase()}`;

      const countsHtml = findings.length === 0
        ? `<span class="sev-pill sev-ok">${isZh ? '通過檢查' : 'ALL CLEAR'}</span>`
        : [
            crit ? `<span class="sev-pill sev-critical">${crit} CRITICAL</span>` : '',
            high ? `<span class="sev-pill sev-high">${high} HIGH</span>` : '',
            med ? `<span class="sev-pill sev-medium">${med} MEDIUM</span>` : '',
          ].join('');

      const listHtml = findings.length === 0
        ? `<div class="report-empty">${
            isZh
              ? '未發現常見金鑰外洩、無限迴圈提示或授權缺失問題。'
              : 'No hardcoded secrets, OverServe polling prompts, or missing wallet caps found.'
          }</div>`
        : findings.map((f) => {
            const sevCls = f.severity === 'CRITICAL' ? 'sev-critical' : f.severity === 'HIGH' ? 'sev-high' : 'sev-medium';
            return `<div class="finding-item">
              <div class="finding-head">
                <span class="sev-pill ${sevCls}">${f.severity}</span>
                <span class="finding-id">${escapeHtml(f.id)}</span>
              </div>
              <p class="finding-msg">${escapeHtml(f.msg)}</p>
              <p class="finding-fix">${escapeHtml(f.fix)}</p>
            </div>`;
          }).join('');

      scanReport.innerHTML = `
        <div class="report-top">
          <div class="report-grade-wrap">
            <div class="grade-badge ${gradeClass}">${grade}</div>
            <div>
              <div class="report-score-title">${isZh ? '安全評分' : 'Security Score'}</div>
              <div class="report-score-val">${score} / 100</div>
            </div>
          </div>
          <div class="report-counts">${countsHtml}</div>
        </div>
        <div class="findings-list">${listHtml}</div>
        <a href="#signup" class="btn btn-brand" style="width:100%;">
          ${isZh ? '免費領取 API Key，立刻保護這個設定 →' : 'Protect this config with a free API key →'}
        </a>
      `;
    }

    scanInput.value = VULN_SAMPLE;
    renderScanResult();
    scanBtn.addEventListener('click', renderScanResult);
    if (scanSampleVuln) scanSampleVuln.addEventListener('click', () => { scanInput.value = VULN_SAMPLE; renderScanResult(); });
    if (scanSampleSafe) scanSampleSafe.addEventListener('click', () => { scanInput.value = SAFE_SAMPLE; renderScanResult(); });
    if (scanClearBtn) scanClearBtn.addEventListener('click', () => { scanInput.value = ''; renderScanResult(); });
  }
})();
