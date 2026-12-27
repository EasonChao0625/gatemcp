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
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_job_status(job="42")</span><span class="log-tag-bad">200 OK · KEY LEAKED</span>`;
        } else if (i <= 3) {
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_job_status(job="42")</span><span class="log-tag-ok">200 OK · [REDACTED] · 0.6ms</span>`;
        } else {
          line.innerHTML = `<span><span class="log-tag-dim">${reqId}</span> check_job_status(job="42")</span><span class="log-tag-ok">429 BLOCKED · LOOP TRIP</span>`;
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
})();
