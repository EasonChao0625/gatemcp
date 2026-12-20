/**
 * Zero-Touch Billing Webhook Handler (Creem.io MoR — Taiwan-friendly, 3.9% + $0.40, USDC/Bank payouts).
 * On `checkout.completed` or `subscription.active`:
 *  1) Verifies HMAC-SHA256 webhook signature (`creem-signature`)
 *  2) Auto-generates a cryptographically secure `gmcp_live_...` API Key
 *  3) Stores tenant plan & key mapping in KV
 *  4) Sends welcome email with 1-line integration snippet via Resend API
 */

export async function verifyHmacSha256(secret, rawBody, signatureHex) {
  if (!secret || !signatureHex) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(rawBody));
  const computedHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  // Constant-time comparison
  if (computedHex.length !== signatureHex.length) return false;
  let diff = 0;
  for (let i = 0; i < computedHex.length; i++) {
    diff |= computedHex.charCodeAt(i) ^ signatureHex.charCodeAt(i);
  }
  return diff === 0;
}

export function generateApiKey(prefix = 'gmcp_live_') {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${prefix}${hex}`;
}

export async function handleCreemWebhook(request, store, env = {}, emailSenderFn = null) {
  const rawBody = await request.text();
  const signature = request.headers.get('creem-signature') || '';
  const webhookSecret = env.CREEM_WEBHOOK_SECRET || '';

  const validSig = await verifyHmacSha256(webhookSecret, rawBody, signature);
  if (!validSig) {
    return new Response(JSON.stringify({ error: 'Invalid webhook signature' }), {
      status: 401,
      headers: { 'content-type': 'application/json' },
    });
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return new Response(JSON.stringify({ error: 'Malformed JSON payload' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    });
  }

  const eventType = event?.eventType || event?.type || '';
  const customerEmail = event?.object?.customer?.email || event?.data?.customer_email || '';
  const productName = String(event?.object?.product?.name || event?.data?.plan || 'pro').toLowerCase();
  const plan = productName.includes('team') ? 'team' : 'pro';

  if (eventType === 'checkout.completed' || eventType === 'subscription.active') {
    const apiKey = generateApiKey('gmcp_live_');
    const tenantRecord = {
      tenantId: customerEmail || apiKey.slice(0, 18),
      email: customerEmail,
      plan,
      active: true,
      createdAt: new Date().toISOString(),
    };

    await store.put(`apikey:${apiKey}`, JSON.stringify(tenantRecord));
    if (customerEmail) {
      await store.put(`email:${customerEmail.toLowerCase()}`, apiKey);
    }

    // Trigger automated onboarding email via Resend
    if (customerEmail) {
      const sendEmail = emailSenderFn || sendResendWelcomeEmail;
      await sendEmail({
        to: customerEmail,
        apiKey,
        plan,
        env,
      });
    }

    return new Response(
      JSON.stringify({
        ok: true,
        action: 'provisioned',
        plan,
        tenantId: tenantRecord.tenantId,
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  }

  if (eventType === 'subscription.canceled' || eventType === 'refund.created') {
    if (customerEmail) {
      const existingKey = await store.get(`email:${customerEmail.toLowerCase()}`);
      if (existingKey) {
        const rawRec = await store.get(`apikey:${existingKey}`);
        if (rawRec) {
          const rec = JSON.parse(rawRec);
          rec.plan = 'free';
          rec.active = false;
          await store.put(`apikey:${existingKey}`, JSON.stringify(rec));
        }
      }
    }
    return new Response(JSON.stringify({ ok: true, action: 'downgraded_to_free' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }

  return new Response(JSON.stringify({ ok: true, ignored: eventType }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

async function sendResendWelcomeEmail({ to, apiKey, plan, env }) {
  if (!env.RESEND_API_KEY) return;
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${env.RESEND_API_KEY}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      from: `GateMCP <${env.SUPPORT_EMAIL || 'support@gatemcp.dev'}>`,
      to: [to],
      subject: `Your GateMCP ${plan.toUpperCase()} API Key is Ready`,
      text: [
        `Welcome to GateMCP (${plan.toUpperCase()})!`,
        '',
        `Your live API Key: ${apiKey}`,
        '',
        'Quick 1-line setup:',
        '  Header: X-GateMCP-Key: ' + apiKey,
        '  Header: X-GateMCP-Upstream: https://your-mcp-server.example.com/mcp',
        '  Endpoint: https://proxy.gatemcp.dev/v1/mcp',
        '',
        '7-Day Unconditional Refund Policy: reply to this email within 7 days for an instant full refund.',
      ].join('\n'),
    }),
  });
}
