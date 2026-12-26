const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const PROFILE_FIELDS = "user_id,email,plan,domain_limit,alert_email,slack_webhook_url,subscription_status,payment_provider";
const MONITOR_FIELDS = "id,user_id,domain,client_label,is_active,ssl_valid_to,ssl_days_left,ssl_issuer,domain_expires_at,domain_days_left,http_status,is_up,last_error,last_checked_at,created_at";

function response(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function corsHeaders(request, env) {
  const configured = env.ALLOWED_ORIGIN || "*";
  return {
    "access-control-allow-origin": configured,
    "access-control-allow-methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "Authorization,Content-Type",
    "access-control-max-age": "86400",
    vary: "Origin",
  };
}

function jsonResponse(request, env, data, status = 200) {
  return response(data, status, corsHeaders(request, env));
}

function validDomain(value) {
  return typeof value === "string" && DOMAIN_RE.test(value.trim()) && !value.includes("..");
}

function normalizeDomain(value) {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase()
    .replace(/\s+/g, "")
    .replace(/^https?:\/\//i, "")
    .replace(/^www\./i, "")
    .split(/[/?#]/, 1)[0]
    .replace(/\.$/, "");
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 7000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal, redirect: options.redirect || "follow" });
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 7000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal, redirect: options.redirect || "follow" });
    const text = await res.text();
    return { res, data: text ? JSON.parse(text) : null };
  } finally {
    clearTimeout(timeout);
  }
}

async function freeCheck(domain) {
  const checks = await Promise.allSettled([
    (async () => {
      const start = Date.now();
      let result;
      try {
        result = await fetchWithTimeout(`https://${domain}`, { method: "HEAD", redirect: "manual" }, 7000);
      } catch {
        result = await fetchWithTimeout(`https://${domain}`, { method: "GET", redirect: "manual" }, 7000);
      }
      return { status: result.status, latency_ms: Date.now() - start, hsts_enabled: Boolean(result.headers.get("strict-transport-security")) };
    })(),
    (async () => {
      const result = await fetchWithTimeout(`http://${domain}`, { method: "HEAD", redirect: "manual" }, 7000);
      const location = result.headers.get("location") || "";
      return [301, 302, 307, 308].includes(result.status) && /^https:\/\/[^/]+/i.test(location);
    })(),
    (async () => {
      const { res, data: body } = await fetchJsonWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {}, 7000);
      if (!res.ok) return null;
      const event = Array.isArray(body.events) && body.events.find(item => item.eventAction === "expiration");
      return event?.eventDate || null;
    })(),
    (async () => {
      const url = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;
      const { res, data: rows } = await fetchJsonWithTimeout(url, {}, 7000);
      if (!res.ok) return null;
      if (!Array.isArray(rows)) return null;
      const validTos = rows.map(row => Date.parse(row.not_after)).filter(Number.isFinite);
      return validTos.length ? new Date(validTos.reduce((latest, value) => Math.max(latest, value), 0)).toISOString() : null;
    })(),
  ]);
  const http = checks[0].status === "fulfilled" ? checks[0].value : null;
  const redirect = checks[1].status === "fulfilled" ? checks[1].value : false;
  const rdap = checks[2].status === "fulfilled" ? checks[2].value : null;
  const cert = checks[3]?.status === "fulfilled" ? checks[3].value : null;
  return {
    domain,
    https_ok: Boolean(http && http.status > 0 && http.status < 500),
    status_code: http?.status ?? null,
    http_status: http?.status ?? null,
    latency_ms: http?.latency_ms ?? null,
    http_to_https_redirect: redirect,
    hsts_enabled: http?.hsts_enabled ?? false,
    domain_expiry_date: rdap,
    domain_expires_at: rdap,
    domain_days_left: rdap ? Math.ceil((Date.parse(rdap) - Date.now()) / 86400000) : null,
    ssl_estimate_valid_to: cert,
    ssl_estimate_days_left: cert ? Math.ceil((Date.parse(cert) - Date.now()) / 86400000) : null,
    http_error: checks[0].status === "rejected" ? "HTTPS request failed or timed out" : null,
    rdap_available: Boolean(rdap),
    certificate_estimate_available: Boolean(cert),
  };
}

async function badgeSvg(request, env, url) {
  const domain = normalizeDomain(url.searchParams.get("domain") || "");
  if (!validDomain(domain)) return jsonResponse(request, env, { error: "Enter a valid domain name" }, 400);
  let reachable = false;
  let latency = 0;
  const start = Date.now();
  try {
    let result;
    try {
      result = await fetchWithTimeout(`https://${domain}`, { method: "HEAD", redirect: "follow" }, 5000);
    } catch {
      result = await fetchWithTimeout(`https://${domain}`, { method: "GET", redirect: "follow" }, 5000);
    }
    reachable = result.status > 0 && result.status < 500;
    latency = Date.now() - start;
  } catch {
    reachable = false;
  }
  const right = reachable ? `HTTPS OK · ${latency}ms` : "DOWN";
  const rightWidth = right.length * 7 + 16;
  const totalWidth = 82 + rightWidth;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="KeepNudge: ${right}"><linearGradient id="b" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".7"/><stop offset=".1" stop-opacity=".1"/><stop offset=".9" stop-opacity=".3"/><stop offset="1" stop-opacity=".2"/></linearGradient><mask id="a"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></mask><g mask="url(#a)"><rect width="82" height="20" fill="#0f172a"/><rect x="82" width="${rightWidth}" height="20" fill="${reachable ? "#16a34a" : "#dc2626"}"/><rect width="${totalWidth}" height="20" fill="url(#b)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11"><text x="41" y="15" fill="#fff">KeepNudge</text><text x="${82 + rightWidth / 2}" y="15" fill="#fff">${right}</text></g></svg>`;
  return new Response(svg, { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=300", ...corsHeaders(request, env) } });
}

function supabaseHeaders(env, token, service = false) {
  const key = service ? env.SUPABASE_SERVICE_ROLE_KEY : env.SUPABASE_ANON_KEY;
  return {
    apikey: key,
    authorization: `Bearer ${service ? key : token}`,
    "content-type": "application/json",
  };
}

async function supabaseRequest(env, path, { method = "GET", token, service = false, body, prefer } = {}) {
  if (!env.SUPABASE_URL || !(service ? env.SUPABASE_SERVICE_ROLE_KEY : env.SUPABASE_ANON_KEY)) {
    throw new Error("Supabase Worker configuration is incomplete");
  }
  const headers = supabaseHeaders(env, token, service);
  if (prefer) headers.Prefer = prefer;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  let res;
  let text;
  try {
    res = await fetch(`${env.SUPABASE_URL.replace(/\/$/, "")}/rest/v1/${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    text = await res.text();
  } finally {
    clearTimeout(timeout);
  }
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = text; }
  }
  return { res, data };
}

async function authenticate(request, env) {
  const authorization = request.headers.get("Authorization")?.trim() || "";
  const token = /^Bearer\s+(\S+)$/i.exec(authorization)?.[1];
  if (!token) return null;
  const { res, data: user } = await fetchJsonWithTimeout(`${env.SUPABASE_URL.replace(/\/$/, "")}/auth/v1/user`, {
    headers: { apikey: env.SUPABASE_ANON_KEY, authorization: `Bearer ${token}` },
  }, 8000);
  if (!res.ok) return null;
  return user?.id ? { id: user.id, email: user.email, token } : null;
}

function parseDomainImports(body) {
  const raw = body?.domains;
  const inputs = typeof raw === "string"
    ? raw.split(/[,\r\n]+/)
    : Array.isArray(raw) ? raw.flatMap(item => typeof item === "string" ? item.split(/[,\r\n]+/) : [item]) : null;
  if (!inputs) return { domains: [], skipped: [], errors: [{ input: "", error: "domains must be an array or string" }] };
  const candidates = inputs.map(item => {
    const source = typeof item === "object" && item ? item.domain : item;
    return {
      input: source === null || source === undefined ? "" : String(source).trim(),
      domain: normalizeDomain(source),
      client_label: typeof item === "object" && item ? String(item.client_label || "").trim().slice(0, 120) : "",
    };
  }).filter(item => item.input);
  if (!candidates.length) {
    return { domains: [], skipped: [], errors: [{ input: "", error: "Provide at least one domain" }] };
  }
  if (candidates.length > 50) {
    return {
      domains: [],
      skipped: [],
      errors: [{ input: "", error: "Import is limited to 50 domains at a time" }],
    };
  }
  const domains = [];
  const skipped = [];
  const errors = [];
  const seen = new Set();
  for (const candidate of candidates) {
    if (!validDomain(candidate.domain)) {
      errors.push({ input: candidate.input, error: "Invalid domain format" });
    } else if (seen.has(candidate.domain)) {
      skipped.push({ domain: candidate.domain, reason: "duplicate_in_import" });
    } else {
      seen.add(candidate.domain);
      domains.push(candidate);
    }
  }
  return { domains, skipped, errors };
}

function planLimitMessage(profile) {
  return profile.plan === "free"
    ? "Free plan allows up to 5 domains. Upgrade to Pro for 50 domains."
    : "Pro plan allows up to 50 domains.";
}

async function handleBulkDomains(request, env, user) {
  let body;
  try { body = await request.json(); } catch {
    return jsonResponse(request, env, {
      added: [], skipped: [], errors: [{ input: "", error: "Invalid JSON" }],
    }, 400);
  }
  const parsed = parseDomainImports(body);
  if (parsed.errors.some(item => item.error === "Import is limited to 50 domains at a time")) {
    return jsonResponse(request, env, { added: [], skipped: parsed.skipped, errors: parsed.errors }, 400);
  }
  if (!parsed.domains.length) {
    return jsonResponse(request, env, { added: [], skipped: parsed.skipped, errors: parsed.errors });
  }
  const profile = await getProfile(env, user);
  if (!profile) return jsonResponse(request, env, { added: [], skipped: parsed.skipped, errors: parsed.errors, message: "Account profile not found" }, 404);
  const domainFilter = parsed.domains.map(item => `"${item.domain}"`).join(",");
  const [existingResult, matchingResult] = await Promise.all([
    supabaseRequest(env, `monitors?user_id=eq.${user.id}&select=id`, { token: user.token }),
    supabaseRequest(env, `monitors?user_id=eq.${user.id}&domain=in.(${domainFilter})&select=domain`, { token: user.token }),
  ]);
  if (!existingResult.res.ok || !matchingResult.res.ok) {
    return jsonResponse(request, env, {
      added: [], skipped: parsed.skipped, errors: parsed.errors, message: "Could not check the existing domain list",
    }, 502);
  }
  const currentCount = Array.isArray(existingResult.data) ? existingResult.data.length : 0;
  const existing = new Set((matchingResult.data || []).map(row => row.domain));
  const additions = parsed.domains.filter(item => {
    if (existing.has(item.domain)) {
      parsed.skipped.push({ domain: item.domain, reason: "already_monitored" });
      return false;
    }
    return true;
  });
  if (currentCount + additions.length > profile.domain_limit) {
    return jsonResponse(request, env, {
      added: [],
      skipped: [
        ...parsed.skipped,
        ...additions.map(item => ({ domain: item.domain, reason: "plan_limit" })),
      ],
      errors: parsed.errors,
      message: planLimitMessage(profile),
    }, 409);
  }
  if (!additions.length) {
    return jsonResponse(request, env, { added: [], skipped: parsed.skipped, errors: parsed.errors });
  }
  const { res, data } = await supabaseRequest(env, "monitors", {
    method: "POST",
    token: user.token,
    body: additions.map(item => ({ user_id: user.id, domain: item.domain, client_label: item.client_label })),
    prefer: "return=representation",
  });
  if (!res.ok) {
    const limitError = res.status === 409 || data?.code === "23514";
    return jsonResponse(request, env, {
      added: [],
      skipped: limitError
        ? [...parsed.skipped, ...additions.map(item => ({ domain: item.domain, reason: "plan_limit" }))]
        : parsed.skipped,
      errors: parsed.errors,
      message: limitError ? planLimitMessage(profile) : (data?.message || "Could not add domains"),
    }, limitError ? 409 : 502);
  }
  return jsonResponse(request, env, {
    added: (data || []).map(item => item.domain),
    skipped: parsed.skipped,
    errors: parsed.errors,
  });
}

async function getProfile(env, user, service = false) {
  const query = `profiles?user_id=eq.${encodeURIComponent(user.id)}&select=${PROFILE_FIELDS}&limit=1`;
  const { res, data } = await supabaseRequest(env, query, { token: user.token, service });
  if (!res.ok) throw new Error("Unable to load account profile");
  return Array.isArray(data) ? data[0] : null;
}

async function handleMonitors(request, env, user) {
  if (request.method === "GET") {
    const { res, data } = await supabaseRequest(env, `monitors?user_id=eq.${user.id}&select=${MONITOR_FIELDS}&order=created_at.desc`, { token: user.token });
    if (!res.ok) return jsonResponse(request, env, { error: "Could not load monitors" }, 502);
    return jsonResponse(request, env, data);
  }
  if (request.method === "POST") {
    return handleBulkDomains(request, env, user);
  }
  if (request.method === "DELETE") {
    const id = new URL(request.url).searchParams.get("id");
    if (!id || !/^[0-9a-f-]{36}$/i.test(id)) return jsonResponse(request, env, { error: "A valid monitor id is required" }, 400);
    const { res } = await supabaseRequest(env, `monitors?id=eq.${id}&user_id=eq.${user.id}`, {
      method: "DELETE", token: user.token,
    });
    if (!res.ok) return jsonResponse(request, env, { error: "Could not delete monitor" }, 502);
    return jsonResponse(request, env, { deleted: true });
  }
  if (request.method === "PATCH") {
    let body;
    try { body = await request.json(); } catch { return jsonResponse(request, env, { error: "Invalid JSON" }, 400); }
    const id = new URL(request.url).searchParams.get("id");
    if (!id || !/^[0-9a-f-]{36}$/i.test(id)) return jsonResponse(request, env, { error: "A valid monitor id is required" }, 400);
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        Object.keys(body).some(key => !["client_label", "is_active"].includes(key)) ||
        !Object.keys(body).length) {
      return jsonResponse(request, env, { error: "Only client_label and is_active can be updated" }, 400);
    }
    if (Object.hasOwn(body, "client_label") &&
        (typeof body.client_label !== "string" || body.client_label.length > 120)) {
      return jsonResponse(request, env, { error: "Client label must be 120 characters or fewer" }, 400);
    }
    if (Object.hasOwn(body, "is_active") && typeof body.is_active !== "boolean") {
      return jsonResponse(request, env, { error: "is_active must be a boolean" }, 400);
    }
    const { res, data } = await supabaseRequest(env, `monitors?id=eq.${id}&user_id=eq.${user.id}`, {
      method: "PATCH", token: user.token, body, prefer: "return=representation",
    });
    if (!res.ok) return jsonResponse(request, env, { error: data?.message || "Could not update monitor" }, 502);
    if (!data?.length) return jsonResponse(request, env, { error: "Monitor not found" }, 404);
    return jsonResponse(request, env, data[0]);
  }
  return jsonResponse(request, env, { error: "Method not allowed" }, 405);
}

async function handleSettings(request, env, user) {
  let body;
  try { body = await request.json(); } catch { return jsonResponse(request, env, { error: "Invalid JSON" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      !Object.hasOwn(body, "alert_email") || !Object.hasOwn(body, "slack_webhook_url")) {
    return jsonResponse(request, env, { error: "Both alert_email and slack_webhook_url are required" }, 400);
  }
  const email = body.alert_email === "" ? null : body.alert_email;
  const slack = body.slack_webhook_url === "" ? null : body.slack_webhook_url;
  if (email !== null && (typeof email !== "string" || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) {
    return jsonResponse(request, env, { error: "Enter a valid alert email" }, 400);
  }
  if (slack !== null) {
    let url;
    try { url = new URL(slack); } catch { return jsonResponse(request, env, { error: "Enter a valid Slack webhook URL" }, 400); }
    if (url.protocol !== "https:" || url.hostname !== "hooks.slack.com") {
      return jsonResponse(request, env, { error: "Slack URL must be an Incoming Webhook URL" }, 400);
    }
  }
  const { res, data } = await supabaseRequest(env, `profiles?user_id=eq.${user.id}`, {
    method: "PATCH", service: true,
    body: { alert_email: email, slack_webhook_url: slack, email: user.email },
    prefer: "return=representation",
  });
  if (!res.ok) return jsonResponse(request, env, { error: data?.message || "Could not update alert settings" }, 502);
  return jsonResponse(request, env, data?.[0] || { alert_email: email, slack_webhook_url: slack });
}

async function handleAlerts(request, env, user) {
  const { res, data } = await supabaseRequest(
    env, `alert_logs?user_id=eq.${user.id}&select=id,domain,channel,alert_type,threshold,status,message,error,attempted_at&order=attempted_at.desc&limit=50`,
    { token: user.token },
  );
  if (!res.ok) return jsonResponse(request, env, { error: "Could not load alert logs" }, 502);
  return jsonResponse(request, env, data);
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToHex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function hmacBase64Key(secret, message) {
  const raw = Uint8Array.from(atob(secret.replace(/^whsec_/, "")), char => char.charCodeAt(0));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToBase64(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}

async function verifyPaymentSignature(request, provider, rawBody, env) {
  if (provider === "razorpay") {
    const secret = env.RAZORPAY_WEBHOOK_SECRET;
    const signature = request.headers.get("x-razorpay-signature") || "";
    return Boolean(secret) && constantTimeEqual(await hmac(secret, rawBody), signature.toLowerCase());
  }
  const secret = env.DODO_WEBHOOK_SECRET;
  const signatureHeader = request.headers.get("webhook-signature") || "";
  if (!secret || !signatureHeader) return false;
  const id = request.headers.get("webhook-id");
  const standardTimestamp = request.headers.get("webhook-timestamp");
  if (id && standardTimestamp) {
    const timestamp = Number(standardTimestamp);
    if (!Number.isFinite(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > 300) return false;
    const signatures = signatureHeader.split(/\s+/).map(part => {
      const [version, signature] = part.split(",", 2);
      return version === "v1" ? signature : null;
    }).filter(Boolean);
    try {
      const expected = await hmacBase64Key(secret, `${id}.${standardTimestamp}.${rawBody}`);
      if (signatures.some(signature => constantTimeEqual(expected, signature))) return true;
    } catch {
      return false;
    }
  }
  const parts = Object.fromEntries(signatureHeader.split(",").map(part => part.trim().split("=", 2)));
  const timestamp = parts.t;
  const signature = parts.v1 || parts.signature;
  if (timestamp && Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const candidates = [rawBody];
  if (timestamp) candidates.unshift(`${timestamp}.${rawBody}`);
  for (const candidate of candidates) {
    if (constantTimeEqual(await hmac(secret, candidate), (signature || "").toLowerCase())) return true;
  }
  return false;
}

function paymentDetails(provider, event) {
  const data = event.data || event.payload || {};
  const entity = data.object || data.payment?.entity || data.subscription?.entity || data;
  const meta = entity.metadata || entity.notes || data.metadata || {};
  const eventId = event.id || event.event_id || event.eventId;
  const email = entity.customer?.email || entity.customer_email || entity.email || entity.notes?.email || meta.email;
  const userId = meta.user_id || meta.supabase_user_id;
  const plan = "pro";
  const isPaid = provider === "dodo"
    ? /payment\.succeeded|subscription\.(active|renewed)|payment\.captured/i.test(event.type || "")
    : /payment\.captured|subscription\.activated|subscription\.charged/i.test(event.event || "");
  return { eventId, email, userId, plan, isPaid, status: isPaid ? "active" : "inactive" };
}

async function handlePaymentWebhook(request, env) {
  const provider = new URL(request.url).searchParams.get("provider") ||
    (request.headers.has("x-razorpay-signature") ? "razorpay" : "dodo");
  if (!["dodo", "razorpay"].includes(provider)) return response({ error: "Unsupported provider" }, 400);
  const rawBody = await request.text();
  if (!await verifyPaymentSignature(request, provider, rawBody, env)) return response({ error: "Invalid webhook signature" }, 401);
  let event;
  try { event = JSON.parse(rawBody); } catch { return response({ error: "Invalid JSON" }, 400); }
  const details = paymentDetails(provider, event);
  if (!details.eventId || typeof details.eventId !== "string") return response({ error: "Missing event id" }, 400);
  const selector = details.userId
    ? `user_id=eq.${encodeURIComponent(details.userId)}`
    : details.email ? `email=eq.${encodeURIComponent(details.email)}` : null;
  if (details.isPaid && !selector) return response({ error: "Payment metadata must include user_id or email" }, 400);

  const insert = await supabaseRequest(env, "webhook_events", {
    method: "POST", service: true, body: { provider, event_id: details.eventId },
    prefer: "return=representation",
  });
  if (insert.res.status === 409 || (insert.res.ok && !insert.data?.length)) return response({ received: true, duplicate: true });
  if (!insert.res.ok) return response({ error: "Could not record webhook event" }, 502);
  if (!details.isPaid) return response({ received: true, ignored: true });

  const domainLimit = details.plan === "pro" ? 50 : 5;
  const update = await supabaseRequest(env, `profiles?${selector}`, {
    method: "PATCH", service: true,
    body: { plan: details.plan, domain_limit: domainLimit, subscription_status: details.status, payment_provider: provider },
    prefer: "return=representation",
  });
  if (!update.res.ok || !update.data?.length) {
    await supabaseRequest(env, `webhook_events?provider=eq.${provider}&event_id=eq.${encodeURIComponent(details.eventId)}`, {
      method: "DELETE", service: true,
    });
    if (!update.res.ok) return response({ error: "Could not update account plan" }, 502);
    return response({ error: "No matching account profile" }, 404);
  }
  return response({ received: true, upgraded: true, plan: details.plan });
}

async function handleRequest(request, env) {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  if (request.method === "GET" && url.pathname === "/api/health") {
    return jsonResponse(request, env, { ok: true, service: "certpulse-api" });
  }
  if (request.method === "GET" && url.pathname === "/api/badge") {
    return badgeSvg(request, env, url);
  }
  if ((request.method === "GET" || request.method === "POST") && url.pathname === "/api/free-check") {
    let domain = (url.searchParams.get("domain") || "").trim();
    if (request.method === "POST" && !domain) {
      try {
        const body = await request.json();
        domain = typeof body?.domain === "string" ? body.domain : "";
      } catch {
        return jsonResponse(request, env, { error: "Invalid JSON" }, 400);
      }
    }
    domain = normalizeDomain(domain);
    if (!validDomain(domain)) return jsonResponse(request, env, { error: "Enter a valid domain name without a protocol or path" }, 400);
    return jsonResponse(request, env, await freeCheck(domain));
  }
  if (request.method === "POST" && url.pathname === "/api/webhooks/payment") {
    return handlePaymentWebhook(request, env);
  }
  if (url.pathname.startsWith("/api/")) {
    let user;
    try { user = await authenticate(request, env); } catch {
      return jsonResponse(request, env, { error: "Could not verify session" }, 502);
    }
    if (!user) return jsonResponse(request, env, { error: "Sign in to continue" }, 401);
    try {
      if (url.pathname === "/api/domains/bulk") {
        return request.method === "POST"
          ? await handleBulkDomains(request, env, user)
          : jsonResponse(request, env, { error: "Method not allowed" }, 405);
      }
      if (url.pathname === "/api/monitors") return await handleMonitors(request, env, user);
      if (url.pathname === "/api/settings" && request.method === "PATCH") return await handleSettings(request, env, user);
      if (url.pathname === "/api/alerts" && request.method === "GET") return await handleAlerts(request, env, user);
      return jsonResponse(request, env, { error: "Not found" }, 404);
    } catch (error) {
      return jsonResponse(request, env, { error: error.message || "Request failed" }, 502);
    }
  }
  return jsonResponse(request, env, { error: "Not found" }, 404);
}

export default {
  fetch(request, env) {
    return handleRequest(request, env).catch(error =>
      jsonResponse(request, env, { error: error.message || "Unexpected service error" }, 500),
    );
  },
  async scheduled(_event, env, ctx) {
    ctx.waitUntil((async () => {
      const { res } = await supabaseRequest(env, "profiles?select=user_id&limit=1", { service: true });
      if (!res.ok) throw new Error(`Supabase keep-alive failed with HTTP ${res.status}`);
    })());
  },
};
