import { connect as tlsConnect } from "node:tls";
import { pathToFileURL } from "node:url";

const SUPABASE_URL = process.env.SUPABASE_URL?.replace(/\/$/, "");
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const RESEND_API_KEY = process.env.RESEND_API_KEY;
const ALERT_FROM_EMAIL = process.env.ALERT_FROM_EMAIL || "CertPulse <alerts@certpulse.example>";
const THRESHOLDS = [30, 14, 7, 2, 0];

const serviceHeaders = {
  apikey: SERVICE_KEY,
  authorization: `Bearer ${SERVICE_KEY}`,
  "content-type": "application/json",
};

async function fetchTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal, redirect: "follow" });
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchJsonTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal, redirect: "follow" });
    const text = await response.text();
    return { response, data: text ? JSON.parse(text) : null };
  } finally {
    clearTimeout(timeout);
  }
}

async function supabase(path, options = {}) {
  const { response: res, data } = await fetchJsonTimeout(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...options,
    headers: { ...serviceHeaders, ...(options.headers || {}) },
  }, 12000);
  if (!res.ok) throw new Error(`Supabase HTTP ${res.status}: ${typeof data === "string" ? data : JSON.stringify(data)}`);
  return data;
}

function validDomain(domain) {
  return typeof domain === "string" &&
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain);
}

function daysUntil(value) {
  if (!value) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? Math.ceil((time - Date.now()) / 86400000) : null;
}

function readCertificate(domain) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = tlsConnect({ host: domain, port: 443, servername: domain, rejectUnauthorized: false });
    const timeout = setTimeout(() => finish(new Error("TLS connection timed out")), 8000);
    function finish(error, certificate) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      socket.destroy();
      if (error) reject(error);
      else resolve(certificate);
    }
    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate();
        if (!cert || !cert.valid_to) return finish(new Error("Peer certificate was not available"));
        finish(null, { valid_to: cert.valid_to, issuer: cert.issuer?.O || cert.issuer?.CN || null });
      } catch (error) {
        finish(error);
      }
    });
    socket.once("error", error => finish(error));
  });
}

async function lookupRdap(domain) {
  const { response, data: body } = await fetchJsonTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
  if (!response.ok) throw new Error(`RDAP returned HTTP ${response.status}`);
  const expiration = Array.isArray(body.events) &&
    body.events.find(item => item.eventAction === "expiration")?.eventDate;
  if (!expiration || !Number.isFinite(Date.parse(expiration))) throw new Error("RDAP expiry event not found");
  return new Date(expiration).toISOString();
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function checkUptime(domain) {
  let lastError = "HTTPS request failed";
  let status = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) await delay(3000);
    try {
      const response = await fetchTimeout(`https://${domain}`, { method: "GET" }, 8000);
      status = response.status;
      if (response.body) await response.body.cancel().catch(() => {});
      if (response.status < 500) return { is_up: true, http_status: status, error: null };
      lastError = `HTTP ${response.status}`;
    } catch (error) {
      lastError = error.name === "AbortError" ? "HTTPS request timed out" : error.message;
    }
  }
  return { is_up: false, http_status: status, error: lastError };
}

function nextThreshold(days) {
  if (days === null || days > 30) return null;
  if (days <= 0) return 0;
  return THRESHOLDS.slice(0, -1).find(threshold => days <= threshold) ?? null;
}

function shouldAlert(days, previousThreshold) {
  const threshold = nextThreshold(days);
  return threshold !== null && threshold !== previousThreshold ? threshold : null;
}

async function sendEmail(profile, monitor, type, threshold, days) {
  if (!profile.alert_email) {
    return { status: "skipped", error: "No alert email configured" };
  }
  if (!RESEND_API_KEY) return { status: "failed", error: "RESEND_API_KEY is not configured" };
  const title = type === "ssl" ? "SSL certificate" : type === "domain" ? "Domain registration" : "Uptime";
  const subject = type === "uptime"
    ? `${monitor.domain} is down`
    : `${title} alert: ${monitor.domain} (${days} days remaining)`;
  const text = type === "uptime"
    ? `CertPulse could not reach https://${monitor.domain} after three attempts. Last error: ${monitor.last_error || "Unknown"}`
    : `The ${title.toLowerCase()} for ${monitor.domain} expires in ${days} day(s). Please renew it before service is affected.`;
  try {
    const response = await fetchTimeout("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "content-type": "application/json" },
      body: JSON.stringify({ from: ALERT_FROM_EMAIL, to: [profile.alert_email], subject, text }),
    });
    if (!response.ok) return { status: "failed", error: `Resend HTTP ${response.status}` };
    return { status: "sent", message: subject };
  } catch (error) {
    return { status: "failed", error: error.message };
  }
}

async function sendSlack(profile, monitor, type, threshold, days) {
  if (!profile.slack_webhook_url) return { status: "skipped", error: "No Slack webhook configured" };
  try {
    const text = type === "uptime"
      ? `:red_circle: *${monitor.domain} is down.* ${monitor.last_error || ""}`
      : `:warning: *${monitor.domain}* ${type === "ssl" ? "SSL certificate" : "domain"} expires in *${days} day(s)* (threshold ${threshold}).`;
    const response = await fetchTimeout(profile.slack_webhook_url, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text }),
    });
    if (!response.ok) return { status: "failed", error: `Slack HTTP ${response.status}` };
    return { status: "sent", message: text };
  } catch (error) {
    return { status: "failed", error: error.message };
  }
}

export async function reserveAlertAttempt(monitor, channel, type, threshold, expiryDate) {
  const conflictFields = "domain_id,alert_type,threshold_days,expiry_date,channel";
  const url = `${SUPABASE_URL}/rest/v1/alert_logs?on_conflict=${encodeURIComponent(conflictFields)}`;
  const response = await fetchJsonTimeout(url, {
    method: "POST",
    headers: {
      ...serviceHeaders,
      Prefer: "resolution=ignore-duplicates,return=representation",
    },
    body: JSON.stringify({
      user_id: monitor.user_id,
      domain_id: monitor.id,
      monitor_id: monitor.id,
      domain: monitor.domain,
      channel,
      alert_type: type,
      threshold,
      threshold_days: threshold,
      expiry_date: expiryDate,
      status: "pending",
    }),
  }, 12000);
  if (response.response.status === 409) return null;
  if (!response.response.ok) {
    throw new Error(`Could not reserve alert log (HTTP ${response.response.status})`);
  }
  return Array.isArray(response.data) ? response.data[0] || null : null;
}

async function updateAlertAttempt(id, result) {
  await supabase(`alert_logs?id=eq.${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { Prefer: "return=minimal" },
    body: JSON.stringify({
      status: result.status,
      message: result.message || null,
      error: result.error || null,
    }),
  });
}

export async function sendAndLog(profile, monitor, type, threshold, days, expiryDate) {
  const attempts = [
    ["email", () => sendEmail(profile, monitor, type, threshold, days)],
    ["slack", () => sendSlack(profile, monitor, type, threshold, days)],
  ];
  await Promise.all(attempts.map(async ([channel, promise]) => {
    let reservation;
    try {
      reservation = await reserveAlertAttempt(monitor, channel, type, threshold, expiryDate);
    } catch (error) {
      console.error(`[${monitor.domain}] ${channel} alert was not sent because deduplication could not be verified: ${error.message}`);
      return;
    }
    if (!reservation) {
      console.log(`[${monitor.domain}] Duplicate ${channel} ${type} alert suppressed.`);
      return;
    }
    let result;
    try { result = await promise(); } catch (error) { result = { status: "failed", error: error.message }; }
    try {
      await updateAlertAttempt(reservation.id, result);
    } catch (error) {
      console.error(`[${monitor.domain}] Could not update ${channel} ${type} attempt: ${error.message}`);
    }
  }));
}

async function processMonitor(monitor, profiles) {
  if (!validDomain(monitor.domain)) {
    console.error(`[${monitor.domain}] Invalid domain in monitor record; skipping checks.`);
    return;
  }
  const profile = profiles.get(monitor.user_id);
  const [certificateResult, domainResult, uptime] = await Promise.allSettled([
    readCertificate(monitor.domain),
    lookupRdap(monitor.domain),
    checkUptime(monitor.domain),
  ]);
  const certificate = certificateResult.status === "fulfilled" ? certificateResult.value : null;
  const domainExpiry = domainResult.status === "fulfilled" ? domainResult.value : null;
  const uptimeResult = uptime.status === "fulfilled"
    ? uptime.value : { is_up: false, http_status: null, error: uptime.reason?.message || "Uptime check failed" };
  const sslDays = certificate ? daysUntil(certificate.valid_to) : null;
  const domainDays = domainExpiry ? daysUntil(domainExpiry) : null;
  const now = new Date().toISOString();
  const update = {
    ssl_valid_to: certificate?.valid_to ? new Date(certificate.valid_to).toISOString() : null,
    ssl_days_left: sslDays,
    ssl_issuer: certificate?.issuer || null,
    domain_expires_at: domainExpiry,
    domain_days_left: domainDays,
    http_status: uptimeResult.http_status,
    is_up: uptimeResult.is_up,
    last_error: uptimeResult.is_up ? null : uptimeResult.error,
    last_checked_at: now,
  };
  const sslReset = sslDays !== null && sslDays > 35;
  const domainReset = domainDays !== null && domainDays > 35;
  const sslThreshold = shouldAlert(sslDays, monitor.last_ssl_alert_threshold);
  const domainThreshold = shouldAlert(domainDays, monitor.last_domain_alert_threshold);
  if (sslReset) update.last_ssl_alert_threshold = null;
  else if (sslThreshold !== null) update.last_ssl_alert_threshold = sslThreshold;
  if (domainReset) update.last_domain_alert_threshold = null;
  else if (domainThreshold !== null) update.last_domain_alert_threshold = domainThreshold;

  const isNewDowntime = !uptimeResult.is_up &&
    (!monitor.last_downtime_alert_at || Date.now() - Date.parse(monitor.last_downtime_alert_at) >= 6 * 60 * 60 * 1000);
  if (isNewDowntime) update.last_downtime_alert_at = now;
  try {
    await supabase(`monitors?id=eq.${encodeURIComponent(monitor.id)}`, {
      method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify(update),
    });
  } catch (error) {
    console.error(`[${monitor.domain}] Could not save check results: ${error.message}`);
    return;
  }

  if (!profile) {
    console.error(`[${monitor.domain}] No profile found for ${monitor.user_id}; results saved without alerts.`);
    return;
  }
  if (sslThreshold !== null) {
    const expiryDate = update.ssl_valid_to?.slice(0, 10) || null;
    await sendAndLog(profile, { ...monitor, last_error: update.last_error }, "ssl", sslThreshold, sslDays, expiryDate);
  }
  if (domainThreshold !== null) {
    const expiryDate = update.domain_expires_at?.slice(0, 10) || null;
    await sendAndLog(profile, { ...monitor, last_error: update.last_error }, "domain", domainThreshold, domainDays, expiryDate);
  }
  if (isNewDowntime) await sendAndLog(profile, { ...monitor, last_error: update.last_error }, "uptime", null, null, null);
  console.log(`[${monitor.domain}] SSL=${sslDays ?? "unknown"}d domain=${domainDays ?? "unknown"}d up=${uptimeResult.is_up}`);
}

async function main() {
  if (!SUPABASE_URL || !SERVICE_KEY) {
    throw new Error("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required.");
  }
  const monitors = [];
  const monitorQuery = "monitors?is_active=eq.true&select=id,user_id,domain,client_label,ssl_valid_to,ssl_days_left,ssl_issuer,domain_expires_at,domain_days_left,http_status,is_up,last_error,last_checked_at,last_ssl_alert_threshold,last_domain_alert_threshold,last_downtime_alert_at";
  for (let offset = 0; ; offset += 500) {
    const page = await supabase(monitorQuery, {
      headers: { Range: `${offset}-${offset + 499}`, "Range-Unit": "items" },
    });
    if (!Array.isArray(page)) throw new Error("Supabase returned an invalid monitor list");
    monitors.push(...page);
    if (page.length < 500) break;
  }
  const userIds = [...new Set(monitors.map(monitor => monitor.user_id).filter(Boolean))];
  const profiles = new Map();
  for (let offset = 0; offset < userIds.length; offset += 500) {
    const batch = userIds.slice(offset, offset + 500);
    try {
      const data = await supabase(`profiles?user_id=in.(${batch.map(encodeURIComponent).join(",")})&select=user_id,alert_email,slack_webhook_url`);
      for (const profile of data || []) profiles.set(profile.user_id, profile);
    } catch (error) {
      console.error(`Could not load profile batch at offset ${offset}: ${error.message}`);
    }
  }
  console.log(`Checking ${monitors.length} active monitor(s).`);
  for (const monitor of monitors) {
    try {
      await processMonitor(monitor, profiles);
    } catch (error) {
      console.error(`[${monitor.domain || "unknown"}] Check failed: ${error.stack || error.message}`);
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error(`Fatal checker error: ${error.stack || error.message}`);
    process.exitCode = 1;
  });
}
