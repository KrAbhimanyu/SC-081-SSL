# CertPulse

CertPulse is a lean SC-081 SSL certificate, domain-expiry and uptime monitor for small web agencies and infrastructure teams. It uses a static HTML frontend, Cloudflare Worker API, Supabase, GitHub Actions and Resend; there are no runtime npm dependencies.

## Architecture and free-tier budget

| Component | Purpose | Free-tier deployment |
| --- | --- | --- |
| Cloudflare Pages | Static `public/` frontend | Free |
| Cloudflare Workers | Public checker, authenticated API, payment webhooks, daily Supabase keep-alive | Free |
| Supabase | Auth and Postgres database | Free |
| GitHub Actions | Node.js 20 checker every six hours | Free within included minutes |
| Resend | Email alerts | Free within included monthly sends |

The scheduled checker uses Node's `tls` module to read real peer certificates; a Cloudflare Worker cannot read a live peer certificate's expiry. The Worker free checker uses public RDAP and Certificate Transparency data and must not be treated as the paid monitor's live TLS check. Keep each service within its free-tier quotas; usage beyond those quotas may incur charges.

## 1. Create Supabase project and schema

1. Create a Supabase project on the Free plan and copy the Project URL, publishable key, and server-only secret/service-role key from **Project Settings → API Keys**.
2. Open **SQL Editor → New query**, paste the contents of [`supabase_schema.sql`](./supabase_schema.sql), and run it.
3. In **Authentication → Providers**, enable Email. Configure email confirmation as desired.
4. In **Authentication → URL Configuration**, add your Cloudflare Pages production URL to the allowed redirect URLs. Magic links return to the same page.
5. Keep the service-role key private. It bypasses RLS and is used only by the Worker and GitHub Actions secret store.

The schema creates the RLS policies and the signup profile trigger. `profiles` are readable by their owner but cannot be updated directly by a user; alert settings are saved through the Worker. Monitor inserts are also guarded by a database trigger so concurrent API requests cannot exceed the plan limit.

The current plans are Free (5 domains) and Pro (50 domains). Re-running the schema migrates existing Free profiles to 5 domains and existing paid `starter`/`agency` profiles to Pro with a 50-domain limit. Existing monitors are retained.

## 2. Configure and deploy the Cloudflare Worker

Install Wrangler if it is not already available:

```powershell
npm install --global wrangler
wrangler login
```

From the project root, add the Worker secrets. Enter each value when prompted:

```powershell
wrangler secret put SUPABASE_ANON_KEY
wrangler secret put SUPABASE_SERVICE_ROLE_KEY
wrangler secret put DODO_WEBHOOK_SECRET
wrangler secret put RAZORPAY_WEBHOOK_SECRET
```

`SUPABASE_URL` is configured as a non-secret variable in `wrangler.toml`. The payment secrets are only needed if enabling their webhooks. Deploy the Worker:

```powershell
wrangler deploy
```

The deployed URL will look like `https://certpulse-api.<your-subdomain>.workers.dev`. Test it:

```powershell
curl.exe https://certpulse-api.<your-subdomain>.workers.dev/api/health
curl.exe "https://certpulse-api.<your-subdomain>.workers.dev/api/free-check?domain=example.com"
```

After deploying Pages, replace `ALLOWED_ORIGIN = "*"` in `wrangler.toml` with your exact Pages origin, then run `wrangler deploy` again. The wildcard is convenient for initial local testing but should not be used in production.

### Payment webhooks (optional)

In the Dodo Payments dashboard, set the webhook URL to:

```text
https://certpulse-api.<your-subdomain>.workers.dev/api/webhooks/payment?provider=dodo
```

For Razorpay, use the same path with `?provider=razorpay`. Include the Supabase profile `user_id` or account email in the provider's payment metadata/notes. Configure the matching signing secret with Wrangler. The Worker verifies the signature, records `(provider, event_id)` for idempotency, and upgrades the profile to Pro after a successful supported payment event.

## 3. Configure and deploy Cloudflare Pages

1. In `public/index.html`, the Supabase Project URL and publishable key are already configured for this project. Replace `WORKER_URL` with the deployed Worker origin, without a trailing slash. Never put the server-only secret/service-role key in the browser.
2. At the top of the inline script, configure `PRO_PAYMENT_LINK_INR`, `PRO_PAYMENT_LINK_USD`, and `SUPPORT_EMAIL`. Leave payment links blank to direct customers to the support email until checkout links are ready.
3. In Cloudflare, select **Workers & Pages → Create → Pages → Connect to Git** and choose this repository.
4. Set the build command to blank/no build and the build output directory to `public`. Deploy.
5. Add the resulting Pages origin to Supabase **Authentication → URL Configuration** and update `ALLOWED_ORIGIN` in `wrangler.toml` to that exact origin before redeploying the Worker.

For local smoke-testing the static page, serve the `public` directory with any static file server. Authenticated API calls require the deployed Worker and configured Supabase project.

## 4. Set up Resend alerts

1. Create a Resend account and verify a sender domain.
2. Create an API key with permission to send email.
3. Use a sender address on the verified domain as `ALERT_FROM_EMAIL` in GitHub Actions secrets (for example `CertPulse <alerts@example.com>`).
4. Users can add their alert email and Slack Incoming Webhook URL in the dashboard. Slack webhook URLs are validated server-side and are never exposed in a public profile API.

## 5. Enable the six-hour monitor checker

In the GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret** and add:

| Secret | Value |
| --- | --- |
| `SUPABASE_URL` | Supabase Project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase service-role key |
| `RESEND_API_KEY` | Resend API key |
| `ALERT_FROM_EMAIL` | Verified sender, e.g. `CertPulse <alerts@example.com>` |

The workflow at `.github/workflows/daily-check.yml` runs `node scripts/checker_cron.js` on Node.js 20 at `0 */6 * * *`. You can also start it manually from **Actions → CertPulse monitor checks → Run workflow**. The first automatic run may be delayed by GitHub Actions scheduling.

For a local check, copy `.env.example` to `.env` and set the variables in your PowerShell session (do not commit `.env`):

```powershell
$env:SUPABASE_URL = "https://gogeavhylkkidmerzccf.supabase.co"
$env:SUPABASE_SERVICE_ROLE_KEY = "YOUR_SERVICE_ROLE_KEY"
$env:RESEND_API_KEY = "YOUR_RESEND_API_KEY"
$env:ALERT_FROM_EMAIL = "CertPulse <alerts@example.com>"
node scripts/checker_cron.js
```

The checker makes one TLS handshake, an RDAP lookup and an HTTPS GET with up to two retries per active domain. It isolates per-domain failures, waits three seconds between uptime retries, and sends threshold alerts at 30, 14, 7, 2 and 0 days remaining. A renewal beyond 35 days resets the corresponding alert threshold.

Expiry alert delivery reserves a unique `(domain_id, alert_type, threshold_days, expiry_date, channel)` log entry before contacting email or Slack providers. The database unique index suppresses duplicate deliveries across overlapping or repeated six-hour runs.

## API summary

- `GET /api/health`
- `GET /api/free-check?domain=example.com`
- `GET|POST|PATCH|DELETE /api/monitors` (authenticated; delete/update use `?id=<monitor-id>`)
- `POST /api/domains/bulk` (authenticated; up to 50 comma- or newline-separated domain inputs)
- `PATCH /api/settings` (authenticated; alert email and Slack webhook)
- `GET /api/alerts` (authenticated; latest 50 attempts)
- `POST /api/webhooks/payment?provider=dodo|razorpay` (signed provider webhook)
- Worker scheduled event: daily Supabase keep-alive at 03:00 UTC

The bulk import endpoint derives the owner exclusively from the verified Supabase access token, normalizes URLs/domains, and enforces the Free 5 / Pro 50 total-domain limit. Protected Worker APIs validate bearer tokens with Supabase Auth; the free checker is public and the payment webhook uses provider HMAC verification.

## Manual dashboard steps still required

- Create the Supabase project, run the schema, and configure email auth/redirect URLs.
- Add Worker secrets and deploy with Wrangler.
- Set the Worker URL and optional payment/support links in the frontend, then deploy the `public` folder to Pages.
- Restrict the Worker CORS origin to the deployed Pages URL and redeploy.
- Verify a Resend sender and add the GitHub Actions secrets; enable Actions and run the workflow once.
- Optionally configure payment-provider webhooks and secrets; no checkout UI is included in this MVP.
