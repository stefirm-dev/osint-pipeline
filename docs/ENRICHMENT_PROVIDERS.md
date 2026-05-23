# Enrichment Providers — DiogeNIS2 OSINT Pipeline

This document covers the six optional enrichment modules added to the pipeline.
All enrichment is passive, read-only, and runs only against data already
collected from the target domain. No module attempts to authenticate to,
exploit, or actively probe the target infrastructure.

Authorization requirements are unchanged: every scan requires `--authorized-by`.

---

## Module Summary

| Module | Purpose | API key required | Default |
|---|---|---|---|
| `email_security` | SPF, DMARC, MTA-STS, TLS-RPT, BIMI | No | Runs automatically |
| `web_security` | HTTPS, security headers, TLS cert expiry | No | Runs automatically |
| `admin_panels` | Exposed admin/login path detection | No | Runs automatically |
| `leakcheck` | Credential exposure per discovered email | Yes (`LEAKCHECK_API_KEY`) | Skipped if no key |
| `urlscan` | Domain scan history from urlscan.io | No (optional key) | Runs automatically |
| `greynoise` | IP reputation and noise context | Yes (`GREYNOISE_API_KEY`) | Skipped if no key |

---

## email_security

**Purpose:** Checks the primary domain's email security posture via DNS.

**Records checked:**
- `TXT` at the apex domain — SPF record presence and permissiveness
- `TXT` at `_dmarc.<domain>` — DMARC presence, policy, `rua`/`ruf` recipients
- `TXT` at `_mta-sts.<domain>` — MTA-STS presence
- `TXT` at `_smtp._tls.<domain>` — TLS-RPT presence
- `TXT` at `default._bimi.<domain>` — BIMI presence

**Behavior:**
- Always runs (not conditional on an API key).
- Uses `dnspython`. DNS timeouts and missing records are handled gracefully.
- NXDOMAIN / NoAnswer → field is `False` or `None`, no exception.
- DNS resolver errors (e.g., `NoNameservers`, timeout) → `RuntimeError` → `failed` module status.
- No writes, no authenticated queries.

**Findings produced:**
- HIGH: DMARC absent or `p=none` with no RUA; SPF `+all` (unrestricted relay).
- MEDIUM: SPF absent or `~all`; DMARC `p=none` with RUA.
- LOW / INFO: MTA-STS or TLS-RPT absent.

**Skip flag:** None — disable by removing email addresses from scope if needed.

---

## web_security

**Purpose:** Checks HTTP/HTTPS posture for discovered hosts.

**Checks performed per host:**
- HTTPS availability (GET with TLS verification)
- HTTP → HTTPS redirect behavior
- Presence of security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- TLS certificate expiry via `ssl.create_default_context()`

**Behavior:**
- Runs automatically unless `--skip-web-checks` is passed.
- Hosts are drawn from Subfinder and theHarvester output.
- Limited to `--web-check-limit` hosts (default 50).
- One GET request per host, no crawling, no authentication, no form submission.
- Hosts unreachable on both HTTPS and HTTP are silently skipped.

**Findings produced:**
- HIGH: TLS certificate expired.
- MEDIUM: HTTPS unavailable; HTTP does not redirect to HTTPS; certificate expires within 30 days.
- LOW: HSTS missing; CSP missing; X-Frame-Options missing; X-Content-Type-Options missing.

**Skip flag:** `--skip-web-checks`

---

## admin_panels

**Purpose:** Checks whether common administrative paths are publicly reachable.

**Paths checked:**
```
/wp-admin, /wp-login.php, /admin, /login, /cpanel, /phpmyadmin,
/webmail, /owa, /remote, /vpn, /grafana, /kibana, /jenkins
```

**Behavior:**
- Runs automatically unless `--skip-admin-panel-checks` is passed.
- One GET request per (host, path) pair — no wordlists, no recursion, no authentication attempt, no brute force.
- HTTP 200, 401, and 403 are considered "exposed" (the path exists and responds).
- HTTP 404 and connection failures are silently ignored.
- Hosts are the same pool as `web_security`, limited to `--web-check-limit`.

**Findings produced:**
- HIGH: phpMyAdmin, Jenkins, Kibana, Grafana, or cPanel detected.
- MEDIUM: Generic admin/login paths detected.

**Skip flag:** `--skip-admin-panel-checks`

---

## leakcheck

**Purpose:** Checks discovered email addresses against the LeakCheck credential exposure database.

**API:** LeakCheck API v2 — `https://leakcheck.io/api/v2/query/{email}`

**Behavior:**
- Skipped automatically if no emails were discovered by theHarvester.
- Skipped if `--skip-leakcheck` is passed.
- Skipped if no API key is available (no `--leakcheck-api-key` flag and no `LEAKCHECK_API_KEY` env var).
- Raises `RuntimeError` (→ `failed` module status) on 401, 403, or 429.
- Per-email failures (network error, malformed JSON) are logged and skipped — partial results are retained.

**Secret handling:**
- Raw passwords and hash values from API responses are **never stored** in `CredentialExposureRecord`.
- `contains_password` and `contains_hash` boolean flags indicate presence; raw values are discarded.
- Evidence summaries in findings do not contain credential values.
- The generated PDF report does not expose raw credentials.

**Commercial / licensing caveat:**
LeakCheck is a commercial service. The free tier allows limited queries; paid
tiers unlock full breach history. Confirm your subscription tier covers the
volume of email addresses in a given engagement before running. Do not
distribute LeakCheck API keys and do not share API responses beyond the
authorized client engagement.

**Findings produced:**
- HIGH: Email address found in credential breach with password hash or plaintext indicator.
- MEDIUM: Email address found in breach without credential data.

**Skip flag:** `--skip-leakcheck`  
**Env var:** `LEAKCHECK_API_KEY`  
**CLI flag:** `--leakcheck-api-key`

---

## urlscan

**Purpose:** Retrieves historical scan results for the target domain from urlscan.io.

**API:** urlscan.io search — `https://urlscan.io/api/v1/search/?q=domain:{domain}`

**Critical behavior constraint:**
- This module **only searches** existing scan history. It **never submits** URLs to urlscan.io.
- Submitting a URL to urlscan.io creates a public scan that is visible to third parties. This module explicitly does not do that.
- All calls use the search endpoint only. The submit endpoint (`/api/v1/scan/`) is never called.

**Behavior:**
- Runs unless `--skip-urlscan` is passed.
- An API key is optional: unauthenticated search works at a lower rate limit. Providing a key (via `--urlscan-api-key` or `URLSCAN_API_KEY`) increases the search quota.
- Raises `RuntimeError` (→ `failed` module status) on 401, 403, 429, 500, or timeout.

**Findings produced:**
- HIGH: Domain scan shows malicious verdict.
- MEDIUM: Domain scan shows suspicious verdict.

**Skip flag:** `--skip-urlscan`  
**Env var:** `URLSCAN_API_KEY` (optional)  
**CLI flag:** `--urlscan-api-key` (optional)

---

## greynoise

**Purpose:** Checks discovered public IP addresses for noise classification and threat reputation.

**API:** GreyNoise Community API — `https://api.greynoise.io/v3/community/{ip}`

**Behavior:**
- Skipped if no public IPs were collected.
- Skipped if `--skip-greynoise` is passed.
- Skipped if no API key is available (no `--greynoise-api-key` flag and no `GREYNOISE_API_KEY` env var).
- HTTP 404 from the API means the IP is unknown to GreyNoise — silently skipped (not a finding).
- Raises `RuntimeError` (→ `failed` module status) on 401, 403, or 429.
- Per-IP failures (network error, malformed JSON) are logged and skipped — partial results are retained.

**Findings produced:**
- HIGH: IP classified as `malicious`.
- MEDIUM: IP classified as `noise` (internet background radiation).
- INFO: IP classified as `benign` RIOT (Rule-It-OuT, known infrastructure).

**Skip flag:** `--skip-greynoise`  
**Env var:** `GREYNOISE_API_KEY`  
**CLI flag:** `--greynoise-api-key`

---

## API key policy

All API-key-dependent modules follow the same pattern:

1. CLI flag takes precedence.
2. Environment variable is the fallback.
3. If neither is present, the module is **skipped** (not failed). The report reflects the skip.
4. The skip reason is visible in the Module Execution Status table in the PDF.

**Never pass API keys as positional arguments or log them.** Use environment
variables or a `.env.local` file (ignored by git). See README.md for the full
secrets policy.

---

## Web check limit

Both `web_security` and `admin_panels` share the same host pool and the same
`--web-check-limit` cap (default 50). For engagements with many discovered
subdomains, reduce the limit or use `--skip-web-checks` /
`--skip-admin-panel-checks` if the check volume is not appropriate.

---

## Example usage

Run all enrichment with API keys from environment:

```bash
.venv/bin/osint-recon scan \
  --domain example.com \
  --authorized-by "Written authorization from Example Org, 2026-05-23" \
  --output output/example-enriched
```

Skip all optional API-key modules explicitly:

```bash
.venv/bin/osint-recon scan \
  --domain example.com \
  --authorized-by "..." \
  --skip-leakcheck \
  --skip-greynoise \
  --output output/example-no-api
```

Limit web checks to 10 hosts:

```bash
.venv/bin/osint-recon scan \
  --domain example.com \
  --authorized-by "..." \
  --web-check-limit 10 \
  --output output/example-limited
```

Skip admin panel detection entirely:

```bash
.venv/bin/osint-recon scan \
  --domain example.com \
  --authorized-by "..." \
  --skip-admin-panel-checks \
  --output output/example-no-admin-scan
```
