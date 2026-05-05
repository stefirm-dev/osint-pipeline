## Design Philosophy

> **Scope note:** This document is the original design. The Python pipeline
> is the chosen implementation path.  n8n sections below (from line ~400)
> are historical context only and OUT OF SCOPE for implementation.  For
> current build status, phase completion, and locked decisions, see
> ``HANDOFF.md`` in the repo root.

You're building a **reconnaissance automation wrapper**, not a product. The goal is:

- Input a client domain → run multiple tools → merge results → generate a professional report
- Modular: each tool is its own module, so you can add/remove tools without breaking the pipeline
- Reproducible: same domain in → same structured output every time
- Fast enough to run during a 2-hour engagement window

## Architecture Overview

text

```text
┌─────────────┐
│  INPUT      │  ← client_domain (e.g., "acme-logistics.ro")
└──────┬──────┘
       │
       ▼
┌─────────────────────────────────────────┐
│         RECONNAISSANCE MODULES          │
│                                         │
│  ┌───────────┐  ┌───────────────────┐   │
│  │ Subdomain │  │ Email Harvesting  │   │
│  │ Enum      │  │ (theHarvester)    │   │
│  │(Subfinder)│  └───────────────────┘   │ 
│  └───────────┘                          │
│  ┌───────────┐  ┌───────────────────┐   │
│  │ Port/Svc  │  │ Credential Leak   │   │
│  │ Discovery │  │ Check (HIBP API / │   │
│  │ (Shodan)  │  │ LeakCheck)        │   │
│  └───────────┘  └───────────────────┘   │
│  ┌───────────┐  ┌───────────────────┐   │
│  │ DNS Recon  │  │ Certificate       │  │
│  │ (dnspython)│  │ Transparency      │  │
│  └───────────┘   │ (crt.sh API)      │  │
│                  └───────────────────┘  │
│  ┌───────────────────────────────────   │
│  │ Tech Fingerprinting          │   │
│  │ (ProjectDiscovery httpx)     │   │
│  └───────────────────────────────────┘  │
└──────────────┬──────────────────────────┘
               │
               ▼
┌──────────────────────┐
│  DATA AGGREGATOR     │  ← merges all module outputs into one JSON
│  + DEDUPLICATION     │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│  RISK SCORER         │  ← assigns severity (Critical/High/Medium/Low/Info)
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│  REPORT GENERATOR    │  ← Jinja2 template → HTML → PDF (WeasyPrint)
└──────────────────────┘
```

## Module-by-Module Breakdown

### Module 1: Subdomain Enumeration

**Tool:** Subfinder (CLI, called from Python via subprocess)  
**Why Subfinder:** Fast, passive, good coverage, doesn't touch the target directly (no liability)  
**What it finds:** Subdomains like dev.acme.ro, staging.acme.ro, vpn.acme.ro, old-portal.acme.ro  
**Business value to client:** Shadow IT, forgotten development servers, exposed internal tools

python

```python
# Pseudocode — you'll refine this
import subprocess
import json

def run_subfinder(domain: str) -> list[str]:
    result = subprocess.run(
        ["subfinder", "-d", domain, "-silent", "-json"],
        capture_output=True, text=True
    )
    subdomains = []
    for line in result.stdout.strip().split("\n"):
        if line:
            data = json.loads(line)
            subdomains.append(data.get("host", ""))
    return list(set(subdomains))
```

### Module 2: Email Harvesting

**Tool:** theHarvester (CLI via subprocess)  
**What it finds:** Employee email addresses from public sources (Google, Bing, LinkedIn, etc.)  
**Business value:** Shows what an attacker can gather for spear-phishing — feeds directly into Stage 1 Employee Resilience Test upsell

python

```python
def run_theharvester(domain: str) -> dict:
    result = subprocess.run(
        ["theHarvester", "-d", domain, "-b", "google,bing,linkedin",
         "-f", "/tmp/harvest_output"],
        capture_output=True, text=True
    )
    # Parse the XML/JSON output file
    # Return {"emails": [...], "hosts": [...]}
```

### Module 3: Port & Service Discovery

**Tool:** Shodan API (Python library shodan)  
**Why Shodan:** Passive — it scans the internet continuously; you're just querying their database, not scanning the client yourself. **This is important for liability** — you never touch the client's infrastructure directly.  
**What it finds:** Open ports (RDP, SSH, SMB), service versions, known CVEs  
**Business value:** "Your RDP is open to the internet" is an instant conversation-stopper for any business owner

python

```python
import shodan

def run_shodan(domain: str, api_key: str) -> list[dict]:
    api = shodan.Shodan(api_key)
    results = []
    try:
        query = f"hostname:{domain}"
        for result in api.search_cursor(query):
            results.append({
                "ip": result["ip_str"],
                "port": result["port"],
                "service": result.get("product", "Unknown"),
                "version": result.get("version", ""),
                "vulns": list(result.get("vulns", {}).keys()),
                "last_seen": result.get("timestamp", "")
            })
    except shodan.APIError as e:
        print(f"Shodan error: {e}")
    return results
```

**Cost:** Shodan membership — the freelancer plan is ~$69/month (or use the free tier with limited queries to start, then upgrade when you have paying clients). You can also buy a one-time academic/lifetime license for cheaper.

### Module 4: Credential Leak Check

**Tool:** Have I Been Pwned API (for domain search — requires a paid API key, ~$3.50/month) + optionally LeakCheck API  
**What it finds:** Employee email addresses that appear in known data breaches  
**Business value:** Absolute "shock value" — _"Trei angajați ai dumneavoastră au parole compromise din breach-ul X"_

python

```python
import requests

def check_hibp_domain(domain: str, api_key: str) -> list[dict]:
    # HIBP domain search requires enterprise/paid API
    headers = {"hibp-api-key": api_key}
    url = f"https://haveibeenpwned.com/api/v3/breaches"
    # Note: domain search works differently — 
    # you'd check each harvested email individually
    results = []
    # For each email found by theHarvester:
    #   GET /api/v3/breachedaccount/{email}
    #   Record which breaches they appear in
    return results
```

> **Practical note:** HIBP's API rate limits are strict. For a small engagement (checking 20–50 emails), the free tier works. For larger domains, you'll want the paid subscription.

### Module 5: DNS Reconnaissance

**Tool:** dnspython (pure Python library)  
**What it finds:** MX records (email provider), TXT records (SPF/DKIM/DMARC configuration), NS records, any interesting CNAME chains  
**Business value:** Missing DMARC = email spoofing possible = "anyone can send emails pretending to be your company"

python

```python
import dns.resolver

def run_dns_recon(domain: str) -> dict:
    records = {}
    for rtype in ["A", "MX", "TXT", "NS", "CNAME"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            records[rtype] = []
    
    # Parse SPF/DKIM/DMARC specifically
    records["has_spf"] = any("v=spf1" in txt for txt in records.get("TXT", []))
    records["has_dmarc"] = check_dmarc(domain)
    return records

def check_dmarc(domain: str) -> bool:
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        return any("v=DMARC1" in str(r) for r in answers)
    except:
        return False
```

### Module 6: Certificate Transparency

**Tool:** crt.sh (free API, no key needed)  
**What it finds:** All SSL certificates ever issued for a domain — reveals subdomains, internal hostnames, sometimes staging/dev environments  
**Business value:** Complements Subfinder; catches things Subfinder misses

python

```python
import requests

def run_crtsh(domain: str) -> list[str]:
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    response = requests.get(url, timeout=30)
    if response.status_code == 200:
        entries = response.json()
        names = set()
        for entry in entries:
            for name in entry.get("name_value", "").split("\n"):
                names.add(name.strip())
        return sorted(names)
    return []
```

### Module 7: Technology Fingerprinting

**Tool:** httpx (CLI tool by ProjectDiscovery) or manual header analysis  
**What it finds:** Web server type, CMS (WordPress, etc.), frameworks, outdated libraries  
**Business value:** "You're running WordPress 5.2 — that version has 47 known vulnerabilities"

## Data Aggregation & Risk Scoring

All modules output dicts. The aggregator merges them into a single unified structure:

python

```python
# Simplified schema
{
    "meta": {
        "client_domain": "acme-logistics.ro",
        "scan_date": "2026-08-15",
        "analyst": "Your Name",
        "report_version": "1.0"
    },
    "findings": [
        {
            "id": "FIND-001",
            "category": "exposed_service",
            "title": "RDP (port 3389) exposed to internet",
            "severity": "CRITICAL",
            "source": "shodan",
            "affected_asset": "vpn.acme-logistics.ro (185.x.x.x)",
            "evidence": "Port 3389 open, Microsoft Terminal Services",
            "nis2_relevance": "Art.21(2)(d) — supply chain & network security",
            "recommendation": "Restrict RDP access via VPN or allowlist. Disable if not in use."
        },
        {
            "id": "FIND-002",
            "category": "credential_leak",
            "title": "3 employee emails found in data breaches",
            "severity": "HIGH",
            "source": "hibp",
            "affected_asset": "ion.popescu@acme-logistics.ro (and 2 others)",
            "evidence": "Found in: LinkedIn 2021 breach, Collection #1",
            "nis2_relevance": "Art.21(2)(j) — human resources security, access control",
            "recommendation": "Force password reset for affected accounts. Implement MFA."
        }
        // ... more findings
    ],
    "summary": {
        "total_findings": 12,
        "critical": 2,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
        "subdomains_found": 23,
        "emails_found": 17,
        "leaked_credentials": 3,
        "open_ports": 7
    }
}
```

### Risk Scoring Logic (Keep It Simple)

Don't over-engineer this. A straightforward rule-based scorer:

|Finding Type|Default Severity|
|---|---|
|RDP/SMB exposed to internet|CRITICAL|
|Known CVEs on exposed services|CRITICAL or HIGH (by CVSS)|
|Credentials in breaches (recent, < 2yr)|HIGH|
|Credentials in breaches (old, > 2yr)|MEDIUM|
|Missing DMARC|HIGH|
|Missing SPF|MEDIUM|
|Subdomains with dev/staging/test in name|MEDIUM|
|Expired SSL certificates|MEDIUM|
|Informational findings (tech stack, etc.)|INFO|

You can evolve this into a weighted scoring system later, but for launch, simple categorical severity is sufficient and honest.

## Report Generation

text

```text
findings.json → Jinja2 template (HTML) → WeasyPrint → branded PDF
```

python

```python
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML

def generate_report(findings_json: dict, output_path: str):
    env = Environment(loader=FileSystemLoader("templates/"))
    template = env.get_template("exposure_report.html")
    
    html_content = template.render(
        meta=findings_json["meta"],
        findings=findings_json["findings"],
        summary=findings_json["summary"]
    )
    
    HTML(string=html_content).write_pdf(output_path)
```

**Template file** (templates/exposure_report.html) contains your branded layout — logo, colors, page structure. I'll cover the report sections in detail in section 3 below.

## Build Order (Recommended)

> **Note:** This 6-week plan is superseded by the actual phase-by-phase
> build.  The pipeline was built one module per phase with the aggregator
> deferred until all 7 modules were complete.  See ``HANDOFF.md`` for the
> executed build order and phase status.

This is how I'd sequence the development to get to a working pipeline fastest:

|Week|What to Build|Why This Order|
|---|---|---|
|**Week 1**|Subfinder module + crt.sh module + DNS module|These are the simplest, no API keys needed, instant results|
|**Week 2**|Shodan module + theHarvester module|Need Shodan API key; theHarvester has more complex output parsing|
|**Week 3**|HIBP module + data aggregator + JSON schema|HIBP needs paid API; aggregator ties everything together|
|**Week 4**|Risk scorer + Jinja2 template + WeasyPrint PDF|This is where the "product" comes together|
|**Week 5**|Polish: error handling, CLI interface (argparse or click), logging|Make it reliable enough to run against real domains|
|**Week 6**|Create the sample report on a dummy domain|Your sales demo piece|

> **Total time commitment:** ~6 weeks at 8–10 hours/week alongside coursework and thesis. Adjust based on your pace.

## Project Structure

text

```text
osint-pipeline/
├── main.py                  # CLI entry point
├── config.yaml              # API keys, settings
├── modules/
│   ├── __init__.py
│   ├── subfinder.py
│   ├── theharvester.py
│   ├── shodan_recon.py
│   ├── hibp.py
│   ├── dns_recon.py
│   ├── crtsh.py
│   └── tech_fingerprint.py
├── core/
│   ├── __init__.py
│   ├── aggregator.py        # Merges all module outputs
│   ├── scorer.py            # Risk severity assignment
│   └── models.py            # Data classes for findings
├── reporting/
│   ├── __init__.py
│   ├── generator.py         # Jinja2 → HTML → PDF
│   └── templates/
│       ├── exposure_report.html
│       ├── style.css
│       └── assets/
│           └── logo.png
├── output/                  # Generated reports go here
├── requirements.txt
└── README.md
```

## API Costs — Monthly Budget

|Service|Cost|Notes|
|---|---|---|
|Shodan Freelancer|~$69/month|Can start with free tier (limited)|
|HIBP API|~$3.50/month|Domain + email breach search|
|LeakCheck (optional)|~$20/month|More comprehensive leak data|
|Subfinder|Free|Open source|
|theHarvester|Free|Open source|
|crt.sh|Free|Public API|
|**Total**|**~$70–90/month**|Upgrade as revenue allows|

> **Bootstrap tip:** Start with Shodan free tier + HIBP. That's ~$3.50/month. Upgrade to paid Shodan once you have your first paying client. The free tier is enough to build and demo the pipeline.


## N8N 

The entire Python pipeline is essentially: **call APIs → merge JSON → apply rules → generate output**. That's exactly what n8n is built for.

## What Changes

|Python Pipeline Component|n8n Equivalent|
|---|---|
|subprocess.run(["subfinder"...])|**Execute Command** node|
|requests.get("https://crt.sh/...")|**HTTP Request** node|
|shodan.Shodan(api_key)|**HTTP Request** node (Shodan REST API)|
|HIBP API calls|**HTTP Request** node|
|dns.resolver|**Execute Command** node (dig) or DNS API|
|theHarvester|**Execute Command** node|
|Data aggregator|**Merge** + **Code** nodes|
|Risk scorer|**Code** node (JS/Python)|
|Jinja2 → PDF report|**Code** node + **HTML to PDF** service|

---

## Simplified n8n Workflow

text

```text
┌──────────────┐
│  Webhook      │  ← POST { "domain": "acme-logistics.ro" }
│  Trigger      │     (or Manual Trigger for testing)
└──────┬───────┘
       │
       ▼
┌──────────────────────────────────────────────┐
│         PARALLEL BRANCHES (Split In Batches)  │
│                                               │
│  Branch 1: HTTP Request → crt.sh API          │
│  Branch 2: HTTP Request → Shodan API          │
│  Branch 3: Execute Command → subfinder        │
│  Branch 4: Execute Command → theHarvester     │
│  Branch 5: HTTP Request → HIBP API            │
│  Branch 6: Execute Command → dig (DNS)        │
│  Branch 7: HTTP Request → ProjectDiscovery httpx  │
└──────────────────┬───────────────────────────┘
                   │
                   ▼
            ┌─────────────┐
            │  Merge Node  │  ← combines all branch outputs
            └──────┬──────┘
                   │
                   ▼
            ┌─────────────┐
            │  Code Node   │  ← risk scoring + dedup + structure
            │  (JavaScript │
            │   or Python) │
            └──────┬──────┘
                   │
                   ▼
            ┌─────────────┐
            │  Generate    │  ← HTML template → PDF
            │  Report      │
            └──────┬──────┘
                   │
                   ▼
            ┌─────────────┐
            │  Output:     │
            │  • Save PDF  │
            │  • Email it  │
            │  • Slack msg │
            └─────────────┘
```

---

## Concrete n8n Node Examples

### Trigger — Webhook

json

```json
{
  "node": "Webhook",
  "method": "POST",
  "path": "run-recon",
  "response": "lastNode"
}
```

You'd call it:

bash

```bash
curl -X POST https://your-n8n.example.com/webhook/run-recon \
  -H "Content-Type: application/json" \
  -d '{"domain": "acme-logistics.ro"}'
```

---

### Branch 1: crt.sh (HTTP Request Node)

text

```text
Node: HTTP Request
Method: GET
URL: https://crt.sh/?q=%.{{ $json.domain }}&output=json
Response Format: JSON
```

Then a **Code node** to clean it:

javascript

```javascript
const entries = $input.all().map(item => item.json);
const names = new Set();

for (const entry of entries) {
  if (entry.name_value) {
    entry.name_value.split('\n').forEach(name => {
      names.add(name.trim().toLowerCase());
    });
  }
}

return [{ json: { 
  source: 'crtsh', 
  subdomains: [...names].sort() 
}}];
```

---

### Branch 2: Shodan (HTTP Request Node)

text

```text
Node: HTTP Request
Method: GET
URL: https://api.shodan.io/dns/domain/{{ $json.domain }}?key={{ $credentials.shodanApi }}
```

And for host details:

text

```text
URL: https://api.shodan.io/shodan/host/search?key={{ $credentials.shodanApi }}&query=hostname:{{ $json.domain }}
```

---

### Branch 3: Subfinder (Execute Command Node)

text

```text
Node: Execute Command
Command: subfinder -d {{ $json.domain }} -silent
```

Then parse with a Code node:

javascript

```javascript
const stdout = $input.first().json.stdout;
const subdomains = stdout.trim().split('\n').filter(Boolean);
return [{ json: { source: 'subfinder', subdomains } }];
```

---

### Branch 5: HIBP (HTTP Request + Loop)

First, you need the email list from theHarvester. So this branch depends on Branch 4. You can handle this with a **Wait** or by making it sequential.

For each email:

text

```text
Node: HTTP Request
Method: GET
URL: https://haveibeenpwned.com/api/v3/breachedaccount/{{ $json.email }}
Headers: 
  hibp-api-key: {{ $credentials.hibpApi }}
  user-agent: OSINT-Pipeline
```

> Use the **Split In Batches** node with a 1.5-second delay between calls to respect HIBP rate limits.

---

### Branch 6: DNS Recon (Execute Command)

text

```text
Node: Execute Command
Command: dig +short {{ $json.domain }} ANY && dig +short _dmarc.{{ $json.domain }} TXT && dig +short {{ $json.domain }} MX
```

Or use multiple Execute Command nodes for each record type. Alternatively, use an HTTP Request to a DNS-over-HTTPS API:

text

```text
URL: https://dns.google/resolve?name={{ $json.domain }}&type=MX
```

---

### Merge + Score (Code Node)

This is where your aggregation and risk scoring happens in one Code node:

javascript

```javascript
// All branches feed into this
const inputs = $input.all();

const findings = [];
let findingId = 1;

// Process Shodan results
const shodanData = inputs.find(i => i.json.source === 'shodan');
if (shodanData) {
  for (const service of shodanData.json.services || []) {
    let severity = 'INFO';
    
    // Risk scoring rules
    if ([3389, 445, 139].includes(service.port)) {
      severity = 'CRITICAL';
    } else if (service.vulns && service.vulns.length > 0) {
      severity = 'HIGH';
    } else if ([22, 23, 21].includes(service.port)) {
      severity = 'HIGH';
    }

    findings.push({
      id: `FIND-${String(findingId++).padStart(3, '0')}`,
      category: 'exposed_service',
      title: `Port ${service.port} (${service.service || 'unknown'}) exposed`,
      severity,
      source: 'shodan',
      affected_asset: `${service.ip}:${service.port}`,
      evidence: `Service: ${service.service} ${service.version || ''}`,
      recommendation: getRecommendation(service.port)
    });
  }
}

// Process HIBP results
const hibpData = inputs.find(i => i.json.source === 'hibp');
if (hibpData) {
  for (const leak of hibpData.json.leaks || []) {
    const breachYear = new Date(leak.breach_date).getFullYear();
    const currentYear = new Date().getFullYear();
    const severity = (currentYear - breachYear) <= 2 ? 'HIGH' : 'MEDIUM';
    
    findings.push({
      id: `FIND-${String(findingId++).padStart(3, '0')}`,
      category: 'credential_leak',
      title: `${leak.email} found in ${leak.breach_name}`,
      severity,
      source: 'hibp',
      affected_asset: leak.email,
      evidence: `Breach: ${leak.breach_name} (${leak.breach_date})`,
      recommendation: 'Force password reset. Enable MFA.'
    });
  }
}

// Process DNS — check DMARC
const dnsData = inputs.find(i => i.json.source === 'dns');
if (dnsData && !dnsData.json.has_dmarc) {
  findings.push({
    id: `FIND-${String(findingId++).padStart(3, '0')}`,
    category: 'email_security',
    title: 'No DMARC record configured',
    severity: 'HIGH',
    source: 'dns',
    affected_asset: $input.first().json.domain,
    evidence: 'No TXT record found at _dmarc.' + $input.first().json.domain,
    recommendation: 'Implement DMARC policy to prevent email spoofing.'
  });
}

// Build summary
const summary = {
  total: findings.length,
  critical: findings.filter(f => f.severity === 'CRITICAL').length,
  high: findings.filter(f => f.severity === 'HIGH').length,
  medium: findings.filter(f => f.severity === 'MEDIUM').length,
  low: findings.filter(f => f.severity === 'LOW').length,
  info: findings.filter(f => f.severity === 'INFO').length,
};

return [{ json: { findings, summary } }];
```

---

### Report Generation

This is the one area where n8n is weaker. You have a few options:

**Option A: HTML Email (simplest, skip PDF entirely)**

text

```text
Node: Send Email
Use an HTML template directly in the node body
with {{ expressions }} for findings
```

**Option B: Code Node → HTML → Gotenberg (self-hosted PDF service)**

Run [Gotenberg](https://gotenberg.dev/) alongside n8n (one extra Docker container):

yaml

```yaml
# docker-compose.yml addition
gotenberg:
  image: gotenberg/gotenberg:7
  ports:
    - "3000:3000"
```

Then in n8n:

javascript

```javascript
// Code node: build HTML string
const html = `
<html>
<head><style>
  body { font-family: Inter, sans-serif; }
  .critical { color: #dc2626; font-weight: bold; }
  .high { color: #ea580c; }
  table { border-collapse: collapse; width: 100%; }
  td, th { border: 1px solid #e5e7eb; padding: 8px; }
</style></head>
<body>
  <h1>External Exposure Assessment</h1>
  <h2>${$json.domain}</h2>
  <p>Date: ${new Date().toISOString().split('T')[0]}</p>
  
  <h3>Summary</h3>
  <table>
    <tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr>
    <tr>
      <td class="critical">${$json.summary.critical}</td>
      <td class="high">${$json.summary.high}</td>
      <td>${$json.summary.medium}</td>
      <td>${$json.summary.low}</td>
    </tr>
  </table>

  <h3>Findings</h3>
  ${$json.findings.map(f => `
    <div style="margin-bottom:16px; padding:12px; border-left:4px solid ${
      f.severity === 'CRITICAL' ? '#dc2626' : 
      f.severity === 'HIGH' ? '#ea580c' : '#6b7280'
    }">
      <strong>[${f.severity}] ${f.title}</strong><br>
      Asset: ${f.affected_asset}<br>
      Evidence: ${f.evidence}<br>
      Recommendation: ${f.recommendation}
    </div>
  `).join('')}
</body></html>`;

return [{ json: { html } }];
```

Then an **HTTP Request** node to Gotenberg:

text

```text
Method: POST
URL: http://gotenberg:3000/forms/chromium/convert/html
Body Type: Form-Data/Multipart
  - file: {{ $json.html }} (as index.html)
Response Format: File
```

**Option C: Keep WeasyPrint as a microservice**

A tiny Flask endpoint that accepts HTML and returns PDF — call it from n8n via HTTP Request.

---

## Revised Architecture with n8n

text

```text
┌─────────────────────────────────────────┐
│              n8n Instance               │
│          (Docker, self-hosted)          │
│                                         │
│  ┌─────────┐                            │
│  │ Webhook │ ← domain input             │
│  └────┬────┘                            │
│       ├──→ HTTP Request (crt.sh)        │
│       ├──→ HTTP Request (Shodan API)    │
│       ├──→ Execute Command (subfinder)  │
│       ├──→ Execute Command (harvester)  │
│       ├──→ HTTP Request (Google DNS)    │
│       ├──→ HTTP Request (HIBP)          │
│       │                                 │
│       ▼                                 │
│  ┌─────────┐                            │
│  │  Merge  │                            │
│  └────┬────┘                            │
│       ▼                                 │
│  ┌──────────┐                           │
│  │  Code:   │                           │
│  │  Score + │                           │
│  │  Format  │                           │
│  └────┬─────┘                           │
│       ▼                                 │
│  ┌────────────┐    ┌──────────────┐     │
│  │ HTTP Req → │───→│  Gotenberg   │     │
│  │ Gotenberg  │    │  (PDF svc)   │     │
│  └────────────┘    └──────────────┘     │
│       │                                 │
│       ├──→ Save to disk / S3            │
│       ├──→ Email to analyst             │
│       └──→ Slack notification           │
└─────────────────────────────────────────┘
```

---

## What You Gain

|Aspect|Python Pipeline|n8n Pipeline|
|---|---|---|
|**Lines of code**|~500-800|~100 (in Code nodes)|
|**Setup time**|6 weeks|1-2 weeks|
|**Debugging**|Print statements, logs|Visual execution view, click any node to see data|
|**Adding a new tool**|New .py file, import, wire into aggregator|Drag a new node, connect it|
|**Scheduling**|Cron + script|Built-in Cron trigger|
|**Error handling**|Try/except everywhere|Built-in error workflows|
|**Non-coder collaboration**|Impossible|Someone can see/edit the flow visually|
|**Maintenance**|You have to remember your own code|The workflow IS the documentation|

## What You Lose

- **Fine-grained control** over parsing edge cases (mitigated by Code nodes)
- **Speed** for very large-scale runs — n8n adds overhead per node execution
- **Portability** — tied to n8n runtime instead of pure Python

---

## Recommended Setup

yaml

```yaml
# docker-compose.yml
version: '3.8'
services:
  n8n:
    image: n8nio/n8n
    ports:
      - "5678:5678"
    volumes:
      - n8n_data:/home/node/.n8n
      - ./tools:/usr/local/bin/tools  # mount subfinder, theharvester
    environment:
      - N8N_BASIC_AUTH_ACTIVE=true
      - N8N_BASIC_AUTH_USER=admin
      - N8N_BASIC_AUTH_PASSWORD=changeme

  gotenberg:
    image: gotenberg/gotenberg:7
    ports:
      - "3000:3000"

volumes:
  n8n_data:
```

Install subfinder and theHarvester inside the n8n container (custom Dockerfile) or on the host and mount the binaries.

---

## Bottom Line

> **If your goal is a working pipeline fast** → use n8n. You'll have something demo-ready in **1-2 weeks** instead of 6.
> 
> **If your goal is a portfolio-grade Python project** (e.g., for thesis or job interviews) → keep the Python pipeline.
> 
> **Best of both worlds:** Build it in n8n first to validate the workflow and start taking clients. Rebuild in Python later if you need to scale or want the portfolio piece.

Tags: #cyberagency #osint #python 