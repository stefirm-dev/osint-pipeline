# Authorization-Gated Lead Workflow

This workflow defines how prospects request an OSINT Exposure Report and how
Stefan safely approves, runs, and delivers reports for CyberCynics / DiogeNIS2
consulting and lead-generation work.

Use `docs/operator-checklist.md` as the internal pre-run and delivery checklist
after a request passes this workflow.

## Demo Report

The public-facing demo report is synthetic only.

- No real company was scanned for the demo.
- The demo domain, IPs, findings, and inventory are documentation-only
  examples.
- Demo material must use `example.test`, synthetic authorization text, no real
  company data, no real emails, and documentation IP ranges such as
  `192.0.2.0/24`.
- The demo must not imply that anonymous self-serve scans are available.

## Prospect Request

A prospect requesting a real OSINT Exposure Report should provide:

- Company or organization name.
- Domain to assess.
- Requester name and role.
- Business email address on a relevant organization-controlled domain.
- Written confirmation that they are authorized to request external exposure
  assessment for the domain.
- Preferred delivery context: sales call, consulting engagement, or paid
  assessment.

## Manual Review

Before any scan is run, Stefan manually reviews whether the requester appears
authorized.

Minimum review checks:

- The requested domain appears related to the stated organization.
- The requester role plausibly has authority or can introduce an authorized
  owner.
- The business email domain aligns with the organization or has a credible
  explanation.
- The authorization statement is explicit enough to preserve in
  `--authorized-by`.
- Scope, retention expectations, and delivery context are understood.

Do not run scans for competitors, random third-party domains, unclear
ownership, personal curiosity, or vague "can you check this company" requests.

## Approval And Run Rules

A full report is generated only after written authorization.

- Every CLI scan must include `--authorized-by` with the written authorization
  basis.
- Do not use defaults, environment fallbacks, or anonymous bypasses for
  authorization.
- Keep the report scope to the approved domain and agreed passive collection
  boundaries.
- API-key-backed modules are optional and only used when explicitly approved
  for that engagement.
- HIBP remains deferred unless separately approved with appropriate paid/API,
  privacy, and authorization handling.
- Generated reports and JSON artifacts stay out of git by default, including
  anything under `output/`.

## Delivery And Retention

Reports should be delivered in a controlled context:

- Sales discovery or follow-up call.
- Consulting engagement.
- Paid assessment delivery.

Set retention expectations before delivery. Agree whether artifacts are retained
for follow-up, regenerated later, or deleted after delivery. Unless a separate
engagement requires longer retention, keep only the minimum artifacts needed for
the active opportunity and delete stale generated outputs when they are no
longer useful.

## Red Flags

Refuse the request or ask for more verification when any of these appear:

- Requester asks for a competitor, customer, supplier, public figure, media
  target, or unrelated third-party domain.
- Requester uses a free or personal email address without a credible business
  authorization path.
- Requester cannot explain their role, authority, or relationship to the
  domain.
- Authorization is implied, verbal-only, ambiguous, or missing.
- Requester asks for stealth, exploitation, credential discovery, password
  testing, account takeover help, or bypass guidance.
- Requester wants API-key-backed enrichment without approval for that data
  source.
- Requester asks to avoid recording authorization in the report metadata.
- Scope changes after approval without a new authorization basis.

When in doubt, pause and obtain clearer written authorization before running the
pipeline.
