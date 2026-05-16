# Internal Operator Checklist

Use this checklist before handling a real prospect request, running the
pipeline, or delivering an OSINT Exposure Report.

## Intake Verification

- Confirm the request is for the prospect's own organization or an organization
  they are authorized to represent.
- Confirm the requester provided company name, `<domain>`, requester name, role,
  business email, authorization confirmation, and preferred delivery context.
- Confirm the delivery context is a sales call, consulting engagement, or paid
  assessment.
- Refuse or pause if the request is for a competitor, unrelated third party,
  unclear owner, or anonymous scan.

## Authorization Evidence

- Obtain written authorization before any real scan.
- Preserve the authorization basis as `<authorized-by>`.
- Ensure `<authorized-by>` is explicit enough to appear in report metadata.
- Do not accept vague, implied, verbal-only, or missing authorization.
- Do not run the pipeline if the requester asks to omit authorization from the
  report.

## Scope Confirmation

- Confirm `<domain>` is the only approved target unless written authorization
  explicitly lists additional scope.
- Confirm the assessment is passive external exposure review only.
- Confirm there is no exploitation, credential testing, account takeover,
  active vulnerability testing, or internal access.
- Confirm retention expectations before running the report.

## API-Key Module Decision

- Decide whether API-key-backed modules are approved for this engagement.
- Use API-key-backed modules only when explicitly approved.
- Do not paste, print, log, or document API keys.
- HIBP remains deferred and must not be used by default.
- Do not claim HIBP coverage unless it was separately approved and validated for
  the engagement.

## Output And Retention Decision

- Choose `<output-dir>` before running.
- Confirm `<retention-days>` with the prospect or engagement owner.
- Keep generated PDFs and JSON files out of git.
- Plan cleanup before generating artifacts.

## Pre-Run Checklist

- Working tree reviewed for unrelated changes.
- `<domain>` matches the approved scope.
- `<authorized-by>` reflects written authorization.
- `<output-dir>` is an ignored or temporary output location.
- `<retention-days>` matches the agreed retention expectation.
- API-key-backed modules are approved or intentionally skipped.
- No real scan is run for a competitor, random third-party domain, or unclear
  ownership.
- No secret file contents are opened, printed, pasted, or modified.

## Safe Command Shape

Use placeholders only when documenting command examples:

```bash
.venv/bin/osint-recon scan \
  --domain <domain> \
  --authorized-by "<authorized-by>" \
  --retention-days <retention-days> \
  --output <output-dir>
```

Only add optional API-key-backed module flags when that data source is explicitly
approved for the engagement.

## Post-Run Review

- Confirm the report domain matches `<domain>`.
- Confirm the authorization metadata matches `<authorized-by>`.
- Review module status for skipped or failed collectors.
- Do not overstate skipped module coverage.
- Confirm findings are actionable and separated from inventory.
- Confirm no secrets, API keys, prompt text, shell history, or unrelated client
  data appears in generated artifacts.
- Confirm HIBP is not described as validated unless separately approved and
  actually validated.

## Report Delivery

- Deliver the report only in the agreed context: sales call, consulting
  engagement, or paid assessment.
- Explain skipped modules and data-source limits plainly.
- Keep the synthetic demo report separate from real client reports.
- Do not share generated artifacts with anyone outside the approved delivery
  context.

## Artifact Cleanup

- Keep only artifacts needed for the active opportunity or engagement.
- Delete stale generated PDFs and JSON files after the agreed retention period.
- Do not commit generated artifacts under `output/`.
- Do not move client artifacts into tracked docs, fixtures, screenshots, or
  examples.

## Refusal Conditions

Refuse the request or ask for more verification when:

- The requester is not clearly tied to the organization.
- The target is a competitor, supplier, customer, public figure, or unrelated
  third party.
- The requester uses a personal email without a credible authorization path.
- Authorization is vague, implied, missing, or contradicted by the request.
- The request asks for stealth, exploitation, credential discovery, password
  testing, account takeover, or bypass guidance.
- The requester asks for an anonymous self-serve scan or instant report.
- Scope changes after approval without updated written authorization.

## Do Not Commit

- Generated PDFs.
- Generated JSON reports.
- Files under `output/`.
- Secret files.
- API keys or token-like values.
- Client-specific artifacts unless the engagement explicitly requires a tracked
  sanitized fixture.

## Do Not Paste Into Prompts, Logs, Or Docs

- API keys.
- Secret file contents.
- Client credentials.
- Private authorization emails or contracts.
- Generated reports for real clients.
- Real client domains, emails, IPs, or findings unless explicitly approved for a
  sanitized public example.
