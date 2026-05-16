# Employee Operator Manual

This manual is for CyberCynics / DiogeNIS2 employees and contractors who use
the DiogeNIS2 OSINT Pipeline to support authorized OSINT Exposure Reports.

## Purpose

DiogeNIS2 OSINT Pipeline is an internal consulting and support tool for
authorized NIS2 external exposure assessments.

The tool accepts an approved domain, runs passive OSINT collectors, separates
actionable findings from supporting inventory, scores the result, and generates
an OSINT Exposure Report.

It is not:

- A public scanner.
- An anonymous self-serve product.
- A penetration testing tool.
- An exploitation framework.
- A guarantee of NIS2 compliance.

## Safety And Authorization Model

Every real scan requires `--authorized-by`.

Hard rules:

- Do not run anonymous scans.
- Do not run scans for competitors, random third-party domains, unclear owners,
  or personal curiosity.
- Obtain written authorization before running a real report.
- Preserve the authorization basis in `--authorized-by`.
- Do not bypass, default, weaken, or remove authorization.
- Do not add environment-based authorization fallbacks.
- Do not treat sales interest as authorization.

If authorization is unclear, pause the request and ask for more verification.

## Tool Workflow

1. Lead or request intake.

   Collect company name, requested domain, requester name, role, business email,
   authorization confirmation, and preferred delivery context.

2. Manual authorization review.

   Confirm the requester appears related to the organization and has authority
   or can obtain written approval from an authorized owner.

3. Scope confirmation.

   Confirm the approved target is exactly `<domain>` unless written
   authorization explicitly lists more scope. Confirm the assessment remains
   passive external exposure review only.

4. Run preparation.

   Decide whether API-key-backed modules are approved, choose `<output-dir>`,
   confirm `<retention-days>`, and prepare the exact `<authorized-by>` text.

5. CLI execution.

   Run the CLI only after the pre-run checklist is complete.

6. Report review.

   Review findings, inventory, module status, skipped modules, failed modules,
   and output artifacts before delivery.

7. Delivery.

   Deliver the report in the agreed context: sales call, consulting engagement,
   or paid assessment.

8. Cleanup and retention.

   Keep only artifacts needed for the active opportunity or engagement. Delete
   stale generated artifacts after the agreed retention period.

## CLI Usage

The CLI entry point is:

```bash
.venv/bin/osint-recon scan
```

Required arguments:

- `--domain`: approved target domain.
- `--authorized-by`: written authorization basis.

Common optional arguments:

- `--output`: output directory. The CLI writes the PDF report under this
  directory.
- `--retention-days`: retention period embedded in report metadata. Default is
  30.
- `--analyst`: analyst name embedded in report metadata.
- `--template-dir`: alternate directory containing the report template.
- `--json`: write a JSON report alongside the PDF.
- `--shodan-api-key`: direct Shodan key override, only when explicitly approved.
- `--hibp-api-key`: HIBP key option exists, but HIBP remains deferred and must
  not be used by default.
- `--config`: retained as a compatibility no-op. Do not rely on it for active
  key loading in the current CLI path.

Safe command shape:

```bash
.venv/bin/osint-recon scan \
  --domain <domain> \
  --authorized-by "<authorized-by>" \
  --retention-days <retention-days> \
  --output <output-dir>
```

Safe command shape with JSON output:

```bash
.venv/bin/osint-recon scan \
  --domain <domain> \
  --authorized-by "<authorized-by>" \
  --retention-days <retention-days> \
  --output <output-dir> \
  --json
```

Output directory semantics:

- The CLI treats `--output` as a directory.
- The PDF filename is derived from `<domain>`.
- When `--json` is used, the JSON report is written next to the PDF.
- Generated artifacts must stay out of git by default.

## Collectors And Modules

The MVP collector set includes:

- Certificate Transparency lookup through `crt.sh`.
- DNS and DMARC reconnaissance.
- Subfinder.
- theHarvester.
- ProjectDiscovery `httpx` technology fingerprinting.
- Shodan, only when an approved key is available.

Operational notes:

- Collectors are passive or wrapper-based, but they still must not be run
  without written authorization.
- Missing local binaries can cause modules to be skipped.
- Missing Shodan key means Shodan is skipped, not failed.
- HIBP is deferred and not validated. Do not market or claim HIBP coverage by
  default.
- API-key-backed modules are optional and require explicit approval for the
  engagement.
- Do not overstate coverage when a module is skipped or failed.

## Outputs

Default output:

- PDF OSINT Exposure Report.

Optional output:

- JSON report when `--json` is provided.

The JSON artifact includes machine-readable report content plus run metadata,
including:

- `run_manifest`.
- `module_status_summary`.
- report metadata.
- summary.
- findings.
- inventory.
- module status entries.

Generated PDFs and JSON files are client artifacts. They must not be committed
under `output/` or copied into tracked docs, screenshots, fixtures, or examples
unless they have been intentionally sanitized and approved.

## Report Interpretation

Findings are actionable risk signals. Inventory is supporting exposure context.

Operators must keep this distinction clear:

- Findings affect severity counts and risk interpretation.
- Inventory can support a finding, but inventory alone is not automatically an
  actionable issue.
- A large inventory does not automatically mean high risk.
- A small finding count does not automatically mean low risk if modules failed
  or were skipped.

Severity and risk basics:

- Findings can be critical, high, medium, low, or info.
- The overall risk rating reflects scored findings.
- Review recommendation text before delivery so the client understands what to
  fix.

Module status basics:

- `success`: module completed.
- `skipped`: module did not run because an expected dependency, key, or input
  was unavailable.
- `failed`: module attempted to run but encountered an error.

Skipped modules must be disclosed, not hidden. Failed modules must not be
treated as clean results.

## Secret Handling

Never print, paste, log, screenshot, document, or commit API keys.

Do not:

- Inspect ignored secret files during documentation or review work.
- Print secret file contents.
- Paste keys into prompts, logs, docs, screenshots, shell history, or reports.
- Put key-shaped examples in docs.
- Commit secrets or generated client artifacts.

If a Shodan key is missing, Shodan is skipped. Do not treat that as Shodan
coverage.

## Employee Checklist

Before running:

- Confirm written authorization exists.
- Confirm `<authorized-by>` is accurate.
- Confirm `<domain>` is in scope.
- Confirm `<output-dir>` is ignored or temporary.
- Confirm `<retention-days>`.
- Confirm whether API-key-backed modules are approved.
- Confirm HIBP is not being used by default.
- Confirm no competitor, unrelated third-party, or unclear ownership request is
  being processed.

During review:

- Confirm the report domain matches `<domain>`.
- Confirm authorization metadata appears in the report.
- Review findings separately from inventory.
- Review module statuses.
- Disclose skipped or failed modules.
- Check that no secrets or unrelated client data appear in outputs.

Before delivery:

- Confirm delivery context.
- Confirm the recipient is approved.
- Explain data-source limits and skipped modules plainly.
- Keep the synthetic demo report separate from real client reports.
- Do not share artifacts outside the approved context.

After delivery:

- Retain only what is needed for the active opportunity or engagement.
- Delete stale artifacts after the agreed retention period.
- Do not commit generated PDFs or JSON reports.
- Do not turn real client artifacts into fixtures unless they are fully
  sanitized and approved.

## Refusal Rules

Refuse or pause when:

- The requester is not clearly tied to the organization.
- The target is a competitor, supplier, customer, public figure, media target,
  or unrelated third-party domain.
- The requester uses a personal email without a credible authorization path.
- Authorization is vague, implied, missing, contradicted, or verbal-only.
- The requester asks for an anonymous scan, instant report, or self-serve scan.
- The requester asks for stealth, exploitation, password testing, account
  takeover, credential discovery, or bypass guidance.
- The requester asks to omit authorization from report metadata.
- Scope changes after approval without new written authorization.

## Troubleshooting

Missing binaries:

- Subfinder, theHarvester, and ProjectDiscovery `httpx` depend on local
  binaries.
- If a binary is unavailable, the related module may be skipped.
- Disclose skipped modules in the delivery context.

Missing API keys:

- Missing Shodan key causes Shodan to be skipped.
- Missing HIBP key does not make HIBP approved or validated.
- Do not add or request API keys unless the engagement explicitly approves that
  data source.

PDF generation issues:

- PDF rendering uses WeasyPrint.
- Native library problems can cause PDF generation failure.
- If PDF generation fails, do not hand-edit generated reports into existence.
  Fix the environment or rerun after the issue is resolved.

Module failure vs skipped semantics:

- `skipped` usually means an input, dependency, or key was unavailable.
- `failed` means the module attempted to run and hit an error.
- Neither status proves the target is clean.
- No findings does not mean no risk if important modules failed or were skipped.

## Maintenance Notes

- Update this manual when CLI options, output formats, modules, or report
  semantics change.
- Do not market deferred modules.
- Do not claim HIBP is validated unless a future approved workflow validates it.
- Do not weaken `--authorized-by`.
- Do not add anonymous scan paths.
- Do not edit generated reports into fixtures unless they are intentionally
  sanitized and approved.
- Keep employee instructions aligned with `docs/authorization-workflow.md`,
  `docs/operator-checklist.md`, and `docs/commercial-offer-copy.md`.
