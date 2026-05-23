# DiogeNIS2 OSINT Pipeline

DiogeNIS2 OSINT Pipeline is a passive reconnaissance wrapper for external
exposure assessments. It accepts a client domain, runs approved OSINT
collectors, separates actionable findings from large asset inventory, scores the
result, and generates a branded PDF report for NIS2-oriented review.

The MVP is intended for authorized external exposure validation only. It does
not exploit systems, authenticate to target infrastructure, or perform active
vulnerability testing.

## Current Product Direction

`v0.1.0-mvp` is an internal/source checkpoint for CyberCynics / DiogeNIS2
consulting workflows, not a public package distribution release.

The pipeline is currently an internal consulting and lead-generation support
asset for OSINT Exposure Reports. Full report generation remains
authorization-gated and operator-run; it is not an anonymous self-serve scan
workflow.

See `docs/authorization-workflow.md` for the prospect request, approval,
delivery, and retention workflow.

## Safety Model

Every CLI scan requires an explicit authorization attestation:

```bash
osint-recon scan \
  --domain example.com \
  --authorized-by "Written authorization from Example Org Security Owner, dated 2026-05-12"
```

Do not run the tool against a domain unless the client or asset owner has
authorized the assessment. The authorization string is stored in report metadata
and rendered in the generated PDF.

## Collector Set

The approved collector set is:

- `crt.sh` Certificate Transparency lookup
- DNS and DMARC reconnaissance
- Subfinder
- theHarvester
- ProjectDiscovery `httpx` technology fingerprinting
- Shodan

Collectors can be skipped or marked failed when a local binary, API key, network
path, or upstream service is unavailable. The pipeline still generates a report
when recoverable collector failures occur.

HIBP is deferred and requires explicit per-engagement approval. Do not provide
`HIBP_API_KEY` unless HIBP validation is explicitly approved.

## Enrichment Modules

Six optional enrichment modules run after the core collector set:

| Module | Requires key | Skip flag |
|---|---|---|
| Email security posture (SPF/DMARC/MTA-STS) | No | — |
| Web security posture (headers/TLS/HTTPS) | No | `--skip-web-checks` |
| Admin panel detection | No | `--skip-admin-panel-checks` |
| LeakCheck credential exposure | `LEAKCHECK_API_KEY` | `--skip-leakcheck` |
| urlscan.io scan history (search only) | Optional | `--skip-urlscan` |
| GreyNoise IP reputation | `GREYNOISE_API_KEY` | `--skip-greynoise` |

**urlscan.io never submits URLs.** The module only searches existing scan
history. Submitting a URL to urlscan creates a public record visible to third
parties; this module explicitly does not do that.

**LeakCheck is a commercial service.** Confirm your subscription tier covers the
volume of email addresses in an engagement before running. Raw credential values
(passwords, hashes) are never stored in the pipeline or rendered in reports.

**Missing API keys cause a skipped module status, not a failure.** The report
reflects which modules ran, which were skipped, and why.

See `docs/ENRICHMENT_PROVIDERS.md` for full detail on each enrichment module.

## Secrets

Prefer macOS Keychain as the local storage path for Shodan keys. During Phase
8B validation, Codex could not see the local Keychain item, so an ignored
`.env.local` file is an acceptable local fallback when Keychain access is not
available.

`.env.local`, `.env`, `.env.*`, and `*.env` are ignored by git. Treat these
files as secret material even though they are ignored.

Shodan is enabled only when a key is available through approved CLI or
environment setup. If no Shodan key is available, the Shodan module is skipped,
not failed. Reports can still be generated with Shodan skipped, but Shodan
coverage was not validated for that run.

HIBP is separate from Shodan. HIBP is deferred and not validated as part of the
MVP collector set. Do not configure or provide HIBP keys for MVP runs unless
HIBP validation is explicitly approved as a separate task.

Secret handling rules:

- Do not print keys.
- Do not `cat .env.local`.
- Do not echo keys.
- Do not paste keys into prompts, logs, docs, screenshots, shell history, or
  generated reports.
- Do not commit secrets.
- Do not inspect ignored secret files during documentation work.
- Do not include real or fake key-shaped examples in docs.

## Basic Usage

From the repository with the project virtual environment available:

```bash
.venv/bin/osint-recon scan \
  --domain example.com \
  --authorized-by "Written authorization from Example Org Security Owner, dated 2026-05-12" \
  --output output/example-validation
```

Generated reports are written as:

```text
<output-directory>/<domain>-exposure-report.pdf
```

For example:

```text
output/example-validation/example.com-exposure-report.pdf
```

Generated output under `output/` is ignored by default and should not be
committed.

Useful optional flags:

- `--analyst`: analyst name embedded in report metadata
- `--retention-days`: data retention period in report metadata
- `--template-dir`: alternate report template directory
- `--report-language en|ro`: PDF language (default `en`)
- `--json`: write a JSON report alongside the PDF
- `--shodan-api-key`: direct Shodan key override, only when approved
- `--leakcheck-api-key`: LeakCheck credential enrichment key
- `--greynoise-api-key`: GreyNoise IP context key
- `--urlscan-api-key`: urlscan.io key (optional; search works without one)
- `--web-check-limit N`: max hosts for web/admin checks (default 50)
- `--skip-web-checks`: skip web security posture checks
- `--skip-admin-panel-checks`: skip admin panel detection
- `--skip-leakcheck`: skip LeakCheck enrichment
- `--skip-urlscan`: skip urlscan.io enrichment
- `--skip-greynoise`: skip GreyNoise enrichment

API keys can also be set via environment variables: `LEAKCHECK_API_KEY`,
`URLSCAN_API_KEY`, `GREYNOISE_API_KEY`. CLI flags take precedence over
environment variables.

`--config` is currently retained as a compatibility no-op. Do not rely on
`config.yaml` for active key loading in the CLI path.

## Release Baseline

Phase 8B full CLI validation passed with limits after the findings-vs-inventory
refactor:

- true findings render as findings
- discovered assets render as inventory counts and capped previews
- the validated PDF was 22 pages / 64K rather than the previous 1020-page dump
- verification baseline: `compileall`, `ruff`, `mypy`, and `pytest` with 202
  tests passing

Phase 12 enrichment implementation added six optional enrichment modules.
Verification baseline: `compileall`, `ruff`, `mypy`, and `pytest` with 324
tests passing (all offline; no live API calls in the test suite).

See `HANDOFF.md` for detailed validation evidence and operational caveats.
