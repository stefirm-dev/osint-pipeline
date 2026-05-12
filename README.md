# DiogeNIS2 OSINT Pipeline

DiogeNIS2 OSINT Pipeline is a passive reconnaissance wrapper for external
exposure assessments. It accepts a client domain, runs approved OSINT
collectors, separates actionable findings from large asset inventory, scores the
result, and generates a branded PDF report for NIS2-oriented review.

The MVP is intended for authorized external exposure validation only. It does
not exploit systems, authenticate to target infrastructure, or perform active
vulnerability testing.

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

## MVP Collector Set

The approved MVP collector set is:

- `crt.sh` Certificate Transparency lookup
- DNS and DMARC reconnaissance
- Subfinder
- theHarvester
- ProjectDiscovery `httpx` technology fingerprinting
- Shodan

Collectors can be skipped or marked failed when a local binary, API key, network
path, or upstream service is unavailable. The pipeline still generates a report
when recoverable collector failures occur.

HIBP is deferred and out of MVP scope for now because it depends on paid/API
access. Do not provide `HIBP_API_KEY` for MVP runs unless HIBP validation is
explicitly approved as a separate task.

## Secrets

Prefer environment variables or a local ignored `.env.local` file for secrets.
Never commit API keys.

Shodan is enabled by either:

```bash
export SHODAN_API_KEY="..."
```

or by sourcing an ignored local file before running the CLI:

```bash
set -a
. ./.env.local
set +a
```

Do not pass secrets in shell history, logs, commits, screenshots, or generated
documentation. `.env`, `.env.local`, `.env.*`, and `*.env` are ignored by git.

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
- `--shodan-api-key`: direct Shodan key override, only when approved

`--config` is currently retained as a compatibility no-op. Do not rely on
`config.yaml` for active key loading in the MVP CLI path.

## Release Baseline

Phase 8B full CLI validation passed with limits after the findings-vs-inventory
refactor:

- true findings render as findings
- discovered assets render as inventory counts and capped previews
- the validated PDF was 22 pages / 64K rather than the previous 1020-page dump
- verification baseline: `compileall`, `ruff`, `mypy`, and `pytest` with 202
  tests passing

See `HANDOFF.md` for detailed validation evidence and operational caveats.
