# HANDOFF — DiogeNIS2 OSINT Pipeline

Current as of Phase 6A completion.

## Project

DiogeNIS2 OSINT Pipeline is a standalone passive reconnaissance automation tool for NIS2 external exposure assessments.

- Repo: `~/projects/osint-pipeline`
- Branch: `hermes-build`
- Owner: Stefan (`stefirm-dev`)
- Python: 3.11 in `.venv/`
- CLI entry point: `osint-recon scan`
- Reporting: Jinja2 + WeasyPrint PDF generation
- Design source: `DESIGN.md` is historical context; this handoff reflects current implementation state.

## Recent Commits

Verified with `git log --oneline -10` before this rewrite:

```text
13af861 docs: record Phase 6A synthetic PDF validation
48d9c99 chore: ignore generated output artifacts
a928c51 docs: mark Phase 5 integration complete (impl: 4d66258)
4d66258 feat(cli): orchestrate scan pipeline
88a2788 docs: mark Phase 4 reporter complete (impl: 870e192)
870e192 feat(reporting): implement Jinja2 + WeasyPrint PDF report generation
803c1d0 docs: reconcile Phase 2 cleanup docs after Phase 3
7a6d481 docs: mark Phase 3 aggregate + score complete (impl: a922d57)
a922d57 feat(core): implement aggregate + score with tests
7e47770 chore: end-of-Phase-2 cleanup batch
```

## Hard Controls

- Every CLI scan requires `--authorized-by`.
- Do not remove, weaken, bypass, default, or make optional the authorization control.
- The authorization identity must be embedded in `ScanMetadata` and rendered in the final report.
- Do not run real OSINT modules or network checks without explicit approval.
- Do not use real third-party domains without authorization.
- Do not use API keys unless explicitly approved for the run.
- Do not imply Phase 6B authorized live validation has happened. It has not.

## Current Phase State

| Phase | Status |
|---|---|
| Phase 2 modules | Complete |
| Phase 3 aggregate + score | Complete, implementation commit `a922d57` |
| Phase 4 reporter | Complete, implementation commit `870e192`; docs commit `88a2788` |
| Phase 5 integration | Complete, implementation commit `4d66258`; docs commit `a928c51` |
| Phase 6A synthetic/offline PDF validation | Complete, docs commit `13af861` |
| Phase 6B authorized live validation | Not started; requires separate explicit approval |

## Current Verified Baseline

After Phase 5:

- `py_compile main.py tests/test_main.py` OK
- `ruff` clean
- `mypy core/ reporting` clean
- `pytest tests/test_main.py`: 13 passed
- `pytest` total: 153 passed

Phase 6A was a renderer validation only. It did not change the test count.

## Phase 5 Integration Summary

Implementation commit: `4d66258 feat(cli): orchestrate scan pipeline`

`main.py` now wires:

```text
modules → aggregate() → explicit ModuleStatus override → score() → generate_report()
```

Behavior:

- `--authorized-by` remains required by Click and is embedded in `ScanMetadata`/report.
- `--config` is retained as a compatibility no-op for Phase 5.
- `--output` uses directory semantics.
- Deterministic PDF output path: `<domain>-exposure-report.pdf` under `--output`.
- Shodan key resolution: CLI `--shodan-api-key`, else `SHODAN_API_KEY`.
- HIBP key resolution: CLI `--hibp-api-key`, else `HIBP_API_KEY`.
- Missing Shodan key skips Shodan with neutral output.
- HIBP skips if no discovered emails; that skip reason takes precedence over missing key.
- HIBP skips if emails exist but no CLI/env API key.
- DNS merges `check_dmarc(domain)` into `dns_output["dmarc"]`.
- Tech fingerprint subdomain input comes from Subfinder hosts and theHarvester hosts, not raw crt.sh names.
- Module exceptions become failed `ModuleStatus` entries and the pipeline continues with neutral output.
- Empty successful module outputs are marked success.
- `aggregate()` signature remains unchanged; Phase 5 overrides `report.module_status` after aggregation.
- `aggregate()`/`score()` failures are fatal integration defects.
- Reporter failure is fatal/nonzero.

## Phase 6A Synthetic PDF Validation

Status: complete.

Scope:

- Offline synthetic PDF rendering only.
- No real OSINT modules were run.
- No network checks were run.
- No project CLI scan was run.
- No API keys were used.
- No real customer or third-party data was used.
- Synthetic target label: `example.test`.
- Report was built from a direct in-memory `ScanReport` and passed to `generate_report()`.

Synthetic authorization string:

```text
Synthetic validation approved by Stefan / stefirm-dev, local offline test only
```

Generated artifact:

```text
output/synthetic/example.test-exposure-report.pdf
```

Evidence:

- PDF size: `27733` bytes
- SHA-256: `dbb788afbd6444200dd90c6a6a69aff45997f523034551ba36c432124ed7628f`
- Artifact ignored by git via `.gitignore:36:/output/*`
- Git status remained clean after generation
- Uploaded/extracted PDF text confirmed the client domain, authorization string, HIGH risk rating, four findings, module statuses, and DiogeNIS2/CyberCynics footer
- Stefan manually accepted visual layout as good enough for now
- Aesthetic polish is deferred
- Generated PDF artifact was intentionally not committed

Artifact ignore commit:

```text
48d9c99 chore: ignore generated output artifacts
```

## Phase 6B Authorized Live Validation

Status: not started.

Requirements before any live validation:

- Separate explicit approval from Stefan.
- Owned/authorized target domain.
- Exact `--authorized-by` string.
- Decision on whether API-backed modules may use keys.
- Confirmation that generated artifacts under `output/` remain uncommitted unless explicitly requested.

Do not run `osint-recon scan` until these are provided.

## WeasyPrint macOS Environment Caveat

Homebrew native libraries are installed, but WeasyPrint does not import in this local environment unless Homebrew libraries are exposed to the dynamic loader.

PDF generation currently requires:

```bash
XDG_CACHE_HOME="/tmp/diogenis2-fontconfig-cache-test"
DYLD_FALLBACK_LIBRARY_PATH="$(brew --prefix)/lib"
```

Reason:

- Homebrew native libraries are installed.
- WeasyPrint cannot import without `DYLD_FALLBACK_LIBRARY_PATH`.
- `$HOME/.cache/fontconfig` exists but is not writable on this machine.
- Temporary `XDG_CACHE_HOME` avoids Fontconfig writable-cache warnings.

Known native package set:

```text
cairo
glib
gobject-introspection
pango
```

## Artifact Handling

`.gitignore` ignores generated output recursively:

```gitignore
/output/*
!/output/.gitkeep
```

Generated PDFs, HTML, JSON, and nested output artifacts under `output/` should not be committed by default.

## Locked Current Signatures

```python
run_crtsh(domain: str, timeout: int = 30) -> list[str]
run_dns_recon(domain: str) -> dict[str, Any]
check_dmarc(domain: str) -> str | None
run_subfinder(domain: str, timeout: int = 300) -> list[dict[str, str]]
run_theharvester(domain: str, timeout: int = 300) -> dict[str, list[str]]
run_shodan(domain: str, api_key: str) -> list[dict]
check_hibp_emails(emails: list[str], api_key: str) -> list[dict[str, object]]
run_tech_fingerprint(domain: str, subdomains: list[str]) -> list[dict[str, Any]]
aggregate(module_outputs: dict[str, Any], domain: str, meta: ScanMetadata) -> ScanReport
score(report: ScanReport) -> ScanReport
get_risk_rating(summary: ScanSummary) -> str
generate_report(report: ScanReport, output_path: Path, template_dir: Path) -> None
```

Notes:

- `modules/shodan_recon.py` is intentionally named to avoid shadowing the `shodan` SDK.
- `check_dmarc()` returns policy string values (`reject`, `quarantine`, `none`) or `None`.
- `run_subfinder()` returns records with `{"host": "...", "source": "..."}`.
- `run_theharvester()` returns fixed shape `{"emails": [], "hosts": [], "ips": []}` on failure.
- `check_hibp_emails()` may return partial results for per-email failures.
- `run_tech_fingerprint()` uses the ProjectDiscovery `httpx` CLI, not the Python `httpx` client.
- `generate_report()` imports WeasyPrint lazily inside `_write_pdf()`.

## Current Test Inventory

- 95 module tests for Phase 2 modules
- 26 aggregate/score tests
- 16 reporting tests
- 13 CLI orchestration tests
- 3 smoke tests
- 153 total tests after Phase 5

## Deferred/Optional Work

- Phase 6B authorized live validation, only after explicit approval.
- Aesthetic polish for the PDF template.
- Real-tool sanity checks for modules whose external binaries/API keys were not available during earlier phases, only with explicit approval.
- Potential portability review of Hatch build config using `only-include = ["main.py"]` alongside packages.
- DNS TXT parsing improvement in `modules/dns_recon.py` for multi-string TXT records.
- crt.sh URL encoding cleanup from hardcoded `%25` to `params={...}` if revisited.

## Safe Resume Prompt

Use this in a new chat:

```text
Continuing the DiogeNIS2 OSINT Pipeline on branch hermes-build. Read HANDOFF.md and confirm current state. Do not run real OSINT modules, network checks, API-key calls, PDF generation, or osint-recon scan unless I explicitly approve the exact action.
```

Expected understanding:

- Phase 6A synthetic/offline PDF validation is complete.
- Phase 6B live validation is not started.
- `--authorized-by` is mandatory for every CLI scan.
- Generated artifacts under `output/` are ignored and should not be committed by default.
