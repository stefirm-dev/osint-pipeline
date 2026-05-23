# HANDOFF — DiogeNIS2 OSINT Pipeline

Current as of Phase 14 Romanian report localization closeout.

## Project

DiogeNIS2 OSINT Pipeline is a standalone passive reconnaissance automation tool for authorized NIS2 external exposure assessments and OSINT Exposure Report consulting workflows.

- Repo: `~/projects/osint-pipeline`
- Branch: `phase-12-romanian-report`
- Owner: Stefan (`stefirm-dev`)
- Python: 3.11 in `.venv/`
- CLI entry point: `osint-recon scan`
- Reporting: Jinja2 + WeasyPrint PDF generation
- Design source: `DESIGN.md` is historical context; this handoff reflects current implementation state.

## Current Product Direction

The OSINT pipeline is MVP-complete for internal authorized CyberCynics /
DiogeNIS2 OSINT Exposure Report use. Future work should be operational and
commercial, not core pipeline expansion, until real prospect/customer feedback
shows a concrete need.

The pipeline is currently an internal CyberCynics / DiogeNIS2 consulting and
lead-generation support asset. Full reports are authorization-gated and
operator-run; there is no anonymous self-serve scan workflow.

`v0.1.0-mvp` remains an internal/source checkpoint, not a public package
distribution release.

## Recent Commits

Recent relevant commits:

```text
2807122 fix(reporting): polish Romanian summary grammar
20e5032 fix(reporting): localize Romanian finding content
685bff5 test(reporting): add Phase 13 synthetic enriched report QA
d96da61 docs: document enrichment providers
ac2737a feat: add OSINT enrichment modules
dd9a926 feat(reporting): add Romanian PDF report variant
1418bf1 docs: record MVP internal-use closeout
86e1104 fix(reporting): harden branded compact PDF rendering
```

## Hard Controls

- Every CLI scan requires `--authorized-by`.
- Do not remove, weaken, bypass, default, or make optional the authorization control.
- The authorization identity must be embedded in `ScanMetadata` and rendered in the final report.
- Do not run real OSINT modules or network checks without explicit approval.
- Do not use real third-party domains without authorization.
- Do not use API keys unless explicitly approved for the run.
- Do not offer anonymous self-serve scans or instant reports.
- HIBP remains deferred and not validated unless explicitly approved as a separate task.
- Do not imply full external collector validation has happened.

## Current Phase State

| Phase | Status |
|---|---|
| Phase 2 modules | Complete |
| Phase 3 aggregate + score | Complete, implementation commit `a922d57` |
| Phase 4 reporter | Complete, implementation commit `870e192`; docs commit `88a2788` |
| Phase 5 integration | Complete, implementation commit `4d66258`; docs commit `a928c51` |
| Phase 6A synthetic/offline PDF validation | Complete, docs commit `13af861` |
| Phase 6B-1 authorized live validation | Executed once against `uaic.ro`; execution succeeded but evidence quality failed |
| Phase 6B-1B evidence-quality patch | Complete, implementation commit `0540fb5` |
| Phase 6B-2B outside-sandbox rerun | Phase 6B complete for CLI/reporting/status semantics |
| Phase 7A Subfinder dependency validation | Complete in isolation |
| Phase 7B theHarvester dependency validation | Complete in isolation |
| Phase 7C ProjectDiscovery httpx dependency validation | Complete in isolation |
| Phase 7D crt.sh successful-path validation | Complete in isolation with coverage limits |
| Phase 7E Shodan module-only API validation | Complete in isolation |
| Phase 8A full CLI MVP validation | Passed with limits after Finding ID overflow fix |
| Phase 8B findings-vs-inventory refactor | PASS WITH LIMITS after controlled full CLI rerun |
| Phase 8C MVP release readiness | Complete; README updated for MVP usage |
| Phase 9 operator UX/report quality | Complete on `phase-9-backlog`, commit `759f3cb` |
| Phase 10 commercial demo/lead capture prep | Complete, docs commit `1413a58` |
| Branded compact PDF rendering pass | Complete, latest reporting commit `86e1104` |
| Phase 12 enrichment modules (E0–E14) | Complete — 6 new passive modules, provider docs, branch `phase-12-romanian-report` |
| Phase 13 synthetic enriched report QA | Complete — offline EN/RO synthetic report QA across all enrichment categories and 13 module statuses |
| Phase 14 Romanian finding-content localization | Complete — Romanian finding titles/recommendations and summary grammar are presentation-only |
| HIBP validation | Deferred/not validated |

## Phase 14 Closeout Summary

Status: complete.

Scope completed:

- Phase 12 enrichment modules are complete: email security, web security,
  admin panels, LeakCheck, urlscan.io search, and GreyNoise are integrated as
  optional passive enrichment modules.
- Phase 13 synthetic enriched report QA is complete: offline synthetic fixtures
  exercise every enrichment finding category and all 13 module statuses through
  the English and Romanian HTML rendering path.
- Phase 14 Romanian finding-content localization is complete: known finding
  titles and recommendations render in Romanian, while raw evidence text stays
  in the source language by design.
- The final Romanian executive summary grammar patch renders singular INFO as
  `1 informativă` and plural/zero as `informative`.

WeasyPrint 68 root cause and fix:

- Root cause: WeasyPrint 68 could hang while rendering the old metadata header
  CSS grid, observed in the `grid.py` to `inline.py` path around
  `trailing_whitespace_size` / `split_inline_box`.
- Fix: the metadata header was converted from `display: grid` blocks to a
  plain fixed-layout HTML table (`meta-table`) while preserving wrapping-safe
  text behavior.

Artifact and evidence policy:

- Synthetic HTML/PDF artifacts were regenerated under
  `output/synthetic-enriched/`.
- Generated artifacts under `output/` are ignored by git and were not
  committed.
- No JSON artifact contract, `ScanReport` data, scoring, finding severity, scan
  logic, or provider behavior was changed during Phase 14 localization.
- Evidence text remains source-language by design so technical/raw evidence is
  not mistranslated.
- No live scans, live APIs, API keys, or external provider calls were used for
  the Phase 13/14 validation work.

Final validation:

```text
git diff --check     — clean
compileall           — OK
ruff check .         — clean
mypy core reporting  — clean
pytest               — 374 passed, 2 skipped
```

## Phase 10 Closeout Summary

Phase 10 repositioned the project away from public package release prep and
toward commercial demo, lead capture, and operator safety. The follow-on
branded compact PDF rendering pass is now complete, so the OSINT pipeline MVP
is complete for internal authorized CyberCynics / DiogeNIS2 lead-generation and
consulting use.

Completed Phase 10 docs:

- `README.md`: project direction reframed for internal consulting and
  lead-generation support.
- `reporting/templates/exposure_report.html`: synthetic demo report notice added
  for the sanitized `example.test` fixture.
- `docs/authorization-workflow.md`: authorization-gated prospect workflow.
- `docs/commercial-offer-copy.md`: Romanian-first OSINT Exposure Report offer
  copy.
- `docs/operator-checklist.md`: internal operator checklist from intake to
  delivery and cleanup.
- `PHASE10_BACKLOG.md`: Phase 10 closeout and final reporting closeout.

Final reporting state:

- The PDF is a compact white CyberCynics report with restrained orange accents,
  readable inventory tables, structured module execution status, compact
  methodology/footer, and no cover page.
- The report keeps the compact structure while adding CyberCynics identity.
- The earlier dark-grid/full-cover redesign direction was intentionally avoided.
- PDF rendering includes visible skipped/failed module states, safer
  HIBP/deferred enrichment wording, wrapping-safe inventory tables, repeated
  table headers where supported, and display-only cleanup for escaped host
  strings.
- The renderer no longer creates a default sibling HTML artifact.

Safety and ethics controls remain unchanged:

- `--authorized-by` remains mandatory.
- There are no anonymous or self-serve scans.
- API keys are not used unless explicitly approved for a run.
- HIBP remains deferred/not validated unless separately approved.
- Generated report artifacts are not committed; `git ls-files output` should
  show only `output/.gitkeep`.

What was intentionally not done:

- No new collectors.
- No scanner behavior changes.
- No CLI or authorization changes.
- No public package release.
- No generated report artifacts committed.
- No merge, tag, or publish.

Suggested next phase:

- Use the tool commercially rather than expanding collectors first.
- Create or keep one synthetic demo report.
- Connect website lead intake to manual authorization review.
- Run 1-3 friendly-business pilot assessments.
- Collect feedback on report usefulness before adding more pipeline scope.

## Current Verified Baseline

After Phase 5:

- `py_compile main.py tests/test_main.py` OK
- `ruff` clean
- `mypy core/ reporting` clean
- `pytest tests/test_main.py`: 13 passed
- `pytest` total: 153 passed

Phase 6A was a renderer validation only. It did not change the test count.

After Phase 6B-1B evidence-quality patch:

- `compileall main.py core modules reporting tests` OK
- `ruff` clean
- `mypy core reporting` clean
- targeted pytest for CLI/aggregate/DNS/crt.sh: 63 passed
- `pytest` total: 163 passed
- Test count increased from 153 to 163.

After Phase 8A-1 Finding ID overflow fix:

- `compileall main.py core modules reporting tests` OK
- `ruff` clean
- `mypy core reporting` clean
- `pytest` total: 172 passed
- Test count increased from 163 to 172.

After Phase 8B-4 reporting refactor:

- `compileall main.py core modules reporting tests` OK
- `ruff` clean
- `mypy core reporting` clean
- `pytest` total: 202 passed
- Test count increased from 172 to 202 across Phase 8B.

After Phase 8B-6 controlled full CLI validation:

- `compileall main.py core modules reporting tests` OK
- `ruff` clean
- `mypy core reporting` clean
- `pytest` total: 202 passed in 0.79s
- No code changes were made.

After Phase 8C MVP release-readiness documentation pass:

- README documents MVP purpose, authorization requirement, collector set, Shodan secret handling, HIBP deferred status, output artifact policy, and basic CLI usage.
- Verification passed: `compileall`, `ruff`, `mypy`, and `pytest` with 202 tests passed in 0.83s.
- No live scans, API-key calls, generated artifact changes, or core behavior changes were made.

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

Status: complete for CLI/reporting/status semantics.

Phase 6B-1 authorized live run:

- Target: `uaic.ro`
- Run count: exactly one authorized live CLI scan
- API policy: Shodan and HIBP were force-skipped by not passing CLI keys
- Generated artifact: `output/live-validation/uaic.ro-exposure-report.pdf`
- SHA-256: `af62f43bddb49f63e8a30ac718000eb38a6a58134d8dc5138c37e097d857b159`
- Artifact ignored by git via `.gitignore:36:/output/*`
- Final git status after the run was clean

Phase 6B-1 result:

- CLI execution succeeded and generated a PDF.
- Evidence quality failed; do not treat the generated report as final validation evidence.
- Local DNS/network resolver failed for `uaic.ro`.
- Missing binary-backed modules were recorded as success.
- crt.sh connection error was recorded as success.
- DMARC lookup failure could become a false HIGH missing-DMARC finding.

Phase 6B-1B implementation fix:

- Commit: `0540fb5 fix(cli): distinguish skipped and failed live modules`
- Missing local binaries are now skipped before module calls:
  `subfinder`, `theHarvester`, and ProjectDiscovery `httpx`.
- CLI orchestration now uses strict crt.sh behavior so connection/HTTP/JSON failures become failed `ModuleStatus` with neutral aggregate output.
- CLI orchestration now uses strict DMARC lookup behavior so resolver failures become failed `dns_recon` status.
- `aggregate()` suppresses missing-DMARC findings when `_dmarc_lookup_error` is present.
- Confirmed missing DMARC may still produce a HIGH finding.
- Clean empty successful module outputs remain success.

Current Phase 6B status:

- Phase 6B-1 live run executed.
- Phase 6B-1B evidence-quality patch complete.
- Phase 6B-2B outside-sandbox rerun executed.
- Phase 6B is complete for CLI/reporting/status semantics.
- Full external collector validation remains deferred until binaries/API policy are explicitly approved.

Phase 6B-2B outside-sandbox rerun:

- Ran outside the restricted sandbox.
- DNS worked outside the restricted sandbox.
- Target: `uaic.ro`
- API policy: Shodan/HIBP skipped; no API keys used.
- Generated artifact: `output/live-validation-rerun/uaic.ro-exposure-report.pdf`
- PDF size: `29K`
- SHA-256: `8b1a8e8751f271bb8582c37710c9a12a916828f44e51ef3836899e1cb4783594`
- Artifact ignored by git via `.gitignore:36:/output/*`
- Final repo status after the run was clean.
- Rerun evidence quality passed with coverage limits.
- Report risk rating was INFO.
- Findings were informational DNS/DMARC findings.
- DMARC was detected as `p=none`, resolving the previous false HIGH missing-DMARC issue.

Phase 6B-2B module statuses:

- `crtsh`: failed due upstream 502 from crt.sh.
- `dns_recon`: success.
- `subfinder`: skipped because binary missing.
- `theharvester`: skipped because binary missing.
- `shodan`: skipped because no key.
- `hibp`: skipped because no discovered emails.
- `tech_fingerprint`: skipped because ProjectDiscovery `httpx` binary missing.

Deferred validation:

- Full external collector validation requires explicit approval for installing/running external binaries and deciding API policy.
- Shodan/HIBP remain skipped unless explicit API-key use is approved.

Do not run another `osint-recon scan` without explicit approval.

## Phase 7A Subfinder Dependency Validation

Status: complete in isolation.

Scope:

- Phase 7A validates Subfinder only, in isolation.
- This does not complete full Phase 7.
- This does not validate all external collectors.
- Remaining external collectors are still deferred.

Installation/configuration:

- Subfinder installed via Homebrew.
- Homebrew installed Subfinder `2.14.0`.
- `command -v subfinder` returned `/opt/homebrew/bin/subfinder`.
- Minimal local config files were created outside the repo:
  `$HOME/Library/Application Support/subfinder/config.yaml`
  and `$HOME/Library/Application Support/subfinder/provider-config.yaml`.
- No provider/API keys were configured.
- `subfinder -version` returned current version `v2.14.0` and config directory.
- `subfinder -ls` listed 50 available sources.

Controlled project-wrapper validation:

- Authorized target: `uaic.ro`.
- Wrapper call: `modules.subfinder.run_subfinder("uaic.ro", timeout=300)`.
- Passive Subfinder-only validation.
- No full CLI scan.
- No report generation.
- No Shodan/HIBP/API keys.
- Repo remained clean after validation.

Result-shape sanity check:

- `record_count=3850`
- `unique_host_count=3850`
- `bad_shape_count=0`
- `out_of_scope_count=0`
- Top sources:
  - `submd`: 3379
  - `thc`: 471

## Phase 7B theHarvester Dependency Validation

Status: complete in isolation.

Scope:

- Phase 7B validates theHarvester only, in isolation.
- Phase 7A and Phase 7B are complete in isolation.
- This does not complete full Phase 7.
- This does not validate all external collectors.
- Remaining external collectors are still deferred.

Installation/bootstrap:

- theHarvester installed via Homebrew.
- Homebrew installed theHarvester `4.10.1`.
- Binary paths:
  - `/opt/homebrew/bin/theHarvester`
  - `/opt/homebrew/bin/theharvester`
- Project wrapper expects `theHarvester`, and that binary exists.
- Local bootstrap files/directories created outside the repo:
  - `$HOME/.theHarvester/`
  - `$HOME/.theHarvester/proxies.yaml`
  - `$HOME/.local/share/theHarvester/`
- Minimal `$HOME/.theHarvester/proxies.yaml` contents:

```yaml
http:
socks5:
```

- No API keys were configured.
- Help output rendered after bootstrap and confirmed wrapper flags:
  - `-d` / `--domain`
  - `-b` / `--source`
  - `-f` / `--filename`
- `theHarvester --version` is not a standalone version flag in this build, but the help banner showed `theHarvester 4.10.1`.

Compatibility fix:

- Initial wrapper-equivalent command failed because source `bing` is unsupported in theHarvester 4.10.1:

```text
The following engines are not supported: {'bing'}

[!] Invalid source.
```

- Fix commit: `427cbef fix(theharvester): remove unsupported source`
- Current wrapper source list:

```text
crtsh,duckduckgo,hackertarget,dnsdumpster,otx
```

Controlled project-wrapper validation:

- Authorized target: `uaic.ro`.
- Wrapper call: `modules.theharvester.run_theharvester("uaic.ro", timeout=300)`.
- Passive theHarvester-only validation.
- No full CLI scan.
- No report generation.
- No Shodan/HIBP/API keys.
- Result after fix returned cleanly:
  - `result_keys=['emails', 'hosts', 'ips']`
  - `email_count=0`
  - `host_count=856`
  - `ip_count=514`

Result-shape and scope sanity rerun:

- `bad_keys_count=0`
- `bad_email_type_count=0`
- `bad_host_type_count=0`
- `bad_ip_type_count=0`
- `out_of_scope_host_count=0`
- `out_of_scope_email_count=0`
- `email_count=0`
- `host_count=518`
- `ip_count=514`
- Live source variability explains the host count difference between controlled runs.
- Repo remained clean after commit.

## Phase 7C ProjectDiscovery httpx Dependency Validation

Status: complete in isolation.

Scope:

- Phase 7C ProjectDiscovery httpx validation is complete in isolation.
- Phase 7 is not complete.
- This does not validate all external collectors.
- Remaining external collector validation is deferred.

Installation/identity:

- ProjectDiscovery httpx was installed via Homebrew.
- Installed binary path: `/opt/homebrew/bin/httpx`.
- Version/banner: `v1.9.0`, `projectdiscovery.io`.
- The installed binary was confirmed as ProjectDiscovery httpx, not the Python `httpx` package or another unrelated binary.
- Required wrapper flags were confirmed present:
  - `-json`
  - `-silent`
  - `-no-color`
  - `-td`
  - `-status-code`
  - `-title`
  - `-server`

Controlled module-only validation:

- Authorized target: `uaic.ro`.
- Authorization basis: Stefan previously confirmed authorization from the university Server Admin for passive OSINT external exposure validation for `uaic.ro`.
- Approved hosts only:
  - `uaic.ro`
  - `www.uaic.ro`
- Wrapper call: `modules.tech_fingerprint.run_tech_fingerprint("uaic.ro", ["uaic.ro", "www.uaic.ro"])`.
- No full CLI scan was run.
- No Subfinder/theHarvester/Shodan/HIBP modules were run during Phase 7C-2.
- No API keys were used.
- No PDF/report was generated.
- Controlled wrapper result:
  - `result_type list`
  - `record_count 2`
  - `bad_type_count 0`
  - `out_of_scope_count 0`
  - `uaic.ro` returned `status_code 301` with `Apache HTTP Server:2.4.26` / `SUSE`.
  - `www.uaic.ro` returned `status_code 302` with `Apache HTTP Server:2.4.26` / `SUSE`.
- Repo remained clean after validation.

## Phase 7D crt.sh Successful-Path Validation

Status: complete in isolation with coverage limits.

Scope:

- Phase 7D crt.sh successful-path validation is complete in isolation with coverage limits.
- Phase 7 is not fully complete while API-backed collectors remain deferred/not validated.
- crt.sh upstream reliability remains a known concern.
- No implementation change was made in Phase 7D.

Controlled module-only validation:

- Authorized target: `uaic.ro`.
- Authorization basis: Stefan previously confirmed authorization from the university Server Admin for passive OSINT external exposure validation for `uaic.ro`.
- No full CLI scan was run.
- No Subfinder/theHarvester/httpx/Shodan/HIBP modules were run.
- No API keys were used.
- No PDF/report was generated.
- Repo remained clean after validation.

Phase 7D-1 evidence:

- `run_crtsh_strict("uaic.ro", timeout=30)` timed out.
- It raised `RuntimeError`.
- Exception message:

```text
crt.sh request timed out for uaic.ro
```

- Separate `run_crtsh("uaic.ro", timeout=30)` returned without exception.
- The backward-compatible wrapper returned `list` with `802` records.
- Because `run_crtsh()` delegates to `run_crtsh_strict()` and catches `RuntimeError`, this showed live successful parsing could work, but quality metrics were not captured on that successful call.

Phase 7D-1B evidence:

- `run_crtsh("uaic.ro", timeout=60)` hit upstream `502`.
- It returned `[]` as designed.
- Error text:

```text
crt.sh returned non-200 status for uaic.ro: 502 Server Error: Bad Gateway for url: https://crt.sh/?q=%25.uaic.ro&output=json
```

- One strict retry, `run_crtsh_strict("uaic.ro", timeout=60)`, succeeded.
- Strict retry result:
  - `strict_result_type list`
  - `strict_record_count 802`
  - `strict_duplicate_count 0`
  - `strict_sorted_ok True`

Coverage limits:

- Successful strict run did not capture:
  - `bad_type_count`
  - `wildcard_residue_count`
  - `out_of_scope_count`
  - first/last sample entries
- Existing mocked tests cover bad type absence by expected parser output shape, wildcard normalization, out-of-scope filtering, multiline `name_value`, deduplication, sorting, and operational failure behavior.
- Live evidence confirms valid JSON parsing, list return shape, deduplication, and sorting.
- Upstream crt.sh appears intermittent based on timeout and 502 across approved calls.
- Retry/backoff/fallback may be considered later, but no implementation change was made in Phase 7D.

## Phase 7E Shodan Module-Only API Validation

Status: complete in isolation.

Scope:

- Phase 7E Shodan module-only API validation is complete in isolation.
- HIBP remains deferred/not validated.
- Phase 7 is not fully complete while HIBP remains deferred/not validated, unless explicitly declared out of scope.

Controlled module-only validation:

- Authorized target: `uaic.ro`.
- Authorization basis: Stefan previously confirmed authorization from the university Server Admin for passive OSINT external exposure validation for `uaic.ro`.
- API key source: macOS Keychain / local secure retrieval.
- API key was not printed.
- API key was not passed as a CLI argument.
- No key was committed or written to files.
- One Shodan module-only API validation call was run.
- No full CLI scan was run.
- No crt.sh/Subfinder/theHarvester/httpx/HIBP modules were run during this validation.
- No PDF/report was generated.
- Repo remained clean after validation.

Validation evidence:

- Key presence check printed only booleans:
  - `shodan_key_present True`
  - `shodan_key_length_nonzero True`
- Wrapper result:
  - `result_type list`
  - `record_count 100`
  - `bad_type_count 0`
  - `missing_required_key_count 0`
  - `duplicate_identity_count 0`
  - `sorted_ok True`
- First safe summaries were printed during validation without exposing the API key.
- Full Shodan result set was not stored in the repo.

## Phase 8A Full CLI MVP Validation

Status: passed with limits.

Scope:

- Phase 8A-2 full CLI MVP validation passed with limits.
- The integrated CLI now completes and generates a report after the Finding ID overflow fix.
- Approved MVP collectors in scope:
  - `crt.sh`
  - DNS
  - Subfinder
  - theHarvester
  - ProjectDiscovery httpx
  - Shodan
- HIBP remained out of MVP scope; no HIBP key was provided.
- Generated output artifacts remain ignored and uncommitted.

Authorization:

- Authorized target: `uaic.ro`.
- Authorization basis: Stefan previously confirmed authorization from the university Server Admin for passive OSINT external exposure validation for `uaic.ro`.

Phase 8A initial run:

- Full CLI MVP validation initially failed.
- Correct CLI invocation requires `--domain uaic.ro`; positional domain was rejected by Click.
- Corrected run reached aggregation/reporting but crashed before report generation.
- Root cause: aggregation attempted to create `FIND-1000`, but `Finding.id` accepted only `^FIND-\d{3}$`.
- No report was generated in the failed run.
- Repo remained clean.
- No Shodan key was printed.

Phase 8A-1 implementation fix:

- Commit: `7dc8bf8 fix(core): allow four digit finding ids`
- `Finding.id` pattern changed to `^FIND-\d{3,}$`.
- `FIND-001`, `FIND-999`, and `FIND-1000` are valid.
- Malformed IDs remain invalid.
- Offline aggregate test proves at least 1000 findings can be created.
- Verification passed: 172 tests.

Phase 8A-2 rerun:

- Verdict: PASS WITH LIMITS.
- Full CLI completed and generated:

```text
output/full-cli-mvp-validation/uaic.ro-exposure-report.pdf
```

- PDF size: `1091587` bytes.
- SHA-256:

```text
316ededd246a53cb6b06e5d697ba74de235be120c5e94c68d820f96a76a5cc46
```

- Shodan key was present via secure local retrieval and was not printed.
- CLI output included:

```text
httpx timeout for uaic.ro
```

- httpx timed out during the run, but report generation continued.
- PDF text extraction was unavailable because `pypdf` is not installed.
- Therefore module-status text inside the PDF was not independently extracted during Phase 8A-2.
- HIBP skipped status was inferred from no HIBP key, not confirmed from extracted PDF text.
- Repo remained clean.
- Generated PDF remains under ignored `output/` and should not be committed.

## Phase 8B Findings-vs-Inventory Refactor

Status: PASS WITH LIMITS after controlled full CLI validation.

Scope and goal:

- Phase 8B findings-vs-inventory refactor is complete through controlled full CLI validation.
- Phase 8B separates true security findings from asset inventory/evidence.
- The refactor avoids 1000-page PDFs caused by treating every discovered subdomain or Certificate Transparency entry as a finding.
- Raw OSINT value is preserved in inventory while findings stay actionable.
- Controlled full CLI rerun after the refactor passed with upstream/tooling limits.
- Generated output artifacts remain ignored and uncommitted.

Phase 8B-1 schema foundation:

- Commit: `60bcfcb feat(core): add scan inventory models`
- Added inventory item models and `ScanInventory`.
- Added default `ScanReport.inventory`.
- Added inventory count fields to `ScanSummary`.
- No behavior change.
- Verification passed: 182 tests.

Phase 8B-2 aggregation refactor:

- Commit: `ca9eb97 refactor(core): move discovered assets to inventory`
- Refactored `aggregate()` so generic discovered assets populate inventory:
  - `crtsh`
  - Subfinder
  - theHarvester hosts/emails/IPs
  - normal Shodan `80`/`443` services
  - tech fingerprints
- DNS findings and HIBP breach findings remain true findings.
- Shodan risky ports and records with vulnerabilities become bounded true findings.
- Synthetic 4000-subdomain regression was added.
- Verification passed: 192 tests.

Phase 8B-3 scoring refactor:

- Commit: `8bf7c78 refactor(core): preserve inventory counts in scoring`
- `score()` rebuilds summary from true findings plus inventory.
- Inventory counts survive scoring.
- Inventory volume does not create findings or raise risk by itself.
- Verification passed: 197 tests.

Phase 8B-4 report refactor:

- Commit: `6448c4b refactor(reporting): summarize inventory in reports`
- Report template now separates true findings from inventory.
- Executive summary shows true finding counts and inventory counts.
- Findings section renders true findings only.
- Empty findings show:

```text
No actionable findings identified.
```

- Inventory previews are capped at 100 items per inventory type.
- Truncation text uses:

```text
Showing first N of M items.
```

- Module status remains visible.
- Verification passed: 202 tests.

Phase 8B-5 synthetic large inventory validation:

- Verdict: PASS WITH LIMITS.
- Offline synthetic validation only.
- No live scans, APIs, full CLI validation, commits, or amendments were run.
- Synthetic report included:
  - 4000 subdomain inventory items
  - 1000 certificate inventory items
  - 250 service inventory items
  - 250 technology inventory items
  - 10 email inventory items
  - 3 true findings
- Generated artifact:

```text
output/synthetic-large-inventory/example.test-exposure-report.pdf
```

- PDF size: `67692` bytes.
- SHA-256:

```text
753ed653da80c2027047b89f4c846cd678fdfe4133aa0666d42d9b5a70ed6538
```

- Rendered HTML inspection confirmed:
  - domain was present
  - authorization string was present
  - inventory counts were present
  - true findings were present
  - truncation text was present
  - first and 100th subdomain were present
  - late subdomain `host-3999.example.test` was not present
  - module status was present
  - only 100 subdomain rows were previewed
- PDF text/page-count extraction was unavailable locally because `pypdf`, `pdftotext`, and `pdfinfo` were unavailable.
- Generated artifact remains ignored by `.gitignore` and uncommitted.

Phase 8B-6 controlled full CLI validation:

- Verdict: PASS WITH LIMITS.
- Authorized target: `uaic.ro`.
- Authorization string:

```text
Written authorization from UAIC Server Admin, Universitatea Alexandru Ioan Cuza Iași, approving passive OSINT external exposure validation for uaic.ro, provided to Stefan Irimia on 2026-05-07
```

- Exactly one scan was run.
- macOS Keychain was not visible to Codex, so Shodan was loaded from ignored `.env.local` fallback.
- `.env.local` was not printed, and the Shodan key was not printed.
- No HIBP key was intentionally provided.
- Generated artifact:

```text
output/full-cli-inventory-refactor-validation/uaic.ro-exposure-report.pdf
```

- PDF size: `65236` bytes / 64K.
- SHA-256:

```text
6b498c6da007b828176267f7a7a19633e4e27896269175f41e26736acfc9b27a
```

- Uploaded/inspected PDF evidence:
  - 22 pages
  - Overall Risk Rating: HIGH
  - Total findings: 39
  - High: 28
  - Medium: 5
  - Low: 0
  - Info: 6
  - Subdomains found: 3867
  - Emails found: 0
  - Credentials leaked: 0
  - Open ports: 100
  - Inventory evidence items: 514
  - Inventory section rendered separately from findings
  - Subdomain preview capped: Showing first 100 of 3867 items
  - Services/open ports preview capped: Showing first 100 of 100 items
- Module status from report:
  - `crtsh`: failed, 502 Bad Gateway
  - `dns_recon`: success
  - `subfinder`: success
  - `theharvester`: success
  - `shodan`: success
  - `hibp`: skipped, No discovered emails
  - `tech_fingerprint`: success
- CLI output limits:
  - `crt.sh` returned 502
  - ProjectDiscovery `httpx` timed out for `uaic.ro`
  - local `pypdf`, `pdftotext`, and `pdfinfo` were unavailable during the Codex run
- Verification:
  - `compileall` OK
  - `ruff` OK
  - `mypy` OK
  - `pytest`: 202 passed in 0.79s
- Generated output ignored:

```text
.gitignore:36:/output/*	output/full-cli-inventory-refactor-validation/uaic.ro-exposure-report.pdf
```

- Interpretation:
  - The integrated pipeline validates the Phase 8B findings-vs-inventory refactor.
  - The report is 22 pages / 64K instead of the old 1020-page / 1.09MB finding dump.
  - True findings are bounded and actionable.
  - Large discovered asset sets are represented as inventory counts and capped previews.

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
- CLI orchestration uses `check_dmarc_strict()` to distinguish confirmed absence from resolver failure.
- `run_subfinder()` returns records with `{"host": "...", "source": "..."}`.
- `run_theharvester()` returns fixed shape `{"emails": [], "hosts": [], "ips": []}` on failure.
- `check_hibp_emails()` may return partial results for per-email failures.
- `run_tech_fingerprint()` uses the ProjectDiscovery `httpx` CLI, not the Python `httpx` client.
- CLI orchestration uses `run_crtsh_strict()` so crt.sh operational failures are failed status, not clean empty output.
- `generate_report()` imports WeasyPrint lazily inside `_write_pdf()`.

## Current Test Inventory

After Phase 14 Romanian localization closeout:

- 98 module tests — core Phase 2 modules
- 22 module tests — email_security
- 9 module tests — admin_panels
- 9 module tests — web_security
- 15 module tests — leakcheck
- 13 module tests — urlscan_search
- 14 module tests — greynoise
- 33 aggregate/score tests
- reporting tests include Phase 13 synthetic enriched report QA and Phase 14
  Romanian localization assertions
- 27 CLI orchestration tests
- 3 smoke tests
- **374 passed, 2 skipped** (all offline; no live API calls in the test suite)

Previous baselines:
- 172 total after Phase 8A-1
- 202 total after Phase 8B-4
- 324 total after Phase 12 enrichment implementation

## Phase 12 Enrichment Implementation Closeout

Branch: `phase-12-romanian-report`

### New modules

Six optional enrichment modules were added, all passive and non-intrusive:

| Module file | Function | Category |
|---|---|---|
| `modules/email_security.py` | `run_email_security(domain)` | Email security posture |
| `modules/web_security.py` | `run_web_security(hosts, limit, timeout)` | Web security posture |
| `modules/admin_panels.py` | `run_admin_panels(hosts, limit, timeout)` | Admin panel detection |
| `modules/leakcheck.py` | `run_leakcheck(emails, api_key, timeout)` | Credential exposure |
| `modules/urlscan_search.py` | `search_urlscan_domain(domain, api_key, timeout, size)` | URL scan history |
| `modules/greynoise.py` | `run_greynoise(ips, api_key, timeout)` | IP threat context |

### Hard constraints preserved

- `--authorized-by` remains mandatory.
- No active exploitation, no brute force, no login attempts.
- urlscan: **search only** — never calls the submit endpoint.
- admin_panels: one GET per path, no wordlists, no recursion, no authentication.
- leakcheck: raw passwords and hashes are **never stored or rendered**.
- Missing API keys → `skipped` module status (not `failed`).
- Operational exceptions → `failed` module status.

### Updated core files

| File | Change |
|---|---|
| `core/models.py` | 6 new Pydantic v2 record types |
| `core/aggregate.py` | `EXPECTED_MODULES` 7→13; 6 new extractors |
| `core/score.py` | Severity/recommendation logic for new categories |
| `main.py` | 9 new CLI options, env fallbacks, module execution |
| `reporting/generator.py` | `_enrichment_signal_rows()`, enrichment signal rows in template data |
| `reporting/i18n.py` | 25 new strings per language (en + ro); updated `enumeration_body` |
| `reporting/templates/exposure_report.html` | Signal table loop for enrichment rows |

### New CLI flags

```
--leakcheck-api-key       LeakCheck API key (or LEAKCHECK_API_KEY env)
--urlscan-api-key         urlscan.io key, optional (or URLSCAN_API_KEY env)
--greynoise-api-key       GreyNoise API key (or GREYNOISE_API_KEY env)
--web-check-limit N       Max hosts for web/admin checks (default 50)
--skip-web-checks         Skip web security posture checks
--skip-admin-panel-checks Skip admin panel detection
--skip-urlscan            Skip urlscan.io enrichment
--skip-leakcheck          Skip LeakCheck enrichment
--skip-greynoise          Skip GreyNoise enrichment
```

### Verification

```text
git diff --check     — clean
compileall           — OK
ruff check .         — clean
mypy core reporting  — clean
pytest               — 324 passed in ~1.4s (all offline)
```

No live API calls were made during implementation or test validation.

## Phase 13 Synthetic Enriched Report QA Closeout

Status: complete.

- Added a synthetic enriched report generator for offline QA:
  `scripts/generate_synthetic_enriched_report.py`.
- Added English and Romanian rendering tests that cover every enrichment
  finding category and all 13 module statuses.
- PDF tests skip gracefully when WeasyPrint native dependencies are not
  available.
- Synthetic artifacts are generated under `output/synthetic-enriched/` and
  remain ignored by git.
- No live scans, live APIs, or API keys were used.

## Phase 14 Romanian Finding-Content Localization Closeout

Status: complete.

- Known Romanian finding titles and recommendations are localized in the
  presentation layer.
- Raw evidence text remains in the source language by design.
- Romanian executive summary INFO count wording now uses `1 informativă` for
  singular and `informative` for zero/plural.
- The localization is presentation-only: no `ScanReport` data, JSON artifacts,
  scoring, finding severities, scan logic, or provider behavior changed.
- Final validation: `374 passed, 2 skipped`.

### Known limitations

- LeakCheck enrichment is limited to what the API tier allows. At high email
  volume, results may be truncated or rate-limited.
- web_security and admin_panels operate on HTTP/S from the machine running the
  pipeline. Results may differ if the target uses IP-based access controls.
- GreyNoise community API covers a subset of IPs; unknown IPs (HTTP 404) are
  silently skipped, not flagged.
- urlscan.io search history completeness depends on whether the domain has been
  previously submitted to urlscan by any user. Low-traffic domains may return
  no results.
- Admin panel paths cover a fixed list of 13 common paths. Custom admin paths
  are not detected.

---

## Deferred/Optional Work

- Remaining external collector validation, only after explicit approval for binaries/API policy.
- Aesthetic polish for the PDF template.
- HIBP validation only with explicit approval.
- Retry/backoff/fallback strategy for crt.sh if upstream intermittency keeps affecting future validation or reporting.
- Full CLI MVP report text extraction can be revisited if `pypdf` or another approved extractor becomes available.
- ProjectDiscovery httpx timeout in full CLI validation may need tuning or smaller input control for repeated report validation.
- Potential portability review of Hatch build config using `only-include = ["main.py"]` alongside packages.
- DNS TXT parsing improvement in `modules/dns_recon.py` for multi-string TXT records.
- crt.sh URL encoding cleanup from hardcoded `%25` to `params={...}` if revisited.
- Integration tests for enrichment end-to-end paths (aggregate → score → report) are deferred; unit tests cover each layer independently.

## Safe Resume Prompt

Use this in a new chat:

```text
Continuing the DiogeNIS2 OSINT Pipeline on branch hermes-build. Read HANDOFF.md and confirm current state. Do not run real OSINT modules, network checks, API-key calls, PDF generation, or osint-recon scan unless I explicitly approve the exact action.
```

Expected understanding:

- Phase 6A synthetic/offline PDF validation is complete.
- Phase 6B-1 live validation ran once against `uaic.ro`, but evidence quality failed.
- Phase 6B-1B evidence-quality patch is complete in commit `0540fb5`.
- Phase 6B is complete for CLI/reporting/status semantics.
- Phase 7A Subfinder complete in isolation.
- Phase 7B theHarvester complete in isolation.
- Phase 7C ProjectDiscovery httpx complete in isolation.
- Phase 7D crt.sh successful-path validation is complete in isolation with coverage limits.
- Phase 7E Shodan module-only API validation is complete in isolation.
- Phase 8A-2 full CLI MVP validation passed with limits.
- The integrated CLI now completes and generates a report after the Finding ID overflow fix.
- httpx timed out during the run, but report generation continued.
- PDF text extraction was unavailable, so module-status text was not independently extracted.
- Generated output artifacts remain ignored and uncommitted.
- HIBP remains deferred/not validated.
- Phase 7 is not fully complete while HIBP remains deferred/not validated, unless explicitly declared out of scope.
- crt.sh upstream reliability remains a known concern.
- `--authorized-by` is mandatory for every CLI scan.
- Generated artifacts under `output/` are ignored and should not be committed by default.
