# 📋 HANDOFF v2 — OSINT Pipeline / Hermes Agent

Save this as `~/projects/osint-pipeline/HANDOFF.md` (overwrite the previous version). Use this to resume in a new chat.

## Quick resume instructions for new chat

Open new chat with:

> "Continuing the OSINT pipeline project with Hermes Agent + DeepSeek V4 Pro. Read this handoff and confirm understanding before we proceed. Don't suggest actions until I describe where we are right now."

Then paste this whole document.

## Project: DiogeNIS2 OSINT Pipeline

Passive reconnaissance automation wrapper. Input client domain → run 7 OSINT modules → merge results → generate branded PDF report. For Romanian cybersecurity consultancy doing NIS2 external exposure assessments.

- Repo: `~/projects/osint-pipeline` on macOS (MacBook)
- Branch: `hermes-build` (not pushed to remote)
- Latest tag: `phase-1-complete` at commit `c433750`
- Design doc: `DESIGN.md` in repo root (904 lines, but build order has been UPDATED — see below)
- Owner: Stefan (stefirm-dev)

## Stack

| Component | Choice |
|---|---|
| Agent | Hermes Agent (Nous Research) |
| Model | deepseek-v4-pro via DeepSeek API |
| Sandbox | Local backend (Docker mount not configured; acceptable risk for current phases) |
| Python | 3.11 (`/Users/stef.irm/.local/bin/python3.11`) |
| venv | `.venv/` in repo |
| Build | hatchling (PEP 621 in pyproject.toml) |
| CLI | Click (entry point: `osint-recon scan`) |
| Models | Pydantic v2 |
| Lint | ruff (selects: E, F, I, B, UP, N, line-length 100) |
| Type check | mypy strict for `core/`, lenient elsewhere |
| Tests | pytest + pytest-mock + responses |
| CI | GitHub Actions on push/PR to main |
| Reporting | Jinja2 → WeasyPrint (PDF) |
| Auth gate | `--authorized-by` required on every scan |

## Decisions LOCKED (do not relitigate)

- Python pipeline only. n8n section in DESIGN.md is OUT OF SCOPE.
- Pydantic v2 models, not dataclasses.
- `Finding.sources: list[str]` — multiple sources can corroborate; preserve all (NOT singular `source: str` from original DESIGN.md).
- Modules are pure — receive `api_key` as parameter; never read config/env. `main.py` injects keys.
- Module failures don't halt pipeline — return empty result, log WARNING, record in `ScanReport.module_status`.
- HIBP is sequential after theHarvester. Signature: `check_hibp_emails(emails: list[str], api_key: str) -> list[dict[str, object]]` (commit dbcb850).
- Tech fingerprint uses httpx CLI (ProjectDiscovery), not Wappalyzer.
- English-only strings. Romanian localization deferred.
- All tests mock external I/O. Real network only allowed in explicit sanity-check commands.
- `--authorized-by` required on every scan; embedded in report metadata as legal paper trail.
- All modules follow `docs/MODULE_PATTERN.md`. Deviations require explicit justification in the prompt.
- Total collected tests: **153 passed** (pytest verified after Phase 5,
  implementation commit `4d66258`).  26 tests for aggregate/score
  (Phase 3), 95 tests for 7 OSINT modules (Phase 2a–2g), 3 smoke tests,
  16 tests for reporter (Phase 4), and 13 tests for CLI orchestration
  (Phase 5).
- `check_dmarc` returns `str | None`, not `bool` (commit `91fd67e`).  The
  policy string (`reject` / `quarantine` / `none` / `None`) is a strict
  superset — `bool(check_dmarc(...))` still functions as a presence check.
  Scorer needs the policy value to distinguish enforcing policies
  (`p=reject`, `p=quarantine`) from monitor-only (`p=none`).
- `run_subfinder` returns `list[dict[str, str]]`, not `list[str]`.
  Each record is `{"host": "<subdomain>", "source": "<upstream>"}`.
  Preserves source attribution for cross-module corroboration in the
  aggregator.  Deviation from DESIGN.md; `[r["host"] for r in result]`
  recovers the original `list[str]` behavior.
- `modules/shodan_recon.py` (not `modules/shodan.py`) to avoid
  shadowing the `shodan` Python SDK on import.  Function signature
  `run_shodan(domain, api_key)` unchanged.  Future modules should
  preempt similar SDK-name collisions by suffixing `_recon`.
- `check_hibp_emails` returns PARTIAL results on mid-scan auth
  failure (HTTP 401), not `[]` (commit `dbcb850`).  Per-email
  failures (timeout, 429, other 4xx/5xx, unexpected exceptions
  including JSONDecodeError) skip that email and continue.
  Return-list length may be less than input length.  Justification:
  a 401 mid-list is not the same failure mode as a 401 on email
  #1 — emails already processed are real, recoverable data;
  discarding them would force a full re-scan with a fresh key.
  Symmetric with the per-email 429/timeout skip behavior.
  Asymmetric with shodan_recon's empty-key-returns-[] because
  empty-key-from-start is a configuration error with no work to
  preserve, whereas auth-revoked-mid-scan has partial work worth
  keeping.  Documented in modules/hibp.py module + function
  docstrings.
- `run_tech_fingerprint` returns `list[dict[str, Any]]`, not
  `list[dict]` (commit `59d62ce`).  Required by mypy strict;
  same `list[dict[str, ...]]` pattern as Phase 2f HIBP.
- `aggregate()` produces `ScanReport` with `severity="INFO"`
  placeholder and `recommendation=""` placeholder on every
  finding.  `score()` overwrites both (commit `a922d57`).
- `get_risk_rating(summary) -> str` is a pure helper in
  `core/score.py`, NOT a field on `ScanSummary`.  Derives
  `"HIGH"` / `"MEDIUM"` / `"LOW"` / `"INFO"` from summary counts.
  Reporter calls this in Phase 4.
- `check_dmarc()` runs separately from `run_dns_recon()`.
  main.py (Phase 5) merges `check_dmarc(domain)` result as
  `dns_output["dmarc"]` before passing to `aggregate()`.
  `aggregate()` expects the merged key.
- Dedup only within same `(category, affected_asset)` tuple.
  Different categories = different findings, even for the same
  entity (e.g. admin@example.com as `email` vs `credential_leak`).
- crtsh findings are `category="certificate"` — NOT `"subdomain"`.
  They never dedup with subfinder/theHarvester subdomains.
- theHarvester `hosts` use `category="subdomain"` (not `"host"`).
  `"host"` category removed entirely.  theHarvester hosts dedup
  with subfinder on `(subdomain, lowercased_hostname)`.
- HIBP entries with `breached=False` produce NO finding.
  Only breached accounts get `credential_leak` findings.
- `"spf"` key in dns_recon output is skipped by aggregate
  (redundant — SPF is already in the TXT record finding).
- Finding IDs are sequential FIND-001 through FIND-NNN,
  zero-padded to 3 digits, assigned after cross-module dedup.
- Findings sorted by `(category, title)` for deterministic output.
- `generate_report(report, output_path, template_dir) -> None` renders a
  scored ScanReport into a branded PDF via Jinja2 + WeasyPrint
  (commit `870e192`).  WeasyPrint is imported lazily inside
  ``_write_pdf`` so the module remains importable when Pango/Cairo
  native libraries are absent on macOS.
- Reporter failures log ERROR and re-raise — unlike modules which
  silently return empty on failure.  If the report cannot be
  generated, the scan run produced nothing; this is an error.
- Jinja2 autoescaping is enabled for HTML/XML via
  ``select_autoescape(["html", "xml"])``.  Finding evidence and
  module names may contain untrusted external text.
- Reporter tests mock WeasyPrint entirely (``_write_pdf`` via
  ``unittest.mock.patch``, or pre-populate ``weasyprint`` mock in
  ``sys.modules``).  No native library dependency for tests.
- Real PDF generation on macOS requires Homebrew native libraries
  on macOS: ``brew install pango cairo glib gobject-introspection``.
  In Stefan's shell, WeasyPrint imports when Python is run with
  ``DYLD_FALLBACK_LIBRARY_PATH="/opt/homebrew/lib:${DYLD_FALLBACK_LIBRARY_PATH}"``.
- Phase 5 integration is complete in implementation commit `4d66258`.
  Click CLI now orchestrates modules → `aggregate()` → explicit
  `ModuleStatus` override → `score()` → `generate_report()`.
  `--authorized-by` remains required and is embedded in
  `ScanMetadata`/the rendered report.  Shodan is skipped without a
  CLI/env API key.  HIBP is skipped without discovered emails or
  without a CLI/env API key.  DMARC is merged into
  `dns_output["dmarc"]`.  Module exceptions become failed
  `ModuleStatus` entries and the pipeline continues with neutral
  output.  Empty successful module outputs are marked success.
  Reporter failure is fatal/nonzero.  PDF output path is deterministic:
  `<domain>-exposure-report.pdf` under `--output`.  No Phase 6 sample
  report has been generated.
- Phase 6A synthetic/offline PDF rendering validation is complete.
  This was not a live scan. No OSINT modules were run, no network
  checks were run, no API keys were used, and no project CLI scan was
  run.  A synthetic in-memory ``ScanReport`` for ``example.test`` was
  rendered via ``generate_report()`` with authorization string
  ``Synthetic validation approved by Stefan / stefirm-dev, local offline test only``.
  The generated artifact was ``output/example.test-exposure-report.pdf``
  (PDF document, version 1.7; size=27735; header=b'%PDF-1.7';
  is_pdf=True).  The artifact was generated under ``output/`` and
  intentionally not committed; it is ignored by ``.gitignore`` via
  ``/output/*``.  The temporary script lived under ``/tmp`` and was
  removed.  Commit `48d9c99` updated ``.gitignore`` to ignore generated
  output artifacts recursively.  Phase 6B authorized live validation
  remains not started and requires explicit approval.

## Build order — UPDATED (supersedes DESIGN.md's 6-week plan)

⚠️ Critical: DESIGN.md's original Week 1 says "build 3 modules + aggregator together." That was superseded. Use this:

| Phase | Scope |
|---|---|
| Phase 2a | crt.sh only (NEXT) |
| Phase 2b | dns_recon |
| Phase 2c | subfinder |
| Phase 2d | theharvester |
| Phase 2e | shodan |
| Phase 2f | hibp |
| Phase 2g: tech_fingerprint | ✅ Done. Commit `59d62ce`. 13 tests green, ruff/mypy clean. Real-network happy-path deferred (httpx binary not installed). |
| Phase 3: aggregator + scorer | ✅ Done. Commit `a922d57`. 26 tests green, ruff/mypy clean. |
| Phase 4: reporter | ✅ Done. Commit `870e192`. 16 tests green (0.07s), ruff/mypy clean. Real PDF deferred (WeasyPrint native libs absent). |
| Phase 5 integration | ✅ Complete, impl `4d66258`. 153 passed, ruff/mypy clean. |
| Phase 6A synthetic PDF validation | ✅ Complete. Offline synthetic report rendered; artifact ignored and not committed. |
| Phase 6B authorized live validation | ⏳ Not started. Requires explicit approval. |

Historical build order used one module per phase. Aggregator/score and reporting are now complete; Phase 6A synthetic PDF validation is complete, and Phase 6B authorized live validation remains not started.

The agent confirmed this updated order at end of last session. If a future session drifts back to DESIGN.md's original plan, correct it.

## Module signatures (locked)

```python
# modules/
run_subfinder(domain: str) -> list[str]
run_theharvester(domain: str) -> dict[str, list[str]]  # {"emails": [], "hosts": [], "ips": []}
run_shodan(domain: str, api_key: str) -> list[dict]
check_hibp_emails(emails: list[str], api_key: str) -> list[dict]
run_dns_recon(domain: str) -> dict
check_dmarc(domain: str) -> str | None  # policy: "reject"|"quarantine"|"none"|None. Deliberate deviation from DESIGN.md; bool() preserves presence semantics.
run_crtsh(domain: str, timeout: int = 30) -> list[str]
run_tech_fingerprint(domain: str, subdomains: list[str]) -> list[dict]

# core/
aggregate(module_outputs: dict[str, Any], domain: str, meta: ScanMetadata) -> ScanReport
score(report: ScanReport) -> ScanReport

# reporting/
generate_report(report: ScanReport, output_path: Path, template_dir: Path) -> None


## Phase status

| Phase | Status |
|---|---|
| Phase 0: Comprehension | ✅ Done. Agent surfaced 9 valid clarifying questions. |
| Phase 1: Skeleton | ✅ Done. Tag `phase-1-complete`, commit `c433750`. 31 files, 1,767 lines (incl. DESIGN.md). All 6 verifications green. |
| Phase 2a: crt.sh | ✅ Done. Commit `705acdb`. 11 tests green, ruff/mypy clean. Real-network happy-path sanity deferred (crt.sh 502 outage at commit time). |
| Phase 2b: dns_recon | ✅ Done. Commit `91fd67e`. 16 tests green, ruff/mypy clean. Real-network sanity verified (google.com, DMARC=reject). |
| Phase 2c: subfinder | ✅ Done. Commit `64cf798`. 15 tests green, ruff/mypy clean. Real-network sanity deferred (binary not installed). |
| Phase 2d: theharvester | ✅ Done. Commit `fc36144`. 11 tests green, ruff/mypy clean. Real-network sanity deferred (binary not installed). |
| Phase 2e: shodan | ✅ Done. Commit `36430c8`. 12 tests green, ruff/mypy clean. Real-network sanity deferred (API key unavailable). |
| Phase 2f: hibp | ✅ Done. Commit `dbcb850`. 15 tests green, ruff/mypy clean. Real-network sanity deferred (API key unavailable). |
| Phase 2g: tech_fingerprint | ✅ Done. Commit `59d62ce`. 13 tests green, ruff/mypy clean. Real-network sanity deferred (binary not installed). |
| Phase 3: aggregator + scorer | ✅ Done. Commit `a922d57`. 26 tests green (0.03s), ruff/mypy clean. 23 findings from composite fixture, severity counts verified. |
| Phase 4: reporter | ✅ Done. Commit `870e192`. 16 tests green (0.07s), ruff/mypy clean. Template verified against production exposure_report.html. |
| Phase 5 integration | ✅ Complete, impl `4d66258`. Click orchestration wired with explicit ModuleStatus override; 153 passed, ruff/mypy clean. |
| Phase 6A synthetic PDF validation | ✅ Complete. Offline synthetic report rendered for `example.test`; artifact ignored and not committed. |
| Phase 6B authorized live validation | ⏳ Not started. Requires explicit approval; no live scan has been run. |

## Current verification

- py_compile main.py tests/test_main.py OK
- ruff clean
- mypy core/ reporting clean
- pytest tests/test_main.py: 13 passed
- pytest total: 153 passed

## Phase 2a workflow (current)

The Phase 2a prompt was pasted asking for crt.sh implementation with:
- 10 specific test cases mocked via `responses` library
- Fixture file at `tests/fixtures/crtsh_sample.json`
- Real-network sanity check as the only allowed real I/O
- Plan-first → implement → verify → diff review → commit (4 checkpoints)

Verification commands (must all pass before commit):

```bash
.venv/bin/python -m py_compile $(find . -name "*.py" -not -path "./.git/*" -not -path "./.venv/*")
.venv/bin/ruff check .
.venv/bin/mypy core/
.venv/bin/pytest -v
.venv/bin/osint-recon scan --domain example.com --authorized-by "verification test"


Plus real-network sanity:

```bash
.venv/bin/python -c "from modules.crtsh import run_crtsh; print(run_crtsh('example.com')[:10])"


## After Phase 2a commits

1. Have agent write `docs/MODULE_PATTERN.md` documenting the conventions used (logging style, error handling, test structure, fixture format). Subsequent module prompts then say: "Implement X following docs/MODULE_PATTERN.md."
2. Save updated build order to `docs/BUILD_ORDER.md` so future sessions don't drift back to DESIGN.md's original plan. (See "Insight" below.)
3. Move to Phase 2b (dns_recon) using the same prompt template, just swapping function/test details.

## Tech debt (non-blocking, address after Phase 2)

- `core/models.py` docstring previously claimed immutability deferred to
  Phase 3.  Resolved: docstring now accurately states models are mutable
  by design.  Commit: reconciliation cleanup batch.
- `ScanReport.summary` `default_factory` was corrected from a lambda
  wrapper to `default_factory=ScanSummary` in commit 7e47770.  Mypy
  clean.  RESOLVED.
- `[tool.mypy.overrides] module` was corrected from `"core.*"` to
  `["core", "core.*"]` in commit 7e47770 — bare `core/__init__.py`
  now correctly receives strict mode.  RESOLVED.
- Hatch build uses `only-include = ["main.py"]` alongside packages — works but worth verifying portability.
- `modules/crtsh.py` uses hardcoded `%25` in f-string for crt.sh
  wildcard. Idiomatic fix is `params={'q': f'%.{domain}', ...}` (let
  requests handle URL encoding). Non-blocking; consider at end of Phase 2.
- `modules/dns_recon.py` TXT parsing uses `str(rdata).strip('"')` which
  mangles multi-string TXT records (records joined from 255-byte chunks
  lose interior quotes).  Robust fix: `b"".join(rdata.strings).decode()`.
  Defer until a real domain trips it.
- `types-requests` is declared in `pyproject.toml` dev dependencies
  (commit 7e47770) but not installed in the venv.  Run
  `pip install types-requests` to enable full mypy type coverage for
  `requests`-based modules.  Mypy currently has
  `ignore_missing_imports = true` so this is non-blocking.

## Deferred sanity rechecks

- **Phase 2a / crt.sh** (commit 705acdb): real-network happy-path call
  deferred — crt.sh returned 502 site-wide at commit time. Re-run:
  ```bash
  .venv/bin/python -c "from modules.crtsh import run_crtsh; print(run_crtsh('example.com')[:10])"
  ```
  once crt.sh is reachable. Expect a non-empty list of names ending in
  `.example.com`. If it returns `[]` when crt.sh is clearly up, the
  `%25` URL encoding fix is wrong — refactor to
  `params={'q': f'%.{domain}', 'output': 'json'}`.
- **Phase 2c / subfinder** (commit 64cf798): real-network happy-path
  call deferred — subfinder not installed on PATH at commit time
  (`brew install subfinder` needed).  Error path (FileNotFoundError
  → WARNING + `[]`, 0.00s elapsed) verified live.  Re-run after
  installation:
  ```bash
  .venv/bin/python -c "from modules.subfinder import run_subfinder; \
    r = run_subfinder('hackerone.com'); \
    print(f'{len(r)} records, {len(set(x[\"host\"] for x in r))} unique hosts')"
  ```
  Expect non-empty results with multiple sources (crtsh, virustotal,
  alienvault, etc.).
- **Phase 2d / theHarvester** (commit fc36144): real-network
  happy-path call deferred — theHarvester not installed on PATH
  at commit time (`brew install theharvester` needed, or
  `pipx install theHarvester`).  Error path (FileNotFoundError
  → WARNING + fixed-shape empty dict, 0.00s elapsed) verified
  live.  Re-run after installation:
  ```bash
  .venv/bin/python -c "from modules.theharvester import run_theharvester; \
    r = run_theharvester('hackerone.com'); \
    print(f'emails={len(r[\"emails\"])}, hosts={len(r[\"hosts\"])}, ips={len(r[\"ips\"])}')"
  ```
  Expect non-empty results across at least one of the three
  categories.
- **Phase 2e / shodan** (commit 36430c8): real-network happy-path
  call deferred — `SHODAN_API_KEY` not set in environment at commit
  time.  Empty-API-key path verified live (0.00s, WARNING "API key
  empty", 0 banners — guard fires before SDK instantiation).
  Re-run after setting the env var:
  ```bash
  SHODAN_API_KEY=<key> .venv/bin/python -c "from modules.shodan_recon import run_shodan; \
    r = run_shodan('scanme.nmap.org', '$SHODAN_API_KEY'); \
    print(f'{len(r)} banners'); print('first:', r[:1])"
  ```
  Expect non-empty list with 8-key normalized banner dicts.  If
  `APIError` fires (invalid key, rate limit), that counts as error-
  path verification.
- **Phase 2f / hibp** (commit dbcb850): `HIBP_API_KEY` unset at
  commit time.  Empty-key path verified live (0.00s, WARNING
  "API key empty", `[]` returned, guard fires before HTTP).  Live
  happy-path deferred.  Re-run command once key available:
  ```bash
  HIBP_API_KEY=<key> .venv/bin/python -c "from modules.hibp import check_hibp_emails; r = check_hibp_emails(['test@example.com'], '$HIBP_API_KEY'); print(r)"
  ```
  Expect 1 result with `breached=True` and a non-empty alphabetized
  breaches list (`test@example.com` is HIBP's documented test
  account).
- **Phase 2g / tech_fingerprint** (commit 59d62ce): real-network
  happy-path call deferred — httpx (ProjectDiscovery) binary not
  installed at commit time (`brew install httpx` needed).  Error
  path (FileNotFoundError → WARNING + `[]`) verified live.
  JSON key mapping (`host`, `status_code`, `title`, `tech`,
  `webserver→server`) based on httpx source inspection — verify
  against live output once binary installed:
  ```bash
  .venv/bin/python -c "from modules.tech_fingerprint import run_tech_fingerprint; \
    r = run_tech_fingerprint('hackerone.com', []); \
    print(f'{len(r)} results'); print(r[:2])"
  ```
  Expect non-empty results with all 5 keys populated.  If key
  names have diverged from source inspection, update the module's
  JSON field mapping.

## Open environmental issues

- **Install subfinder, theHarvester, and ProjectDiscovery httpx before
  Phase 5 integration.**  End-to-end validation needs all three CLI
  tools on PATH.  Install commands (macOS):
  - `brew install subfinder`
  - `brew install theharvester` (or `pipx install theHarvester`)
  - `brew install httpx` (ProjectDiscovery Go binary)
  - Or via Go: `go install github.com/projectdiscovery/httpx/cmd/httpx@latest`
- Hermes Docker sandbox not configured. Currently `terminal.backend: local`. For Phase 2 work (writing code, light shell), local is fine. Reconsider before unsupervised runs.
- tirith security scanner enabled but binary not installed — falls back to regex. Acceptable for now.
- CI targets `main` but working on `hermes-build`. CI fires only on merge.

## Insight: Hermes session memory behavior

When resuming via `hermes --continue`:

- ✅ Implementation decisions survived (Pydantic v2, `sources: list[str]`, `authorized_by`) — because they exist as code.
- ❌ Process decisions DID NOT survive (one-at-a-time, defer aggregator) — because they only existed in chat.

Lesson: write process/sequencing decisions to files in the repo (e.g., `docs/BUILD_ORDER.md`). The agent rediscovers them via filesystem reads on resume.

## Hermes operational notes

- `/busy queue` = queue messages for next turn (preferred for non-urgent input)
- `/busy steer` = mid-run injection (use sparingly)
- `Ctrl+C` / `/stop` = interrupt cleanly
- `hermes config show` = view config
- `hermes config edit` = edit `~/.hermes/config.yaml`
- `hermes --continue` = resume last session
- `hermes sessions` = list all sessions
- Skills: `~/.hermes/skills/` — review periodically (memory-poisoning hygiene)
- Costs: ~$0.07–0.70 per phase observed (DeepSeek V4 Pro at 75% discount until 2026-05-31)
- Context budget: ~78K/1M used after Phase 1; expect 30-50K growth per phase. Plan fresh session at ~500K.

## Hermes behavioral patterns observed

- Eager to batch — must explicitly say "ONE AT A TIME" in prompts.
- Self-corrects effectively through 4+ issues in Phase 1 (packaging, spec deviation, ruff, mypy strict).
- Drifts back to original specs on resume — the build-order regression in this session is a known failure mode. Pre-empt with a quick context check before each session.
- Follows checkpoints when explicit — "show plan, wait for approval, then implement, then verify, then commit" worked perfectly.

## Known failure modes

These are recurring display/process bugs observed across phases.
Countermeasures are listed with each.

### FM #3 — Display strips markdown delimiters

Chat-display rendering strips all markdown-significant characters:
dunders (``__name__`` → ``name``), backtick code fences
(``\`\`\` `` → invisible), ``#`` comment markers.  **cat/grep visual
inspection cannot verify these characters** because their output
passes through the same stripping layer.

Countermeasures:
- Counts: ``grep -c``, ``wc -l``
- Byte dumps: ``xxd``, ``od -c``
- Hashes: ``shasum -a 256``
- Positive test evidence: green pytest on the suspect code path

### FM #8 — Tool-display blocks invisible to reviewer

Tool output panels (``read_file``, ``cat``, ``sed`` commands) are
visible to Hermes but NOT to the reviewer reading pasted output.
All file contents must be typed **inline as prose** in the
assistant text reply between ``===== BEGIN ... =====`` /
``===== END ... =====`` markers.  Precedent: Phase 2d/2e/2f
multiple rounds of re-pasting because tool output didn't propagate.

### FM #10 — Partial schema reads ("verified" summaries)

"Verified" summaries of external schemas are partial reads, not
verification.  Requirements: (a) literal source excerpt with
path/URL between BEGIN/END markers, (b) full key/field list, not
summary.  Precedent: Phase 2d theHarvester schema "verified" but
``linkedin_users`` vs ``linkedin_people`` mismatch caught late.

### FM #11 — Patch-operation brittleness

Incremental ``patch()`` calls are brittle; multi-attempt loops
common for >3 edits on a single file.  For files requiring many
signature/structural changes, request a full file rewrite instead
of chained patches.  Precedent: Phase 2e ``replace_all`` cascade
produced invalid parameter names.

## Phase 2a prompt (for reference — already pasted)


Starting Phase 2. We'll implement modules ONE AT A TIME, not in batch. Aggregator and scorer come AFTER all modules are real — don't touch them yet.

First module: modules/crtsh.py — Certificate Transparency lookup.

**Functional requirements:**
- Function: run_crtsh(domain: str, timeout: int = 30) -> list[str]  (signature already in the stub)
- Query https://crt.sh/?q=%.{domain}&output=json
- Parse the response JSON; for each entry, extract the name_value field and split on newlines (crt.sh sometimes returns multiple names per cert)
- Normalize: strip whitespace, lowercase, remove duplicates, strip wildcard prefixes ("*.foo.com" → "foo.com"), filter to keep only names ending in ".{domain}" or equal to "{domain}"
- Return a sorted list of unique subdomains

**Error handling — must handle gracefully (return empty list, log a WARNING):**
- HTTP non-200 status
- requests.Timeout
- requests.ConnectionError
- JSON parse error
- Empty response

**Logging:**
- Use logging.getLogger(__name__)
- INFO on entry: "Querying crt.sh for {domain}"
- INFO on exit: "Found {n} unique subdomains for {domain}"
- WARNING on errors with the exception type + message

**Tests in tests/modules/test_crtsh.py:**
Use the `responses` library (already in dev deps) to mock HTTP. Cover:
1. Happy path — returns expected subdomains given realistic crt.sh JSON fixture
2. Deduplication — same name appears in multiple entries, only one in output
3. Wildcard normalization — "*.foo.example.com" becomes "foo.example.com"
4. Out-of-scope filtering — entries for unrelated domains are excluded
5. Multi-line name_value — single entry with newline-separated names is split correctly
6. HTTP 500 → returns []
7. HTTP timeout (use responses' body=requests.Timeout()) → returns []
8. ConnectionError → returns []
9. Malformed JSON → returns []
10. Empty list response → returns []

**Test fixture:**
Create tests/fixtures/crtsh_sample.json with at least 6 realistic entries:
- 2 normal subdomains
- 1 wildcard entry
- 1 entry with multiple newline-separated names
- 1 duplicate of an earlier entry
- 1 unrelated domain that should be filtered out

**Constraints:**
- NO real network calls. Every test mocks the HTTP layer via the `responses` library.
- Type hints on every function and test
- Docstrings on every test explaining what it verifies

**Workflow:**
1. Show me your implementation plan first: which files you'll create/modify, the structure of the fixture JSON, and the key parsing logic in pseudocode. WAIT for my approval.
2. After approval: implement, run pytest tests/modules/test_crtsh.py -v, then ruff check + mypy core/, paste full output.
3. Sanity check: in a separate command, run a real-network call: python -c "from modules.crtsh import run_crtsh; print(run_crtsh('example.com')[:10])". This is the only place a real network call is allowed — it confirms the module works end-to-end.
4. Show final diff. WAIT for approval before commit.

Do not proceed to other modules. Just crt.sh.


## How to resume in a new chat

1. Open new chat with: "Continuing OSINT pipeline project. Read HANDOFF.md and confirm understanding. Don't suggest actions until I describe current state."
2. Paste this document.
3. Tell the assistant the current state of the Hermes session (e.g., "Hermes is mid-Phase-2a, just finished implementing crt.sh, awaiting my approval to commit").
4. Ask: "What's the next thing I should do?"
5. Proceed.

## Sanity-check questions for new chat (verify it understood handoff)

1. What phase are we on, and what's the next module after crt.sh?
2. Why is `Finding.sources` a list, not a string?
3. When does aggregator get implemented?
4. What CLI flag is required as authorization attestation?
5. Where do module conventions live?

Correct answers: 2a (or current phase) / dns_recon / list because multiple sources strengthen evidence / `--authorized-by` / `docs/MODULE_PATTERN.md`.

---

End of HANDOFF v2. Last updated: end of Phase 1 / start of Phase 2a session.
