# Module Implementation Pattern

Conventions established in Phase 2a (`modules/crtsh.py`) and used by all
subsequent reconnaissance modules.  Follow this pattern exactly for every
module.

## Function signature

Every module exposes exactly one public function (plus optional helpers).
Type hints on **every** function, parameter, and return value.

```python
def run_MODULE(domain: str, ...) -> ReturnType:
```

If the module receives additional inputs from other modules (e.g.  HIBP
receives a list of emails), pass them as explicit parameters — modules
never reach into each other's internals.

## Module file naming

When a module file name would collide with an installed Python
package (e.g. ``shodan.py`` would shadow ``import shodan``),
suffix the file ``_recon`` instead.  The function name is
unchanged — only the file is renamed.  Precedent:
``modules/shodan_recon.py`` (Phase 2e).  Apply this rule
proactively when adding new modules that import an SDK with
the same name.

### ProjectDiscovery httpx naming

The ``tech_fingerprint`` module uses **ProjectDiscovery httpx**,
a Go binary for HTTP probing, NOT the Python ``httpx`` HTTP client
library.  When ambiguity matters, prefer ``httpx (ProjectDiscovery)``
or ``pd-httpx``.  Install via ``brew install httpx`` (macOS) or
``go install github.com/projectdiscovery/httpx/cmd/httpx@latest``.

## Domain normalization

Always normalise the input domain as the **first line after the logger
call**:

```python
domain = domain.strip().lower()
```

This prevents case/surrounding-whitespace bugs in string comparisons
(e.g.  ``name == domain`` or ``name.endswith(f".{domain}")``).

## Logging

```python
import logging
logger = logging.getLogger(__name__)
```

Three message patterns, no exceptions:

| Level | When | Template |
|-------|------|----------|
| `INFO` | Function entry | `"Querying <source> for {domain}"` |
| `INFO` | Function exit (success) | `"Found {n} <items> for {domain}"` |
| `WARNING` | Any error path | `"<source> <error type> for {domain}: {details}"` |

Never `ERROR` level — module failures are expected and handled upstream.
Never `print()`.

## Error handling shape

Every network/external call is wrapped in a `try/except` block.  Each
known failure mode gets its own `except` clause → log WARNING →
**return an empty result** (empty list or empty dict, depending on the
return type).  The pipeline never halts because one module failed.

Template:

```python
try:
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    data = response.json()
except requests.Timeout:
    logger.warning("...")
    return []
except requests.ConnectionError:
    logger.warning("...")
    return []
except requests.HTTPError as exc:
    logger.warning("...")
    return []
except (ValueError, requests.JSONDecodeError):
    logger.warning("...")
    return []
```

For CLI-based modules (subprocess), the pattern is analogous:
`subprocess.CalledProcessError`, `FileNotFoundError`, `subprocess.TimeoutExpired`.

## %-encoding gotcha for URL APIs

**When a REST API uses a bare `%` as a query wildcard** (like crt.sh's
`?q=%.example.com`), you **must** pass it as the already-encoded form
`%25` in Python code:

```python
# WRONG — requests encodes bare % to %25, producing "%25.example.com"
url = f"https://api.example.com/?q=%.{domain}"

# RIGHT — %25 survives requests' URL preparation as-is
url = f"https://api.example.com/?q=%25.{domain}"
```

Verify with `requests.Request('GET', url).prepare().url` — if the
`%25` becomes `%2525` you've double-encoded.

## Schema verification

When a module consumes external tool output (CLI JSON, API
response), the **full schema** must be verified at plan-review
time:

- Paste the literal upstream output or documentation excerpt
  (with source URL/file path) between BEGIN/END markers.
- Include **all** keys — not a summary.
- Partial reads are a known failure mode (Phase 2d theHarvester
  schema verified from incomplete docs excerpt; Phase 2g httpx
  key mapping based on source inspection, not live output).

If the upstream tool is not available at plan-review time, note
that explicitly and designate the key mapping as provisional.
Add a source-inspection comment in the module and a deferred-
sanity-recheck entry in HANDOFF.md.

## Return-value normalisation

- Strings: always `.strip().lower()`
- Lists: sorted, deduplicated (use `set()` then `sorted()`)
- Wildcard prefixes (`*.`): strip exactly 2 characters before
  applying domain/scope filters
- FQDN trailing dots: strip exactly **one** trailing dot from
  FQDN-bearing fields (MX hosts, NS targets, SOA mname/rname).
  Never call ``rstrip(".")`` — that would strip multiple dots or
  destroy RFC 7505 null MX records (``"0 ."``), where the bare
  ``.`` is semantically meaningful.  Implementation guard: only
  strip if the resulting host has length > 1.

## Return-shape contracts

Dict-returning modules MUST return the **same key set** on success
and failure.  Never return a different shape or omit keys — downstream
code (aggregator, scorer) relies on key existence checks.

```python
# WRONG — missing keys on failure forces downstream hasattr/KeyError guards
def run_harvester(domain: str) -> dict:
    try:
        ...
        return {"emails": [...], "hosts": [...], "ips": [...]}
    except Exception:
        return {"error": "failed"}

# RIGHT — same keys, empty values, downstream can iterate blindly
def run_harvester(domain: str) -> dict[str, list[str]]:
    try:
        ...
        return {"emails": [...], "hosts": [...], "ips": [...]}
    except Exception:
        logger.warning("...")
        return {"emails": [], "hosts": [], "ips": []}
```

This applies to all dict-returning modules: theHarvester, DNS recon,
HIBP, and any future additions.

## Real-network sanity check

After the test suite passes, run **one** real-network call to confirm
the module works end-to-end:

```bash
.venv/bin/python -c "from modules.MODULE import run_MODULE; print(run_MODULE('example.com')[:10])"
```

**Either outcome is a green signal:**

| Outcome | What it means |
|---|---|
| Returns real data | Module works against the live upstream |
| Returns `[]` with a WARNING log | Error handling works correctly (upstream may be down) |

**When upstream is unavailable at commit time:**

- Do **not** block the commit.
- Note it in the commit message (e.g.  "sanity check deferred: crt.sh
  returns 502").
- Add a deferred-recheck line to `HANDOFF.md` so it's not forgotten.

Happy-path verification against the live API is ideal but not
required — the test suite (with realistic fixtures) already proves
correctness.  Error-path verification (module handles a real outage
gracefully) is equally valid at commit time.

## Test structure

One test file per module: `tests/modules/test_MODULE.py`.

Never make real network calls in tests.  Use the appropriate mocking
strategy for the transport type:

| Transport | Mocking strategy |
|---|---|
| HTTP / `requests` | `responses` library (`@responses.activate`) |
| DNS / `dnspython` | `unittest.mock.patch('dns.resolver.resolve')` |
| Subprocess / CLI tools | `unittest.mock.patch('subprocess.run')` |
| Vendor SDKs (Shodan, HIBP) | `unittest.mock.patch` on SDK class methods |

### Required test cases

1. **Happy path** — realistic fixture, verify all expected outputs
2. **Deduplication** — same item from multiple sources → appears once
3. **Domain-scope filtering** — unrelated items are excluded
4. **Edge cases** specific to the module (wildcards, multiline strings,
   empty inputs, etc.)
5. **HTTP 4xx/5xx** → empty result
6. **Timeout** → empty result  (`body=requests.Timeout()`)
7. **Connection error** → empty result  (`body=requests.ConnectionError()`)
8. **Malformed response** → empty result  (bad JSON, unexpected format)
9. **Empty/successful zero-results** → empty result (no WARNING — this
   is a valid outcome, not an error)

Every test must have:
- Type hints on the function
- A one-line docstring explaining what it verifies

### Fixtures

Realistic sample data lives in `tests/fixtures/MODULE_sample.json`.
Load it with a pytest fixture:

```python
FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"

@pytest.fixture
def sample() -> list[dict]:
    return json.loads((FIXTURE_DIR / "crtsh_sample.json").read_text())
```

**Fixture files must be diff-reviewed before commit.**  Inline
the full fixture content between BEGIN/END markers at Step 4
(diff review).  Precedent: Phase 2f ``hibp_sample.json`` was
committed without review (5 lines, caught post-commit).

## Tooling

Every module phase must pass:

```bash
pytest tests/modules/test_MODULE.py -v   # all green
ruff check .                              # zero issues
mypy core/                                # zero issues
```

Plus one real-network sanity check (the **only** place real network
calls are allowed).

If a module introduces a new dependency, add it to `pyproject.toml`
under `[project] dependencies` (or `[project.optional-dependencies] dev`
for test-only deps), then run:

```bash
pip install -e ".[dev]"
```

## Commit discipline

Every module phase produces exactly two commits:

1. **Implementation commit** — module code, tests, fixtures.
   Gets a stable hash.
2. **Docs follow-up commit** — HANDOFF.md updates (deferred
   sanity recheck, deviations, phase status) referencing the
   implementation hash.

Never ``--amend`` the implementation commit — amending mutates
the hash and the docs reference dangles.  A commit cannot contain
its own hash.  Precedent: Phase 2c amend-recursion incident
(multiple ``--amend`` rounds chasing a self-referencing hash).

## Exact-output verification

Do not rely on markdown-rendered pasted code as exact proof.
Rendered output may strip or mutate dunders, backticks, markdown
fences, and exact code characters.  For exact verification use
counts (``wc -l``, ``grep -c``), byte dumps (``xxd``, ``od -c``),
hashes (``shasum``), or positive pytest evidence on the suspect
code path.  Never trust ``cat``/``grep`` output displayed through
a chat rendering layer — it passes through the same stripping
pipeline.

## Tool-output visibility

Tool output panels (``read_file``, ``cat``, ``sed``, terminal
commands) are visible to the agent but NOT to the reviewer.
All verification output that the reviewer needs to inspect must
be typed inline as prose in the assistant text reply between
``===== BEGIN ... =====`` / ``===== END ... =====`` markers.
Precedent: Phase 2d/2e/2f multiple rounds of re-pasting because
terminal tool output didn't propagate to the reviewer.

## Patch-operation brittleness

Incremental ``patch()`` calls are brittle — multi-attempt loops
are common for more than three signature edits on a single file.
For files requiring many structural changes, prefer a full file
rewrite over chained patches.  Precedent: Phase 2e ``replace_all``
cascade produced invalid parameter names requiring recovery.
