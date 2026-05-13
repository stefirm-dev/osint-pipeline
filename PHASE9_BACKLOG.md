# Phase 9 — Operator UX and Report Quality Backlog

Phase 9 is a planning and implementation track for making the MVP easier to
operate, easier to validate, and easier to explain to authorized clients.  The
MVP release checkpoint remains `v0.1.0-mvp`; this backlog must not disturb the
MVP tag, `main`, or the preserved internal/source baseline.

## Current Baseline

- Branch for this work: `phase-9-backlog`.
- Stable MVP branch/tag: `main` and `v0.1.0-mvp`.
- MVP release commit: `f7f654e docs: prepare MVP release README`.
- Phase 8B findings-vs-inventory refactor is complete and validated.
- Phase 8C README/release-readiness documentation is complete.
- Phase 8D MVP release checkpoint is complete.
- Current generated artifact policy: files under `output/` are ignored and
  should not be committed by default.
- Current verification baseline: `compileall`, `ruff`, `mypy`, and `pytest`
  pass with 202 tests.
- Current report output: branded PDF only at
  `<output-directory>/<domain>-exposure-report.pdf`.

## Non-goals

- Do not implement any Phase 9 feature in this planning pass.
- Do not change core scan, aggregation, scoring, or reporting behavior.
- Do not run live scans or real OSINT/network checks.
- Do not use Shodan or HIBP.
- Do not install dependencies or external tools.
- Do not modify generated output artifacts.
- Do not merge, tag, push, or alter the MVP release checkpoint.
- Do not delete or disturb `hermes-build`.

## Safety Rules

- Every CLI scan must continue to require `--authorized-by`.
- Do not remove, weaken, default, bypass, or make optional the authorization
  control.
- Do not add environment fallback behavior for authorization.
- Do not allow anonymous full scans.
- Do not run real OSINT/network checks without explicit approval.
- Do not use a real third-party domain unless Stefan owns or controls it, or
  has written authorization.
- Do not print, inspect, commit, or document secrets from `.env.local` or any
  other ignored secret source.
- Prefer macOS Keychain for Shodan secrets when available; retain ignored
  `.env.local` as the documented safe fallback for local development.
- Generated artifacts under `output/` should remain untracked by default.

## Proposed Backlog Items

### P1 — JSON Output Alongside PDF

Add a machine-readable JSON report artifact next to the PDF output.

Acceptance criteria:

- CLI scan still produces the existing PDF at the current deterministic path.
- CLI scan also writes a JSON artifact using a deterministic name, for example
  `<domain>-exposure-report.json`.
- JSON includes scan metadata, module statuses, findings, inventory summaries,
  score output, and report-generation metadata.
- JSON preserves the findings-vs-inventory split introduced in Phase 8B.
- JSON does not include secrets, raw API keys, local environment values, or
  unsafe debug data.
- Tests cover the JSON schema shape and prove the existing PDF path still
  works.
- Documentation explains that JSON and PDF are generated artifacts and should
  not be committed from `output/` by default.

### P2 — Run Manifest and Report Metadata

Add a concise manifest/version block that makes each run easier to audit and
compare.

Acceptance criteria:

- Report metadata includes tool/version information, run timestamp, target
  domain, authorization attestation, analyst, retention period, enabled modules,
  skipped modules, failed modules, and output artifact names.
- The manifest is available in JSON and rendered in the PDF in a compact,
  client-safe way.
- Metadata does not expose secrets, local absolute paths, shell environment
  dumps, or irrelevant host details.
- Tests cover manifest creation for successful, skipped, and failed module
  states.
- The implementation remains deterministic enough for tests to assert stable
  fields while isolating volatile timestamps.

### P3 — Module Status and Timeout Clarity

Improve operator visibility into collector execution status and timeout/config
settings.

Acceptance criteria:

- Each module status clearly distinguishes success, skipped, failed, and
  zero-result success.
- Skipped and failed statuses include concise, client-safe reasons.
- Operator-facing output or report metadata shows configured timeout values for
  external collectors where applicable.
- Missing binary, missing key, upstream error, resolver failure, and timeout
  cases are distinguishable.
- Tests cover representative status messages without requiring live network
  calls.
- Existing recoverable failure behavior remains intact: the pipeline still
  generates a report when individual collectors fail or are skipped.

### P4 — Sanitized Sample Report and Demo Fixture

Create a safe demo fixture that shows the MVP output shape without real client
or unauthorized third-party data.

Acceptance criteria:

- Fixture uses a clearly synthetic domain such as `example.test`.
- Fixture data is sanitized, deterministic, and free of secrets.
- Demo PDF/JSON generation can be performed offline from fixture data without
  invoking OSINT modules.
- Generated demo artifacts remain excluded from git unless a deliberate,
  reviewed sample artifact policy is adopted.
- Documentation explains how to regenerate the demo locally.
- Tests cover fixture loading and report rendering paths without network calls.

### P5 — Shodan and Secret Setup Documentation

Clarify the preferred Shodan secret setup after the Keychain visibility issue
observed from Codex.

Acceptance criteria:

- Documentation explains the preferred macOS Keychain path for local operators.
- Documentation records the observed limitation that Codex could not see the
  Keychain item during Phase 8B validation.
- Documentation provides `.env.local` as an ignored local fallback.
- Documentation warns not to print, cat, echo, commit, screenshot, or paste API
  keys into prompts, logs, shell history, or generated docs.
- Documentation keeps HIBP separate from Shodan and does not imply HIBP is part
  of the MVP collector set.
- No secret values or key-shaped examples are included.

### P6 — HIBP Product Decision

Decide whether HIBP remains deferred or becomes an optional paid integration.

Acceptance criteria:

- Decision document records whether HIBP remains deferred for the next release
  or moves into a scoped paid/API-key integration track.
- If deferred, docs clearly state that no HIBP validation has been completed and
  that operators should not configure it for MVP runs.
- If accepted, the backlog defines authorization, rate-limit, privacy, and paid
  API requirements before implementation.
- Any implementation plan keeps HIBP optional and disabled without an explicit
  key and approved use case.
- Tests remain offline and use mocked responses only.

### P7 — Package Metadata and Public Release Cleanup

Prepare the project for a future public package/release review without changing
runtime behavior.

Acceptance criteria:

- Package metadata, entry points, project description, license/classifiers, and
  README references are reviewed for public consistency.
- Any public release checklist includes secret scanning, generated artifact
  review, sample data review, and dependency/license review.
- GitHub Actions/readme badge decisions are made deliberately rather than added
  by default.
- Release notes or a changelog records `v0.1.0-mvp` and future version
  expectations.
- No package publishing, tag creation, or push occurs without explicit approval.

## Priority Order

1. P1 — JSON output alongside PDF.
2. P2 — Run manifest and report metadata.
3. P3 — Module status and timeout clarity.
4. P4 — Sanitized sample report and demo fixture.
5. P5 — Shodan and secret setup documentation.
6. P6 — HIBP product decision.
7. P7 — Package metadata and public release cleanup.

## Recommended First Implementation Item

Start with P1, JSON output alongside PDF.

Rationale:

- It gives operators and future automation a stable machine-readable artifact.
- It provides a natural home for later manifest, metadata, and module status
  improvements.
- It can be implemented without changing collector behavior or authorization
  controls.
- It improves testability before report-quality work becomes more visual and
  subjective.

Implementation should remain explicitly out of scope for this planning commit.
