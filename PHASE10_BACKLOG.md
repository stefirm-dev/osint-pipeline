# Phase 10 Backlog — Commercial Demo & Lead Capture Prep

Phase 10 is no longer focused on public package release.

The DiogeNIS2 OSINT Pipeline is MVP-complete for internal authorized
CyberCynics / DiogeNIS2 consulting and lead-generation use.

## Non-goals

- No public package publishing.
- No post-MVP public release tag yet.
- No anonymous scan workflow.
- No unauthorised third-party scans.
- No API key usage without explicit approval.
- No generated output artifacts committed by default.

## Goals

1. Reframe documentation away from public release assumptions.
2. Polish the sanitized demo report flow.
3. Design an authorization-gated lead capture workflow.
4. Prepare Romanian/English commercial copy for an OSINT Exposure Report offer.
5. Add an internal operator checklist for safe real-world use.
6. Complete the branded compact PDF rendering pass for internal report delivery.

## Safety controls

Every real CLI scan must continue to require --authorized-by.

Authorization must not have defaults, environment fallbacks, or anonymous bypasses.

Full reports should be request/authorization-based, not anonymous self-serve scans.

## Strategic pivot from Phase 9G

Phase 9G cleaned package metadata because the project was being reviewed through a public-release lens at that time.

Phase 10 changes the product direction: the pipeline is now treated primarily as an internal CyberCynics / DiogeNIS2 consulting and lead-generation support tool.

Therefore, public package readiness tasks such as wheel/sdist inspection, PyPI preparation, public release tagging, and package publishing are no longer immediate priorities.

They remain optional future hygiene tasks, not Phase 10 blockers.

The immediate Phase 10 priority is commercial usefulness: safe demo material, authorization-gated lead capture, operator workflow, and consulting-ready offer copy.

## Completed Work

Phase 10A — Documentation audit for commercial lead-generation positioning.

- Commit: `859fb60 docs: reframe project direction for lead generation`.
- README and handoff now frame the project as an internal CyberCynics /
  DiogeNIS2 consulting and lead-generation support tool, not a public package
  release.
- `v0.1.0-mvp` is documented as an internal/source checkpoint.

Phase 10B — Demo report hardening.

- Commit: `e50ed7a docs: mark synthetic demo reports in template`.
- Sanitized demo report rendering now clearly states that the report is
  synthetic, no real company was scanned, demo data is documentation-only, and
  real reports require written authorization.

Phase 10C — Authorization-gated lead workflow.

- Commit: `ff4e5d8 docs: add authorization-gated lead workflow`.
- Added `docs/authorization-workflow.md` for prospect request, manual review,
  approval, retention, delivery, and refusal conditions.

Phase 10D — Commercial offer copy.

- Commit: `8d1f2ac docs: add OSINT exposure report offer copy`.
- Added `docs/commercial-offer-copy.md` with Romanian-first landing-page copy,
  CTAs, form fields, authorization wording, demo disclaimers, outreach copy, and
  unsafe phrases to avoid.

Phase 10E — Internal operator checklist.

- Commit: `42367e7 docs: add internal operator checklist`.
- Added `docs/operator-checklist.md` for intake, authorization evidence, scope,
  API-key decisions, HIBP deferral, output handling, pre-run checks, report
  review, delivery, cleanup, and refusal conditions.

Phase 10F — Branded compact PDF rendering closeout.

- Latest reporting commit: `86e1104 fix(reporting): harden branded compact PDF rendering`.
- Prior supporting commits: `c41cd8d fix(reporting): harden branded compact PDF rendering`
  and `ea72abf fix(reporting): improve PDF layout and module status rendering`.
- The final report keeps the compact white report flow while adding
  CyberCynics identity through restrained orange accents and branded header
  treatment.
- The dark-grid/full-cover redesign direction was intentionally avoided because
  it added bloat without improving the internal lead-generation use case.
- PDF rendering now includes structured module execution status, visible
  skipped/failed module states, safer HIBP/deferred enrichment wording,
  wrapping-safe inventory tables, repeated table headers where supported,
  display-only cleanup for escaped host strings, and compact methodology/footer
  content.
- The report has no cover page and no default sibling HTML artifact.

## Phase 10 Closeout

Phase 10 and the branded compact PDF rendering pass are complete on
`phase-9-backlog`.

Resulting product direction:

- DiogeNIS2 OSINT Pipeline is positioned as an internal CyberCynics /
  DiogeNIS2 consulting and lead-generation support tool.
- The tool is MVP-complete for internal authorized OSINT Exposure Report use.
- Future work should be operational/commercial, not core pipeline expansion.
- It is not currently positioned as a public package release, PyPI
  distribution, anonymous scan service, or instant self-serve report.
- Full reports remain authorization-gated and operator-run.
- The public-facing demo report is synthetic only.
- The final PDF style is a branded compact CyberCynics report: compact white
  report flow, restrained orange accents, readable inventory tables, structured
  module execution status, safe HIBP/deferred wording, no dark-grid bloat, and
  no cover page.

Hard controls preserved:

- Every real CLI scan must continue to require `--authorized-by`.
- Authorization must not have defaults, environment fallbacks, or anonymous
  bypasses.
- No anonymous or self-serve scans are supported.
- No API keys are used unless explicitly approved for the run.
- No scanner behavior, collectors, authorization controls, or CLI semantics
  were changed in Phase 10 or the final reporting pass.
- HIBP remains deferred and not validated unless separately approved.
- Generated report artifacts are not committed; `git ls-files output` should
  show only `output/.gitkeep`.

Not performed:

- No unauthorized or client/prospect live OSINT scans.
- No new collectors.
- No scanner behavior changes.
- No CLI or authorization changes.
- No real third-party domains used.
- No API keys used.
- No ignored secret files inspected, printed, modified, or committed.
- No generated artifacts under `output/` committed.
- No merge to `main`.
- No tag creation.
- No package publishing.

## Suggested Next Phase

Use the tool commercially before expanding the collector surface:

- Create or keep one synthetic demo report.
- Connect website lead intake to manual authorization review.
- Run 1-3 friendly-business pilot assessments.
- Collect feedback on report usefulness.
- Do not keep expanding collectors before real user feedback.
