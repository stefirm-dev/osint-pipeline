# Phase 10 Backlog — Commercial Demo & Lead Capture Prep

Phase 10 is no longer focused on public package release.

The DiogeNIS2 OSINT Pipeline is currently intended as an internal CyberCynics / DiogeNIS2 consulting tool and lead-generation support asset.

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
