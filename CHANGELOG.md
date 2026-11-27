# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Updated setup, terminology, and security documentation for public readers.
- Moved operator-supplied private terms out of the release scanner's source.
- Ambiguous requests now return candidate metadata without reading project execution contracts; unresolved requests require clarification or hold.
- Continuity state loading validates schema, revision, identity, and handoff pins; verification reports malformed state as a failure.
- Added a read-only, host-only pinned-file drift check (`jvc.policy.drift.check_pinned_files`) with root containment and secret-path denial.
- Documented portable operator workflow, bounded startup, and currentness checks in `docs/operator-workflow.md`.

## [0.1.0] - 2026-09-18

### Added

- Deterministic routing from Markdown or JSON registries, with rejection of unknown or ambiguous requests and support for explicit multi-project requests.
- Execution contracts in `AGENTS.md` and a host-only runner for pinned preflight and verification checks.
- Canonical path containment, locked file writes with hash checks, and journaled backups and rollback. See [security policy](SECURITY.md) and [recovery](docs/recovery.md).
- Bounded Git status, exact-file diff and staging, log, session-owned commits, and branch operations.
- Lock-serialized project state with handoff hash checks, decisions, and checkpoints.
- Operator authorization and trusted executable pinning. See [security policy](SECURITY.md) and [key provisioning](docs/capabilities.md).
- CLI commands `route`, `validate-routes`, and `demo`. The 15-step demo uses synthetic fixtures.

### Hardened

- Audited effective Git configuration, blocked executable helpers, bounded Git output, and serialized mutations. Canonical locks now cover aliases, and branch switches validate touched paths. Recovery validates receipts under lock, blocks on corruption or unresolved writes, and uses receipt chains for rollback. It reconciles pending writes before rollback and completes interrupted rollbacks on restart. Held-project writes share one capability payload for proposal and validation. Separated [agent and host APIs](docs/public-api.md) and tightened input validation. Added explicit sdist contents, isolated install checks, and wheel parity checks against the rebuilt sdist.

### Deferred

- The HTTP/JSON-RPC server and CLI execution of project-owned checks are deferred. Use the trusted pinned-manifest API (`GovernedExecutor.run_declared_check`) for declared checks.
