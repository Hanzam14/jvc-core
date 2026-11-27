# Operator workflow and drift checks

Resolve a request against the host's own route registry before loading project context. A working directory or a containing portfolio folder does not establish authority. Unknown requests require clarification or hold. Ambiguous requests return registry candidates with execution marked `NOT_LOADED`; choose a project before reading its execution contract. Only explicit multi-project intent permits loading multiple matched contracts. Keep each project's authority and outputs separate.

Do not automatically assign an unresolved request to a hub or create an inbox item. If the user asks to park a request, the host may use its separately authorized intake workflow. JVC does not provide an inbox API.

## Authorization and startup

A direct task can authorize ordinary reversible work within the resolved project's scope, subject to its own policy. Read its declared startup files, run its declared preflight, and stop if required preflight fails. Execute checks only through a host-supplied pinned manifest using `GovernedExecutor.run_declared_check`; project-owned contract text does not grant executable authority.

Preserve confirmation boundaries for publication, deployment, external sends, destructive changes, financial transactions, credential access, and unresolved scope or authority. This workflow guidance does not bypass held-project capabilities, protected-control rules, preimage checks, or executable pins.

For continuity-enabled projects, verify state before relying on it. Capture the handoff SHA-256 and metadata revision before mutation, and use those values for checkpoint conflict checks. Invalid state or missing handoff pins require repair through the owning host; a hash mismatch requires explicit reconciliation. Load only the selected workstream and its referenced evidence. The OSS continuity manager supplies revision and integrity primitives; workstream selection and selective resume manifests remain host responsibilities.

Skills and model-specific delegation are optional host choices. They must preserve the resolved project authority and cannot replace deterministic routing, preflight, verification, or conflict checks. A host may delegate narrow independent work while retaining integration and final verification with its lead.

## Read-only currentness checks

The trusted host can inspect an explicit set of pinned files without executing a command:

```python
from pathlib import Path
from jvc.policy.drift import check_pinned_files

report = check_pinned_files(
    Path('/workspace/demo-app'),
    {'AGENTS.md': '0123456789abcdef' * 4},
)
```

The example hash is illustrative. Capture approved hashes when adopting a reviewed configuration and retain them in host-owned policy. Do not automatically replace approved pins with observed hashes when drift appears.

A `PASS` means all supplied file hashes match at the time of inspection. `DRIFT` identifies changed or missing pinned files. `FAIL` identifies invalid inputs, disallowed paths, or unreadable files. Treat both `DRIFT` and `FAIL` as requiring attention before relying on that configuration. The check uses root containment and denies secret-bearing paths. Control-plane file inspection is available to the trusted host; it grants no mutation authority.

This helper does not scan a portfolio, inspect processes or remote backups, restart connectors, reseal policy, or prove what a running process loaded. Its result is a point-in-time observation, not a replacement for the declared runner's integrity checks immediately before execution.

## Verification and release

Use synthetic fixtures for development. Add a regression that distinguishes the old behavior, run the focused checks, then run the full suite before committing. Inspect the final diff and distribution contents for private data.

These additions remain unreleased source changes. The package version remains 0.1.0. Source publication and distribution publication retain their approval boundaries. A distribution release still requires the artifact hashes, verified security-reporting route, and external clean-machine evidence described in [the release guide](releasing.md); local isolated-install acceptance is not clean-machine evidence.
