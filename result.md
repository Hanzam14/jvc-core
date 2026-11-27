# Status

Implemented and verified in the cleanup worktree. Independent review is pending.

## Changed

| File | Words before → after |
| --- | ---: |
| `README.md` | 728 → 202 |
| `ARCHITECTURE.md` | 848 → 757 |
| `SECURITY.md` | 384 → 439 |
| `CHANGELOG.md` | 1,031 → 260 |
| `docs/security-model.md` | 704 → 334 |
| `docs/capabilities.md` | 482 → 191 |
| `docs/licensing-review.md` | 423 → 36 |
| `docs/provenance.md` | 1,254 → 78 |
| `docs/glossary.md` | New, 142 |

Also edited `CONTRIBUTING.md`, `docs/{configuration,quickstart,releasing}.md`, and the demo-library `CONTEXT.md`. Updated `scripts/release_acceptance.py`, `tests/conftest.py`, acceptance tests `test_packaging_and_install.py` and `test_release_acceptance.py`, and security tests `test_ambient_git.py`, `test_broad_git_output.py`, `test_capability_durability.py`, `test_interprocess_cas.py`, `test_recovery_journal.py`, and `test_trust_provisioning.py`. The scanner reads optional private terms from `JVC_RELEASE_FORBIDDEN_TERMS`.

## Checks

- Baseline `python -m pytest -q`, exit 1. `2 failed, 164 passed, 1 skipped in 154.77s (0:02:34)`. PyPI DNS blocked two packaging tests. The offline preflight exited 0 with `166 passed, 1 deselected in 68.16s (0:01:08)`.
- Full `python -m pytest -q` with the offline wheel, exit 0. `169 passed in 110.30s (0:01:50)`.
- Final `pytest -q tests/acceptance`, exit 0. `5 passed in 63.07s (0:01:03)`.
- `python scripts/release_acceptance.py --help`, exit 0. `--keep KEEP  Keep work dir for inspection`.
- Planted-term regression, exit 1 before and 0 after. `2 failed, 1 deselected in 0.91s` → `2 passed, 1 deselected in 0.07s`.
- README route and demo exited 0. `ROUTED: fix a button in demo-app` and `Result: ALL 15 STEPS PASSED`. Local links, removed-marker scan, and `git diff --check` passed.

## Skipped items and why

All requested edits were made. This worktree pass used one agent.

## Needs owner/Heavy review

The scan now needs `JVC_RELEASE_FORBIDDEN_TERMS` in the release environment for project-specific coverage. The scanner change needs fresh independent review.

## Next action

Host reviews the scanner change before committing.
