# JVC Architecture Specification

This document details the architectural layers, invariants, and data flows of the Judicial Verification Core (JVC).

---

## 1. Architectural Layers

JVC has seven subsystems:

```text
src/jvc/
├── configuration.py   # Registry schemas, Route dataclasses, Policy definitions
├── routing.py         # Deterministic lexical router & query matching
├── contracts.py       # Execution contracts & declared check definitions
├── policy/            # Governance, boundaries, prewrite guards & authority
│   ├── boundaries.py  # Path normalization, containment, secret & control plane rules
│   ├── drift.py       # Host-only, read-only file-pin currentness checks
│   ├── guard.py       # Prewrite lifecycle (proposed -> approved -> applied -> verified)
│   ├── locks.py       # Interprocess per-resource locks (msvcrt/flock, fail-closed)
│   └── authority.py   # HMAC capability signing, durable nonces, trust provisioning
├── execution/         # Governed execution & runner engine
│   ├── runner.py      # Environment sanitization & pinned check execution
│   └── executor.py    # GovernedExecutor: locked writes, journal, bounded Git
├── recovery/          # Backup-first recovery subsystem
│   └── store.py       # Preimage backups, write-ahead journal, durable rollback
└── continuity/        # Project continuity & state management
    └── state.py       # State store, lock-serialized revisioning, handoffs
```

> NOTE (0.1.0 scope): the HTTP/JSON-RPC server (`serve`) is intentionally
> deferred and excluded from this release. There is no network-facing
> interface; the governed interface is `GovernedExecutor` and the CLI.

---

## 2. Core Subsystem Responsibilities

### A. Routing & Project Registry (`routing.py`, `configuration.py`)
- **Project Registry:** Maintained via Markdown table or JSON manifest. Enforces uniqueness of project IDs, root paths, and alias sets.
- **Deterministic Routing:** Uses tokenized, word-boundary lexical matching.
- **Rejection Logic:**
  - `UNKNOWN`: No aliases matched. No context is loaded.
  - `AMBIGUOUS`: Multiple projects matched without explicit multi-project markers (`and`, `both`, `with`, `between`, `compare`, `connect`, `across`, or `+`, `/`, `&`). Candidate registry metadata is returned, with execution marked `NOT_LOADED`; project contracts are not read.
  - `MULTI_ROUTE`: Explicit multi-project intent detected. Both routes returned with instructions to maintain separation.
  - `ROUTED`: Exactly one project matched.

### B. Execution Contracts (`contracts.py`)
- A project's `AGENTS.md` can embed an [execution contract](docs/configuration.md#2-execution-contract-agentsmd).
- Declares working directory (`cwd`), persistence mode (`git`, `onedrive`, `local`), capability privacy class, runtime probe, preflight check, and verify check.

### C. Policy & Boundary Enforcement (`policy/`)
- **Root Containment:** Every path target is normalized and checked against `Path.resolve().relative_to(root.resolve())`. JVC rejects paths that escape through parent traversal or symlinks, percent-encoded aliases, absolute paths, drive specifiers, and control characters.
- **Path and authorization rules:** See [SECURITY.md](SECURITY.md) for the secret denylist, protected paths, and operator trust model.
- **Interprocess locks:** Per-target OS locks (`policy/locks.py`) serialize the read, check, and write steps. A lock failure stops the operation.

### D. Governed Mutation & Recovery (`execution/executor.py`, `recovery/store.py`)
- **Lock-Serialized Preimage Checks:** If a target file exists, the caller must supply `expected_preimage_sha256`. Under the per-target interprocess lock, the executor verifies `SHA256(current_file_bytes) == expected_preimage_sha256`; a later writer using the old hash detects a conflict if the contents changed.
- **Write-Ahead Journal:** Before mutating, a durable `PREPARED` transaction record (backup + metadata, atomic replacement, fsync) is persisted. After atomic target replacement the journal advances `APPLIED` then `VERIFIED`. `RecoveryStore.recover()` reconciles interrupted transactions on startup (`RECOVERED_UNAPPLIED` or fail-closed `RECOVERY_REQUIRED`).
- **Preimage Backup:** Before any file modification, the exact bytes are stored in the recovery store as `recovery-<project_id>-<timestamp>-<nonce>.bak` along with a JSON receipt.
- **Durable Write:** Data is written to a temporary file in the target directory, flushed, synced to disk with `os.fsync()`, atomically replaced via `os.replace()`, with best-effort parent-directory durability where supported.
- **Durable Rollback:** Restores previous content from the recovery store using the same atomic temp-file and fsync pattern, after verifying backup hash integrity and current postimage match.

### E. Bounded Git Operations (`execution/executor.py`)
- **Bounded Diff (files only):** `git_diff` requires one or more explicitly listed exact files. Repository-wide diff is not available in 0.1.0; directories are rejected so protected descendants cannot leak through expansion. Output is byte-bounded (`truncated` flag).
- **Safe Git Invocation:** Subprocesses run with a sanitized environment (`GIT_CONFIG_NOSYSTEM=1`, global/system config pinned empty, `GIT_TERMINAL_PROMPT=0`) and `-c core.hooksPath=""`, neutralizing ambient hooks. Repository-local executable helpers are controlled explicitly: diff uses `--no-textconv --no-ext-diff` plus per-path attribute checks; mutations (stage/commit/branch) reject repos whose local config or `.gitattributes` select clean/smudge/process/textconv/external-diff helpers.
- **Exact-File Staging:** Staging requires explicit relative file lists. Directories and wildcards are rejected; each path is additionally validated against Git index/HEAD state so deleted tracked directories cannot expand recursively.
- **Owned Commits:** Commits succeed only when the staged index matches the caller's session-owned files, preventing accidental commits of unrelated files.

### F. Continuity & Resumable State (`continuity/state.py`)
- Tracks project progress in `.continuity/state.json` with an integer `metadata_revision`.
- State loading rejects malformed schema, project identity, revision, and handoff pins. Verification returns a failure for invalid state rather than treating missing pins as healthy.
- Every checkpoint, handoff reconciliation, or decision verifies the previous revision and handoff SHA-256 under a per-state interprocess lock before advancing, so concurrent updaters serialize and losers receive revision conflicts.
