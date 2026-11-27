# Security Implementation

See [SECURITY.md](../SECURITY.md) for the trust model, path denylist, protected paths, and single-use capabilities.

## Core Security Invariants

### 1. Canonical Root Containment
JVC rejects percent-encoded aliases, absolute paths, drive specifiers, and control characters. It resolves each target and verifies that the result stays within the project root, including when parent traversal or symlinks are present.

### 2. Lock-Serialized Preimage Checks
To prevent lost updates or concurrent write collisions:
- For existing files, the caller must specify `expected_preimage_sha256`.
- Under a per-target **interprocess** OS file lock, the executor verifies `SHA256(current_file_bytes) == expected_preimage_sha256`.
- If the first write changes the contents, a later writer using the old hash sees a conflict.
- If no supported locking primitive exists, the operation fails closed instead of writing unlocked.
- The same pattern serializes continuity revision updates (losers receive revision conflicts).

### 3. Safe Git Invocation (Explicit Helper Policy)
When running Git commands:
- `core.hooksPath=""` is explicitly passed, preventing malicious scripts in `.git/hooks/` from executing.
- Ambient environment variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_EXTERNAL_DIFF`, etc.) are stripped; system/global Git config layers are pinned empty and `GIT_TERMINAL_PROMPT=0` is set.
- JVC checks the effective Git configuration for unsafe executable helpers and redirection before reads and mutations.
  - **Diff (read-only):** `--no-textconv --no-ext-diff` plus per-path rejection of attribute-selected filter/diff drivers.
  - **Mutations (stage, commit, branch):** JVC also rejects executable helper selections in `.gitattributes` files it inspects.

### 4. Bounded Git Inspection
- `git diff` accepts only explicitly listed exact files. Repository-wide diff is not available in 0.1.0 and directories are rejected, so protected descendants cannot leak through directory expansion.
- Every Git read surface (`diff`, `status`, `log`) enforces an explicit byte bound and reports `truncated: true` instead of returning unbounded content.

### 5. Line-Ending Determinism
JVC pins the system/global Git configuration layers empty, which also disables ambient system `core.autocrlf`. Repositories that rely on ambient system-level line-ending conversion may show phantom dirty entries under JVC inspection. Governed repositories should set `core.autocrlf` (or `core.eol` / `.gitattributes` text rules) explicitly in their own configuration.
