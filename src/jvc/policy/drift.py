"""Host-side, read-only verification of explicitly supplied file pins."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from jvc.policy.boundaries import canonical_target, is_secret_path

_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}\Z")


def check_pinned_files(root: Path, pins: dict[str, str]) -> dict[str, Any]:
    """Compare explicit SHA-256 pins with files contained by ``root``.

    A changed or missing file is ``DRIFT``. Invalid inputs, rejected paths, and
    unreadable files produce ``FAIL``. Control-plane files are permitted here
    because this is a host-side read-only check; secret-bearing paths remain
    denied before their contents are opened.
    """
    if type(pins) is not dict:
        return {"status": "FAIL", "findings": [{"path": "<pins>", "reason": "invalid pin mapping"}]}
    if not pins:
        return {"status": "FAIL", "findings": [{"path": "<pins>", "reason": "empty pin set"}]}
    if any(type(path) is not str for path in pins):
        return {"status": "FAIL", "findings": [{"path": "<invalid>", "reason": "invalid path"}]}
    if not isinstance(root, Path):
        return {"status": "FAIL", "findings": [{"path": "<root>", "reason": "invalid root"}]}

    try:
        resolved_root = root.resolve(strict=True)
        if not resolved_root.is_dir():
            raise ValueError("root is not a directory")
    except (OSError, RuntimeError, ValueError):
        return {"status": "FAIL", "findings": [{"path": "<root>", "reason": "invalid root"}]}

    findings: list[dict[str, str]] = []
    has_fail = False
    has_drift = False

    for relative_path in sorted(pins):
        # Check the supplied spelling as well as the resolved target so a
        # secret-named symlink cannot be used to read another file.
        if is_secret_path(relative_path):
            findings.append({"path": "<denied>", "reason": "secret path denied"})
            has_fail = True
            continue

        try:
            target, canonical_rel = canonical_target(resolved_root, relative_path)
        except (OSError, RuntimeError, ValueError):
            findings.append({"path": "<invalid>", "reason": "invalid path"})
            has_fail = True
            continue

        if is_secret_path(canonical_rel):
            findings.append({"path": "<denied>", "reason": "secret path denied"})
            has_fail = True
            continue

        expected_hash = pins[relative_path]
        if type(expected_hash) is not str or _SHA256_RE.fullmatch(expected_hash) is None:
            findings.append({"path": canonical_rel, "reason": "invalid hash"})
            has_fail = True
            continue

        try:
            content = target.read_bytes()
        except FileNotFoundError:
            findings.append({"path": canonical_rel, "reason": "missing"})
            has_drift = True
            continue
        except OSError:
            findings.append({"path": canonical_rel, "reason": "unreadable"})
            has_fail = True
            continue

        actual_hash = hashlib.sha256(content).hexdigest()
        if actual_hash != expected_hash.lower():
            findings.append({"path": canonical_rel, "reason": "hash mismatch"})
            has_drift = True

    status = "FAIL" if has_fail else "DRIFT" if has_drift else "PASS"
    return {"status": status, "findings": findings}
