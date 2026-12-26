"""Create a portable, single-project JVC setup in the current directory."""

import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from jvc.configuration import PROJECT_ID_RE
from jvc.recovery.store import durable_write_bytes, fsync_dir


def initialize(name: str | None) -> str:
    root = Path.cwd()
    if name is None:
        name = re.sub(r"[^a-z0-9]+", "-", root.name.lower()).strip("-") or "project"
    if not PROJECT_ID_RE.fullmatch(name):
        raise ValueError("Use lowercase letters, digits and single hyphens, e.g. my-app.")

    files = {
        "CONTEXT.md": f"# {name}\n\n## Purpose\n\n## Key files\n\n## How to test\n",
        "HANDOFF.md": "# Handoff\n\n## Current work\n\n## Last check\n\n## Next step\n",
        "AGENTS.md": f"""# Working on {name}

Read CONTEXT.md, then HANDOFF.md. Check existing changes before editing.
Keep edits scoped to the request. Keep secrets out of project notes.
Run the relevant checks and update HANDOFF.md with results and the next step.

<!-- ICM_EXECUTION_START -->
```json
{{
  "schema_version": 1,
  "project_id": "{name}",
  "cwd": "{{project_root}}",
  "persistence": "local",
  "privacy": "standard",
  "permission_class": "read-test",
  "runtime": {{"kind": "none", "candidates": [], "probe_argv": []}},
  "preflight": null,
  "verify": null,
  "write_policy": "Preserve unrelated edits. Ask before destructive changes."
}}
```
<!-- ICM_EXECUTION_END -->
""",
        "PROJECT_ROUTES.md": f"""# Project routes

| Project ID | Aliases and keywords | Absolute project path | Required startup | Handoff/current state | Status |
| --- | --- | --- | --- | --- | --- |
| `{name}` | `{name}` | `.` | `AGENTS.md`, `CONTEXT.md`, `HANDOFF.md` | HANDOFF.md | active |
""",
    }
    conflicts = [file for file in files if os.path.lexists(root / file)]
    if conflicts:
        raise FileExistsError("Already exists: " + ", ".join(conflicts) + ". No files created.")

    # Stage complete files first. Linking never replaces a concurrent writer's file.
    with TemporaryDirectory(dir=root, prefix=".jvc-init-") as staging:
        for file, text in files.items():
            durable_write_bytes(Path(staging) / file, text.encode("utf-8"))
        for file in files:
            os.link(Path(staging) / file, root / file)
        fsync_dir(root)
    return name
