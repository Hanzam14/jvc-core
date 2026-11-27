"""Pytest configuration and shared fixtures for JVC tests."""

import sys
from pathlib import Path

# Support both pytest entry points when importing local modules.
ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT / "src", ROOT):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
