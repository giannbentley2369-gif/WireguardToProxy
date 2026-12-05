"""CI bridge running the Go static analysis and race-detector test suite."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_go_vet_and_race_suite() -> None:
    env = os.environ | {"CGO_ENABLED": "1", "GOTOOLCHAIN": "auto"}
    subprocess.run(["go", "vet", "./..."], cwd=ROOT, env=env, check=True)
    subprocess.run(["go", "test", "-v", "-race", "./..."], cwd=ROOT, env=env, check=True)
