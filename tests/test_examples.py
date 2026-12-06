"""The example scripts run offline and do not need a calendar."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, str(ROOT / "examples" / script), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )


def test_basic_example_offline(tmp_path: Path) -> None:
    completed = _run("basic.py", "--offline", "--log", str(tmp_path / "audit.jsonl"))
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip().endswith("ok")
    assert "stamp=offline" in completed.stdout


def test_tool_example(tmp_path: Path) -> None:
    completed = _run("langchain_style_tool.py", "--log", str(tmp_path / "audit.jsonl"))
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip().endswith("ok")
    stored = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "notebook" not in stored
    assert "missing-order" not in stored
