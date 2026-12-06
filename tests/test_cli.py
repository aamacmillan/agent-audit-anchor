"""Command line behaviour. Calendar calls are not made here."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_anchor.cli import main
from agent_audit_anchor.ots import DetachedProof, PendingAttestation, Timestamp


def test_append_verify_seal_offline_prove(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "audit.jsonl"
    source = tmp_path / "prompt.txt"
    source.write_text("synthetic prompt", encoding="utf-8")
    assert (
        main(
            [
                "append",
                "--log",
                str(log),
                "--actor",
                "agent-1",
                "--action",
                "search",
                "--input-file",
                str(source),
                "--output",
                "synthetic result",
                "--metadata",
                '{"tool": "search"}',
            ]
        )
        == 0
    )
    assert "seq=1" in capsys.readouterr().out
    assert main(["verify", "--log", str(log)]) == 0
    assert "ok records=1" in capsys.readouterr().out
    assert main(["seal", "--log", str(log)]) == 0
    assert "batch=batch-0001" in capsys.readouterr().out
    assert main(["stamp", "--log", str(log), "--offline"]) == 0
    assert "offline" in capsys.readouterr().out
    assert main(["prove", "--log", str(log), "--seq", "1"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verified"] is True
    assert payload["seq"] == 1


def test_verify_failure_and_usage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "audit.jsonl"
    log.write_text('{"seq": 1}\n', encoding="utf-8")
    assert main(["verify", "--log", str(log)]) == 1
    assert "fail seq=" in capsys.readouterr().err
    assert (
        main(["append", "--log", str(log), "--actor", "a", "--action", "b", "--metadata", "[]"])
        == 2
    )
    with pytest.raises(SystemExit) as caught:
        main(["--version"])
    assert caught.value.code == 0
    with pytest.raises(SystemExit):
        main(["append"])


def test_inspect_and_upgrade_without_a_calendar(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    digest = bytes([0x21]) * 32
    node = Timestamp(digest)
    node.add_attestation(PendingAttestation("https://127.0.0.1:1/a"))
    proof = tmp_path / "batch.ots"
    DetachedProof(node).write(proof)
    assert main(["inspect", "--proof", str(proof)]) == 0
    inspected = capsys.readouterr().out
    assert "pending https://127.0.0.1:1/a" in inspected
    assert main(["upgrade", "--proof", str(proof)]) == 0
    captured = capsys.readouterr()
    assert "unchanged" in captured.out
    assert "calendar failed" in captured.err
