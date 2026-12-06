"""Hash-chain tamper cases."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent_audit_anchor.canonical import canonical_dumps
from agent_audit_anchor.errors import ChainIntegrityError
from agent_audit_anchor.log import AuditLog, format_timestamp, verify_chain, verify_log


def _log(tmp_path: Path, count: int = 3) -> AuditLog:
    log = AuditLog(tmp_path / "audit.jsonl")
    base = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    for index in range(count):
        log.append(
            actor="agent-a",
            action=f"step-{index}",
            input=f"prompt-{index}",
            output=f"result-{index}",
            metadata={"n": index},
            ts=base + timedelta(seconds=index),
        )
    return log


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_valid_chain_and_empty_log(tmp_path: Path) -> None:
    missing = verify_chain(tmp_path / "absent.jsonl")
    assert missing.ok and missing.records == 0
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert verify_chain(empty).ok
    log = _log(tmp_path)
    report = verify_chain(log.path)
    assert report.ok and report.records == 3
    assert verify_log(log.path).ok
    text = log.path.read_text(encoding="utf-8")
    assert "prompt-0" not in text
    assert "result-1" not in text


def test_edited_record_is_a_hash_mismatch(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    record = json.loads(lines[1])
    record["action"] = "edited"
    lines[1] = canonical_dumps(record)
    _write(log.path, lines)
    report = verify_chain(log.path)
    assert not report.ok
    assert report.first_bad_seq == 2
    assert report.found_seq == 2
    assert report.reason == "hash_mismatch"


def test_edited_hash_field(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    record = json.loads(lines[0])
    record["hash"] = "ab" * 32
    lines[0] = canonical_dumps(record)
    _write(log.path, lines)
    report = verify_chain(log.path)
    assert report.first_bad_seq == 1
    assert report.reason == "hash_mismatch"


def test_deleted_middle_record(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    _write(log.path, [lines[0], lines[2]])
    report = verify_chain(log.path)
    assert report.first_bad_seq == 2
    assert report.found_seq == 3
    assert report.reason == "seq_mismatch"


def test_reordered_records(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    _write(log.path, [lines[0], lines[2], lines[1]])
    report = verify_chain(log.path)
    assert report.first_bad_seq == 2
    assert report.found_seq == 3
    assert report.reason == "seq_mismatch"


def test_inserted_record(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    _write(log.path, [lines[0], lines[0], lines[1], lines[2]])
    report = verify_chain(log.path)
    assert report.first_bad_seq == 2
    assert report.found_seq == 1
    assert report.reason == "seq_mismatch"


def test_prev_hash_mismatch(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    record = json.loads(lines[1])
    record["prev_hash"] = "11" * 32
    lines[1] = canonical_dumps(record)
    _write(log.path, lines)
    report = verify_chain(log.path)
    assert report.first_bad_seq == 2
    assert report.reason == "prev_hash_mismatch"


def test_malformed_lines(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    _write(log.path, [lines[0], "", lines[1]])
    blank = verify_chain(log.path)
    assert blank.reason == "malformed" and blank.first_bad_seq == 2

    _write(log.path, [lines[0], "{", lines[1]])
    broken = verify_chain(log.path)
    assert broken.reason == "malformed" and broken.first_bad_seq == 2

    _write(log.path, [lines[0], "[]"])
    not_object = verify_chain(log.path)
    assert not_object.reason == "malformed"

    log.path.write_bytes(b"\xff")
    assert verify_chain(log.path).reason == "malformed"


def test_missing_field_and_bad_types(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    record = json.loads(lines[0])
    del record["actor"]
    _write(log.path, [canonical_dumps(record)])
    assert "missing actor" in (verify_chain(log.path).detail or "")

    record = json.loads(lines[0])
    record["seq"] = True
    _write(log.path, [canonical_dumps(record)])
    assert verify_chain(log.path).reason == "malformed"

    record = json.loads(lines[0])
    record["metadata"] = []
    _write(log.path, [canonical_dumps(record)])
    assert verify_chain(log.path).reason == "malformed"


def test_append_refuses_a_broken_chain(tmp_path: Path) -> None:
    log = _log(tmp_path)
    lines = _lines(log.path)
    record = json.loads(lines[0])
    record["action"] = "edited"
    lines[0] = canonical_dumps(record)
    _write(log.path, lines)
    with pytest.raises(ChainIntegrityError) as caught:
        log.append(actor="agent-a", action="more", input="x", output="y")
    assert caught.value.seq == 1


def test_duplicate_key_is_rejected(tmp_path: Path) -> None:
    log = _log(tmp_path, 1)
    line = _lines(log.path)[0]
    tampered = line.replace('{"action":', '{"action":"deny_refund","action":', 1)
    _write(log.path, [tampered])
    report = verify_chain(log.path)
    assert not report.ok
    assert report.reason == "non_canonical"
    assert report.first_bad_seq == 1
    assert json.loads(tampered)["action"] == "step-0"


def test_timestamp_formatting() -> None:
    naive = datetime(2026, 1, 15, 12, 0)
    with pytest.raises(ValueError):
        format_timestamp(naive)
    eastern = timezone(timedelta(hours=-5))
    stamped = format_timestamp(datetime(2026, 1, 15, 12, 0, tzinfo=eastern))
    assert stamped == "2026-01-15T17:00:00.000000Z"
