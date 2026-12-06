"""The @audited wrapper stores digests, not raw call data."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path

import pytest

from agent_audit_anchor.decorator import audited
from agent_audit_anchor.log import AuditLog, read_records


def test_audited_records_success_and_exception(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")

    @audited(log, actor="agent-support", action="lookup")
    def lookup(order_id: str, note: bytes = b"") -> str:
        if order_id != "1001":
            raise KeyError("missing-secret")
        return "packed notebook secret-result"

    assert lookup.__name__ == "lookup"
    assert lookup("1001") == "packed notebook secret-result"
    with pytest.raises(KeyError):
        lookup("nope", note=b"secret-bytes")

    stored = log.path.read_text(encoding="utf-8")
    assert "secret-result" not in stored
    assert "secret-bytes" not in stored
    assert "missing-secret" not in stored
    records = read_records(log.path)
    assert records[0].metadata["status"] == "ok"
    assert records[0].metadata["duration_ms"] >= 0
    assert records[0].action == "lookup"
    assert records[1].metadata["exception_type"] == "KeyError"
    assert len(records[1].metadata["exception_digest"]) == 64

    class Opaque:
        def __repr__(self) -> str:
            return "secret-repr"

    @audited(log, actor="agent-support")
    def take(_value: object) -> None:
        return None

    take(Opaque())
    assert take.__name__ == "take"
    assert "secret-repr" not in log.path.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        audited(log, actor="")


def test_audited_async_awaits_before_recording(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")

    @audited(log, actor="agent-async")
    async def lookup(order_id: str) -> str:
        if order_id != "1001":
            raise KeyError("missing-secret")
        return "async-secret-result"

    assert inspect.iscoroutinefunction(lookup)
    assert asyncio.run(lookup("1001")) == "async-secret-result"
    with pytest.raises(KeyError):
        asyncio.run(lookup("nope"))
    stored = log.path.read_text(encoding="utf-8")
    assert "async-secret-result" not in stored
    assert "missing-secret" not in stored
    records = read_records(log.path)
    assert [record.metadata["status"] for record in records] == ["ok", "error"]
    assert records[1].metadata["exception_type"] == "KeyError"
