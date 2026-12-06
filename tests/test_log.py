"""Seals, inclusion proofs, and calendar stamping against the log."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from agent_audit_anchor.errors import SealError, StampError
from agent_audit_anchor.log import AuditLog, load_batches, verify_chain, verify_log
from agent_audit_anchor.ots import (
    BitcoinAttestation,
    PendingAttestation,
    Timestamp,
    op_append,
    op_sha256,
)


def _append(log: AuditLog, count: int = 3) -> None:
    base = datetime(2026, 3, 1, tzinfo=timezone.utc)
    for index in range(count):
        log.append(
            actor="agent-a",
            action="act",
            input=f"in-{index}",
            output=f"out-{index}",
            ts=base.replace(minute=index),
        )


def _calendar_body(digest: bytes) -> bytes:
    first = op_append(b"nonce")
    mid_message = first.apply(digest)
    second = op_sha256()
    leaf = Timestamp(second.apply(mid_message))
    leaf.add_attestation(PendingAttestation("https://calendar.example/a"))
    mid = Timestamp(mid_message)
    mid.add_edge(second, leaf)
    root = Timestamp(digest)
    root.add_edge(first, mid)
    return root.to_bytes()


def test_two_batches_and_inclusion(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 3)
    first = log.seal_batch()
    assert first.batch_id == "batch-0001"
    assert first.leaf_count == 3
    _append(log, 2)
    second = log.seal_batch()
    assert second.first_seq == 4 and second.leaf_count == 2
    early = log.prove(1)
    late = log.prove(5)
    assert early.batch_id == first.batch_id
    assert late.batch_id == second.batch_id
    assert early.verify()
    assert late.verify()
    assert early.root != late.root
    payload = early.to_json()
    assert payload["steps"]
    assert payload["steps"][0]["position"] in {"left", "right"}
    with pytest.raises(SealError):
        log.prove(0)
    with pytest.raises(SealError):
        AuditLog(tmp_path / "other.jsonl").prove(1)


def test_unsealed_record_cannot_be_proved(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 1)
    log.seal_batch()
    log.append(actor="agent-a", action="later", input="x", output="y")
    with pytest.raises(SealError):
        log.prove(2)
    with pytest.raises(SealError):
        log.seal_batch()
        log.seal_batch()


def test_offline_then_online_stamp(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 3)
    batch = log.seal_batch()

    class Boom:
        def post(self, *_args: object, **_kwargs: object) -> object:
            raise AssertionError("offline stamp contacted a calendar")

    offline = log.stamp(offline=True, client=Boom())
    assert offline.offline and offline.proof_path is None
    assert load_batches(log.path)[0].anchor == "offline"

    def respond(request: httpx.Request) -> httpx.Response:
        assert len(request.content) == 32
        return httpx.Response(200, content=_calendar_body(request.content))

    online = log.stamp(batch.batch_id, client=httpx.Client(transport=httpx.MockTransport(respond)))
    assert online.proof_path is not None and online.proof_path.is_file()
    report = verify_log(log.path)
    assert report.ok and report.batches == 1
    with pytest.raises(StampError):
        log.stamp(batch.batch_id, client=httpx.Client(transport=httpx.MockTransport(respond)))


def test_sealed_tail_deletion_fails_the_batch_check(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 3)
    log.seal_batch()
    lines = log.path.read_text(encoding="utf-8").splitlines()
    log.path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    chain = verify_chain(log.path)
    assert chain.ok and chain.records == 2
    report = verify_log(log.path)
    assert not report.ok
    assert report.reason == "batch_mismatch"
    assert report.first_bad_seq == 3


def test_batch_root_and_missing_proof(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 1)
    log.seal_batch()

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_calendar_body(request.content))

    stamped = log.stamp(client=httpx.Client(transport=httpx.MockTransport(respond)))
    assert stamped.proof_path is not None
    batches = load_batches(log.path)
    tampered = batches[0]
    text = log.batches_path.read_text(encoding="utf-8").replace(tampered.root, "ab" * 32)
    log.batches_path.write_text(text, encoding="utf-8")
    assert verify_log(log.path).reason == "batch_root_mismatch"

    log.batches_path.write_text(
        log.batches_path.read_text(encoding="utf-8").replace("ab" * 32, tampered.root)
    )
    assert verify_log(log.path).ok
    assert stamped.proof_path is not None
    stamped.proof_path.unlink()
    assert verify_log(log.path).reason == "missing_proof"


def test_metadata_and_digest_validation(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    with pytest.raises(ValueError):
        log.append(actor="agent-a", action="act", metadata={"n": 1.5})
    with pytest.raises(ValueError):
        log.append(actor="", action="act")
    with pytest.raises(ValueError):
        log.append(actor="agent-a", action="act", input="raw", input_digest="ab" * 32)
    record = log.append(
        actor="agent-a",
        action="act",
        input_digest="AB" * 32,
        output_digest="cd" * 32,
        metadata={"ok": True, "tags": ["a", "b"]},
    )
    assert record.input_digest == "ab" * 32
    assert record.metadata["tags"] == ["a", "b"]


def test_concurrent_appends(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")

    def worker(index: int) -> None:
        for turn in range(15):
            log.append(actor=f"agent-{index}", action="act", input=f"{index}-{turn}", output="ok")

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    report = verify_chain(log.path)
    assert report.ok and report.records == 60


def test_malformed_batch_file(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 1)
    log.seal_batch()
    log.batches_path.write_text("{}\n", encoding="utf-8")
    assert verify_log(log.path).reason == "malformed_batch"
    with pytest.raises(StampError):
        AuditLog(tmp_path / "empty.jsonl").stamp(offline=True)


def test_header_attestation_can_be_upgraded_from_a_stored_proof(tmp_path: Path) -> None:
    """A stored proof can carry a Bitcoin height the log verifier does not check."""

    log = AuditLog(tmp_path / "audit.jsonl")
    _append(log, 1)
    batch = log.seal_batch()
    digest = bytes.fromhex(batch.root)
    node = Timestamp(digest)
    node.add_attestation(BitcoinAttestation(1))
    from agent_audit_anchor.ots import DetachedProof

    proof_path = log.proofs_dir / f"{batch.batch_id}.ots"
    DetachedProof(node).write(proof_path)
    relative = f"{log.path.name}.proofs/{batch.batch_id}.ots"
    text = log.batches_path.read_text(encoding="utf-8").rstrip("\n")
    import json

    obj = json.loads(text)
    obj["anchor"] = "submitted"
    obj["proof"] = relative
    log.batches_path.write_text(json.dumps(obj) + "\n", encoding="utf-8")
    assert verify_log(log.path).ok
