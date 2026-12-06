"""The checked-in sample log and proof use only synthetic data and agree."""

from __future__ import annotations

from pathlib import Path

from agent_audit_anchor.log import read_records, verify_chain
from agent_audit_anchor.merkle import merkle_root
from agent_audit_anchor.ots import DetachedProof, describe_timestamp

ROOT = Path(__file__).resolve().parents[1]


def test_sample_proof_commits_to_the_sample_log() -> None:
    log_path = ROOT / "examples" / "sample-log.jsonl"
    proof_path = ROOT / "examples" / "sample.ots"
    report = verify_chain(log_path)
    assert report.ok and report.records == 3
    records = read_records(log_path)
    root = merkle_root([bytes.fromhex(record.hash) for record in records])
    proof = DetachedProof.read(proof_path)
    assert proof.digest == root
    pending = [item for item in describe_timestamp(proof.timestamp) if item.kind == "pending"]
    assert [item.uri for item in pending] == [
        "https://calendar.example/a",
        "https://calendar.example/b",
    ]
    stored = log_path.read_text(encoding="utf-8")
    assert "notebook" not in stored
    assert "order 1001" not in stored
