"""Log three synthetic agent actions, seal a batch, and verify the chain.

``--offline`` skips calendar submission. The hash chain, the batch root, and
an inclusion proof are still checked. Without ``--offline`` the latest batch
root is submitted to the default OpenTimestamps calendars.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent_audit_anchor import AuditLog, verify_log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seal three synthetic agent actions.")
    parser.add_argument("--offline", action="store_true", help="Do not contact calendars.")
    parser.add_argument("--log", type=Path, help="Log path. Defaults to a temporary file.")
    args = parser.parse_args(argv)

    cleanup: tempfile.TemporaryDirectory[str] | None = None
    if args.log is None:
        cleanup = tempfile.TemporaryDirectory(prefix="audit-anchor-")
        log_path = Path(cleanup.name) / "audit.jsonl"
    else:
        log_path = args.log

    try:
        log = AuditLog(log_path)
        base = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
        rows = (
            (
                "agent-planner",
                "draft",
                "List three steps to pack a notebook order.",
                "Check stock. Pack. Mark packed.",
            ),
            (
                "agent-researcher",
                "lookup",
                "order 1001",
                "status packed, item notebook",
            ),
            (
                "agent-planner",
                "finish",
                "order 1001 is packed",
                "The notebook order is packed.",
            ),
        )
        for offset, (actor, action, raw_input, raw_output) in enumerate(rows):
            log.append(
                actor=actor,
                action=action,
                input=raw_input,
                output=raw_output,
                ts=base + timedelta(seconds=offset),
                metadata={"example": True},
            )
        batch = log.seal_batch()
        stamped = log.stamp(batch.batch_id, offline=args.offline)
        report = verify_log(log_path)
        if not report.ok:
            print(
                f"verify failed seq={report.first_bad_seq} reason={report.reason}",
                file=sys.stderr,
            )
            return 1
        proof = log.prove(2)
        if not proof.verify():
            print("inclusion failed", file=sys.stderr)
            return 1
        print(f"records=3 batch={batch.batch_id} leaves={batch.leaf_count}")
        print(f"root={batch.root}")
        if stamped.offline:
            print("stamp=offline")
        else:
            print(f"stamp={stamped.proof_path}")
        print("ok")
        return 0
    finally:
        if cleanup is not None:
            cleanup.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
