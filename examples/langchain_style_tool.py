"""Wrap a plain Python function the way an agent tool wrapper would.

There is no framework import. ``@audited`` records digests of the arguments
and the return value, the duration, and, on failure, the exception type.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from agent_audit_anchor import AuditLog, audited, verify_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a plain lookup function.")
    parser.add_argument("--log", type=Path, help="Log path. Defaults to a temporary file.")
    args = parser.parse_args(argv)

    cleanup: tempfile.TemporaryDirectory[str] | None = None
    if args.log is None:
        cleanup = tempfile.TemporaryDirectory(prefix="audit-anchor-tool-")
        log_path = Path(cleanup.name) / "audit.jsonl"
    else:
        log_path = args.log

    try:
        log = AuditLog(log_path)

        @audited(log, actor="agent-support")
        def lookup_order(order_id: str) -> dict[str, str]:
            if order_id == "1001":
                return {"order_id": "1001", "status": "packed", "item": "notebook"}
            raise KeyError(order_id)

        found = lookup_order("1001")
        try:
            lookup_order("missing-order")
        except KeyError:
            pass
        report = verify_chain(log_path)
        if not report.ok or report.records != 2:
            print(f"verify failed records={report.records} reason={report.reason}", file=sys.stderr)
            return 1
        stored = log_path.read_text(encoding="utf-8")
        if "notebook" in stored or "missing-order" in stored:
            print("raw tool data was stored in the log", file=sys.stderr)
            return 1
        print(f"lookup={found['status']} records={report.records}")
        print("ok")
        return 0
    finally:
        if cleanup is not None:
            cleanup.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
