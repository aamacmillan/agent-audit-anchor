"""Command line for agent-audit-anchor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, cast

from agent_audit_anchor import __version__
from agent_audit_anchor.canonical import digest_file
from agent_audit_anchor.errors import AuditAnchorError
from agent_audit_anchor.log import AuditLog, verify_log
from agent_audit_anchor.ots import inspect_proof, upgrade_proof


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-anchor",
        description=(
            "Tamper-evident AI agent audit logs, anchored to Bitcoin with OpenTimestamps."
        ),
    )
    parser.add_argument("--version", action="version", version=f"audit-anchor {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    append = commands.add_parser("append", help="Append one record of digests.")
    append.add_argument("--log", required=True, type=Path)
    append.add_argument("--actor", required=True)
    append.add_argument("--action", required=True)
    append.add_argument("--input", dest="input_text")
    append.add_argument("--output", dest="output_text")
    append.add_argument("--input-file", type=Path)
    append.add_argument("--output-file", type=Path)
    append.add_argument("--input-digest")
    append.add_argument("--output-digest")
    append.add_argument("--metadata", help="JSON object stored with the record.")

    verify = commands.add_parser("verify", help="Check the chain, batches, and proofs.")
    verify.add_argument("--log", required=True, type=Path)

    seal = commands.add_parser("seal", help="Seal a Merkle batch since the last seal.")
    seal.add_argument("--log", required=True, type=Path)

    stamp = commands.add_parser("stamp", help="Anchor a batch root with OpenTimestamps.")
    stamp.add_argument("--log", required=True, type=Path)
    stamp.add_argument("--batch-id")
    stamp.add_argument(
        "--offline",
        action="store_true",
        help="Do not contact calendars.",
    )
    stamp.add_argument(
        "--calendar",
        action="append",
        default=None,
        help="Calendar base URL. Repeat to set the list. Defaults to the public pools.",
    )

    upgrade = commands.add_parser("upgrade", help="Fetch completed calendar attestations.")
    upgrade.add_argument("--proof", required=True, type=Path)
    upgrade.add_argument(
        "--calendar",
        action="append",
        default=None,
        help=(
            "Allowlisted calendar base URL. Repeat to set the list. "
            "Defaults to the public pools. Only https hosts on this list are queried."
        ),
    )

    inspect = commands.add_parser("inspect", help="Show pending calendars and Bitcoin heights.")
    inspect.add_argument("--proof", required=True, type=Path)

    prove = commands.add_parser("prove", help="Print a Merkle inclusion proof as JSON.")
    prove.add_argument("--log", required=True, type=Path)
    prove.add_argument("--seq", required=True, type=int)
    return parser


def _exclusive(text: str | None, path: Path | None, digest: str | None, label: str) -> str | None:
    chosen = [item is not None for item in (text, path, digest)]
    if sum(chosen) > 1:
        raise ValueError(f"pass only one of --{label}, --{label}-file, --{label}-digest")
    return digest


def _metadata(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("metadata must be a JSON object")
    return cast(dict[str, Any], parsed)


def _cmd_append(args: argparse.Namespace) -> int:
    input_digest = _exclusive(args.input_text, args.input_file, args.input_digest, "input")
    output_digest = _exclusive(args.output_text, args.output_file, args.output_digest, "output")
    if args.input_file is not None:
        input_digest = digest_file(args.input_file)
    if args.output_file is not None:
        output_digest = digest_file(args.output_file)
    record = AuditLog(args.log).append(
        actor=args.actor,
        action=args.action,
        input=args.input_text,
        output=args.output_text,
        input_digest=input_digest,
        output_digest=output_digest,
        metadata=_metadata(args.metadata),
    )
    print(f"seq={record.seq} hash={record.hash}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    report = verify_log(args.log)
    if report.ok:
        print(f"ok records={report.records} batches={report.batches}")
        return 0
    seq = report.first_bad_seq if report.first_bad_seq is not None else "-"
    detail = f" detail={report.detail}" if report.detail else ""
    print(f"fail seq={seq} reason={report.reason}{detail}", file=sys.stderr)
    return 1


def _cmd_seal(args: argparse.Namespace) -> int:
    batch = AuditLog(args.log).seal_batch()
    print(
        f"batch={batch.batch_id} first={batch.first_seq} last={batch.last_seq} "
        f"leaves={batch.leaf_count} root={batch.root}"
    )
    return 0


def _cmd_stamp(args: argparse.Namespace) -> int:
    result = AuditLog(args.log).stamp(
        args.batch_id,
        offline=args.offline,
        calendars=args.calendar,
    )
    if result.offline:
        print(f"offline batch={result.batch_id}")
        return 0
    for url, reason in result.failed:
        print(f"calendar failed {url}: {reason}", file=sys.stderr)
    print(
        f"proof={result.proof_path} batch={result.batch_id} "
        f"submitted={len(result.submitted)} failed={len(result.failed)}"
    )
    return 0


def _print_attestations(digest: bytes, rows: Any) -> None:
    print(f"digest: {digest.hex()}")
    for row in rows:
        if row.kind == "pending":
            print(f"pending {row.uri}")
        elif row.kind == "bitcoin":
            print(f"bitcoin height={row.height}")
        else:
            print("unknown")


def _cmd_upgrade(args: argparse.Namespace) -> int:
    result = upgrade_proof(args.proof, calendars=args.calendar)
    for error in result.errors:
        print(f"calendar failed {error}", file=sys.stderr)
    print("changed" if result.changed else "unchanged")
    inspection = inspect_proof(args.proof)
    _print_attestations(inspection.digest, inspection.attestations)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    inspection = inspect_proof(args.proof)
    _print_attestations(inspection.digest, inspection.attestations)
    return 0


def _cmd_prove(args: argparse.Namespace) -> int:
    proof = AuditLog(args.log).prove(args.seq)
    payload = proof.to_json()
    payload["verified"] = proof.verify()
    print(json.dumps(payload, sort_keys=True))
    return 0 if payload["verified"] else 1


def main(argv: list[str] | None = None) -> int:
    """Run the ``audit-anchor`` command. Returns a process status code."""

    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "append": _cmd_append,
        "verify": _cmd_verify,
        "seal": _cmd_seal,
        "stamp": _cmd_stamp,
        "upgrade": _cmd_upgrade,
        "inspect": _cmd_inspect,
        "prove": _cmd_prove,
    }
    try:
        return handlers[args.command](args)
    except AuditAnchorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
