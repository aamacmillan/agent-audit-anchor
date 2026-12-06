"""Append-only JSONL audit log, batch seals, and inclusion proofs."""

from __future__ import annotations

import fcntl
import json
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from agent_audit_anchor.canonical import (
    GENESIS_PREV_HASH,
    canonical_dumps,
    digest_bytes,
    digest_text,
    is_hex64,
    normalize_digest,
    record_hash,
)
from agent_audit_anchor.errors import ChainIntegrityError, ProofError, SealError, StampError
from agent_audit_anchor.merkle import (
    InclusionStep,
    merkle_proof,
    merkle_root,
    steps_match_index,
    verify_inclusion,
)
from agent_audit_anchor.ots import (
    DEFAULT_CALENDARS,
    DetachedProof,
    stamp_digest,
)

_GUARD = threading.Lock()
_LOCKS: dict[str, threading.RLock] = {}


def _thread_lock(path: Path) -> threading.RLock:
    key = str(path.absolute())
    with _GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


@dataclass(frozen=True)
class Record:
    """One audit record as stored in the log."""

    seq: int
    ts: str
    actor: str
    action: str
    input_digest: str
    output_digest: str
    metadata: dict[str, Any]
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class BatchManifest:
    """A sealed batch of record hashes."""

    batch_id: str
    first_seq: int
    last_seq: int
    root: str
    leaf_count: int
    proof: str | None = None
    anchor: str | None = None

    def to_obj(self) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "batch_id": self.batch_id,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "root": self.root,
            "leaf_count": self.leaf_count,
        }
        if self.anchor is not None:
            obj["anchor"] = self.anchor
        if self.proof is not None:
            obj["proof"] = self.proof
        return obj


@dataclass(frozen=True)
class ChainReport:
    """Result of :func:`verify_chain`.

    ``first_bad_seq`` is the first sequence number that does not check out.
    On a sequence mismatch it is the sequence number the chain expected, and
    ``found_seq`` is the ``seq`` field of the record that was read there.
    """

    ok: bool
    records: int
    first_bad_seq: int | None = None
    found_seq: int | None = None
    reason: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class VerifyReport:
    """Result of :func:`verify_log`, covering the chain and any sealed batches."""

    ok: bool
    records: int
    batches: int
    first_bad_seq: int | None = None
    found_seq: int | None = None
    reason: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class InclusionProof:
    """Merkle path from one record hash to its batch root."""

    seq: int
    batch_id: str
    leaf_index: int
    leaf_count: int
    leaf_hash: str
    root: str
    steps: tuple[InclusionStep, ...]

    def verify(self, leaf_hash: bytes | None = None) -> bool:
        """Recompute the root from the leaf and the path.

        ``leaf_index`` and ``leaf_count`` must describe the same path shape
        as ``steps``. A path built for a different leaf fails this check
        even when the sibling hashes would otherwise reach the root.
        """

        if leaf_hash is not None and leaf_hash.hex() != self.leaf_hash:
            return False
        if not steps_match_index(self.leaf_count, self.leaf_index, self.steps):
            return False
        try:
            leaf = bytes.fromhex(self.leaf_hash)
            root = bytes.fromhex(self.root)
        except ValueError:
            return False
        return verify_inclusion(leaf, root, self.steps)

    def to_json(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "batch_id": self.batch_id,
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "leaf_hash": self.leaf_hash,
            "root": self.root,
            "steps": [
                {
                    "sibling": step.sibling.hex(),
                    "position": "right" if step.sibling_on_right else "left",
                }
                for step in self.steps
            ],
        }


@dataclass(frozen=True)
class StampResult:
    """Outcome of :meth:`AuditLog.stamp`."""

    batch_id: str
    offline: bool
    proof_path: Path | None
    submitted: tuple[str, ...] = ()
    failed: tuple[tuple[str, str], ...] = ()


def format_timestamp(ts: datetime | None = None) -> str:
    """Format a timezone-aware time as ``YYYY-MM-DDTHH:MM:SS.ffffffZ``."""

    when = datetime.now(timezone.utc) if ts is None else ts
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("ts must be timezone-aware")
    when = when.astimezone(timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond:06d}Z"


def batches_path_for(log_path: str | Path) -> Path:
    """Sidecar path that stores batch manifests for ``log_path``."""

    return Path(str(log_path) + ".batches.jsonl")


def proofs_dir_for(log_path: str | Path) -> Path:
    """Directory of detached proofs for ``log_path``."""

    return Path(str(log_path) + ".proofs")


def _fail(
    records: int,
    expected: int,
    found: int | None,
    reason: str,
    detail: str,
) -> ChainReport:
    return ChainReport(False, records, expected, found, reason, detail)


def _structure_problem(obj: Mapping[str, Any]) -> str | None:
    required = (
        "seq",
        "ts",
        "actor",
        "action",
        "input_digest",
        "output_digest",
        "metadata",
        "prev_hash",
        "hash",
    )
    missing = [key for key in required if key not in obj]
    if missing:
        return "missing " + ", ".join(missing)
    seq = obj["seq"]
    if type(seq) is not int or seq < 1:
        return "seq must be a positive integer"
    for key in ("ts", "actor", "action"):
        if not isinstance(obj[key], str):
            return f"{key} must be a string"
    if not isinstance(obj["metadata"], dict):
        return "metadata must be an object"
    for key in ("input_digest", "output_digest", "prev_hash", "hash"):
        if not is_hex64(obj[key]):
            return f"{key} must be 64 hex characters"
    return None


def verify_chain(path: str | Path) -> ChainReport:
    """Check the hash chain.

    A missing or empty file is an empty log and is valid. The first record
    must use the 64-zero ``prev_hash``. Each later record must number itself
    as the next integer and must name the previous record's hash.

    Checks on each record, in order: JSON object, byte-for-byte canonical
    form, field types, ``seq``, ``prev_hash``, then the recomputed canonical
    hash. The canonical-form check compares the line with
    ``canonical_dumps(json.loads(line))``. A duplicate key fails it, because
    ``json.loads`` keeps one value and the canonical text no longer matches
    the line. The first failure stops the check.

    Deletion, reordering, or insertion that breaks the numbering or the link
    is reported. An edit that does not recompute ``hash`` is a hash mismatch.
    Truncation of a suffix that was never sealed is not visible, because the
    remaining prefix is still a valid chain. :func:`verify_log` catches a
    sealed record that is no longer in the file.
    """

    log_path = Path(path)
    if not log_path.exists() or log_path.stat().st_size == 0:
        return ChainReport(True, 0)
    try:
        text = log_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return _fail(0, 1, None, "malformed", "file is not utf-8")

    expected = 1
    previous = GENESIS_PREV_HASH
    count = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line == "":
            return _fail(count, expected, None, "malformed", f"blank line {line_no}")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            return _fail(count, expected, None, "malformed", f"invalid json on line {line_no}")
        if not isinstance(parsed, dict):
            return _fail(count, expected, None, "malformed", f"line {line_no} is not an object")
        obj = cast(dict[str, Any], parsed)
        seq_value = obj.get("seq")
        found = seq_value if type(seq_value) is int and seq_value >= 1 else None
        try:
            rendered = canonical_dumps(obj)
        except (TypeError, ValueError) as exc:
            bad = found if found is not None else expected
            return _fail(count, bad, found, "malformed", str(exc))
        if line != rendered:
            bad = found if found is not None else expected
            return _fail(
                count,
                bad,
                found,
                "non_canonical",
                f"line {line_no} is not canonical JSON",
            )
        problem = _structure_problem(obj)
        if problem is not None:
            bad = found if found is not None else expected
            return _fail(count, bad, found, "malformed", problem)
        assert found is not None
        if found != expected:
            return _fail(count, expected, found, "seq_mismatch", f"expected seq {expected}")
        if str(obj["prev_hash"]).lower() != previous:
            return _fail(
                count,
                found,
                found,
                "prev_hash_mismatch",
                "prev_hash does not match the previous record",
            )
        try:
            recomputed = record_hash(obj)
        except (TypeError, ValueError) as exc:
            return _fail(count, found, found, "malformed", str(exc))
        if recomputed != str(obj["hash"]).lower():
            return _fail(
                count,
                found,
                found,
                "hash_mismatch",
                "stored hash does not match the canonical record",
            )
        previous = recomputed
        expected += 1
        count += 1
    return ChainReport(True, count)


def _check_metadata(value: object) -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str | int):
        return
    if isinstance(value, float):
        raise ValueError("metadata does not allow floating-point numbers")
    if isinstance(value, list):
        for item in value:
            _check_metadata(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata keys must be strings")
            _check_metadata(item)
        return
    raise ValueError("metadata contains a value that is not JSON")


def _freeze_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    _check_metadata(metadata)
    try:
        encoded = canonical_dumps(metadata)
    except (TypeError, ValueError) as exc:
        raise ValueError("metadata must be JSON-serialisable") from exc
    loaded = json.loads(encoded)
    if not isinstance(loaded, dict):
        raise ValueError("metadata must be a JSON object")
    return cast(dict[str, Any], loaded)


def _content_digest(content: bytes | str | None, supplied: str | None, label: str) -> str:
    if content is not None and supplied is not None:
        raise ValueError(f"pass {label} or {label}_digest, not both")
    if supplied is not None:
        return normalize_digest(supplied)
    if content is None:
        return digest_bytes(b"")
    if isinstance(content, str):
        return digest_text(content)
    if isinstance(content, bytes):
        return digest_bytes(content)
    raise TypeError(f"{label} must be bytes or str")


def _require_text(value: str, label: str) -> str:
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _record_from_obj(obj: Mapping[str, Any]) -> Record:
    metadata = obj["metadata"]
    if not isinstance(metadata, dict):
        raise ProofError("metadata must be an object")
    frozen = cast(dict[str, Any], json.loads(canonical_dumps(metadata)))
    return Record(
        seq=cast(int, obj["seq"]),
        ts=cast(str, obj["ts"]),
        actor=cast(str, obj["actor"]),
        action=cast(str, obj["action"]),
        input_digest=str(obj["input_digest"]).lower(),
        output_digest=str(obj["output_digest"]).lower(),
        metadata=frozen,
        prev_hash=str(obj["prev_hash"]).lower(),
        hash=str(obj["hash"]).lower(),
    )


def read_records(path: str | Path) -> list[Record]:
    """Return every record. Raises :class:`ChainIntegrityError` if the chain fails."""

    report = verify_chain(path)
    if not report.ok:
        raise ChainIntegrityError(report.first_bad_seq, report.reason, report.detail)
    log_path = Path(path)
    if report.records == 0:
        return []
    records: list[Record] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if line == "":
            continue
        parsed = json.loads(line)
        records.append(_record_from_obj(cast(dict[str, Any], parsed)))
    return records


def _batch_from_obj(parsed: object, line_no: int) -> BatchManifest:
    if not isinstance(parsed, dict):
        raise ProofError(f"batch line {line_no} is not an object")
    obj = cast(dict[str, Any], parsed)
    try:
        batch_id = obj["batch_id"]
        first_seq = obj["first_seq"]
        last_seq = obj["last_seq"]
        root = obj["root"]
        leaf_count = obj["leaf_count"]
    except KeyError as exc:
        raise ProofError(f"batch line {line_no} is missing {exc.args[0]}") from exc
    if not isinstance(batch_id, str) or batch_id == "":
        raise ProofError(f"batch line {line_no} has an invalid batch_id")
    if type(first_seq) is not int or type(last_seq) is not int or type(leaf_count) is not int:
        raise ProofError(f"batch line {line_no} has a non-integer sequence field")
    if first_seq < 1 or last_seq < first_seq:
        raise ProofError(f"batch line {line_no} has an invalid sequence range")
    if leaf_count != last_seq - first_seq + 1:
        raise ProofError(f"batch line {line_no} leaf_count does not match the sequence range")
    if not is_hex64(root):
        raise ProofError(f"batch line {line_no} root is not 64 hex characters")
    anchor = obj.get("anchor")
    proof = obj.get("proof")
    if anchor is not None and anchor not in ("offline", "submitted"):
        raise ProofError(f"batch line {line_no} has an unknown anchor value")
    if proof is not None and not isinstance(proof, str):
        raise ProofError(f"batch line {line_no} proof must be a string")
    if anchor == "submitted" and not proof:
        raise ProofError(f"batch line {line_no} is submitted but has no proof path")
    if anchor == "offline" and proof:
        raise ProofError(f"batch line {line_no} is offline and also names a proof")
    return BatchManifest(
        batch_id=batch_id,
        first_seq=first_seq,
        last_seq=last_seq,
        root=str(root).lower(),
        leaf_count=leaf_count,
        proof=proof if isinstance(proof, str) else None,
        anchor=anchor if isinstance(anchor, str) else None,
    )


def load_batches(log_path: str | Path) -> list[BatchManifest]:
    """Read the batch sidecar. A missing sidecar is an empty list."""

    path = batches_path_for(log_path)
    if not path.exists() or path.stat().st_size == 0:
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ProofError("batch file is not utf-8") from exc
    batches: list[BatchManifest] = []
    seen: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line == "":
            raise ProofError(f"blank line in batch file at {line_no}")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ProofError(f"invalid batch json on line {line_no}") from exc
        batch = _batch_from_obj(parsed, line_no)
        if batch.batch_id in seen:
            raise ProofError(f"duplicate batch id {batch.batch_id}")
        seen.add(batch.batch_id)
        batches.append(batch)
    return batches


def _save_batches(log_path: Path, batches: list[BatchManifest]) -> None:
    path = batches_path_for(log_path)
    payload = "".join(canonical_dumps(batch.to_obj()) + "\n" for batch in batches)
    temporary = Path(str(path) + ".tmp")
    temporary.write_text(payload, encoding="utf-8", newline="\n")
    temporary.replace(path)


def _proof_file(log_path: Path, relative: str) -> Path:
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts:
        raise ProofError("proof path must stay beside the log")
    return log_path.parent / rel


def _verify_from_chain(chain: ChainReport) -> VerifyReport:
    return VerifyReport(
        ok=False,
        records=chain.records,
        batches=0,
        first_bad_seq=chain.first_bad_seq,
        found_seq=chain.found_seq,
        reason=chain.reason,
        detail=chain.detail,
    )


def verify_log(path: str | Path) -> VerifyReport:
    """Check the hash chain, then each sealed batch, then any stored proof.

    Batch checks recompute the Merkle root from the record hashes named by
    the batch. A sealed record that has been removed fails here even when the
    remaining prefix of the chain is intact. When a batch names a proof, the
    proof digest must equal that root.
    """

    log_path = Path(path)
    chain = verify_chain(log_path)
    if not chain.ok:
        return _verify_from_chain(chain)
    try:
        batches = load_batches(log_path)
    except ProofError as exc:
        return VerifyReport(False, chain.records, 0, None, None, "malformed_batch", str(exc))
    records = read_records(log_path) if chain.records else []
    expected_first = 1
    for batch in batches:
        if batch.first_seq != expected_first:
            return VerifyReport(
                False,
                chain.records,
                len(batches),
                expected_first,
                None,
                "batch_mismatch",
                batch.batch_id,
            )
        subset = [record for record in records if batch.first_seq <= record.seq <= batch.last_seq]
        if len(subset) != batch.leaf_count or not subset or subset[-1].seq != batch.last_seq:
            missing = batch.first_seq
            if subset and subset[0].seq == batch.first_seq:
                missing = batch.first_seq
                for record in subset:
                    if record.seq != missing:
                        break
                    missing += 1
            return VerifyReport(
                False,
                chain.records,
                len(batches),
                missing,
                None,
                "batch_mismatch",
                batch.batch_id,
            )
        root = merkle_root([bytes.fromhex(record.hash) for record in subset])
        if root.hex() != batch.root:
            return VerifyReport(
                False,
                chain.records,
                len(batches),
                batch.first_seq,
                None,
                "batch_root_mismatch",
                batch.batch_id,
            )
        if batch.proof:
            try:
                proof_path = _proof_file(log_path, batch.proof)
            except ProofError as exc:
                return VerifyReport(
                    False,
                    chain.records,
                    len(batches),
                    batch.first_seq,
                    None,
                    "malformed_proof",
                    str(exc),
                )
            if not proof_path.is_file():
                return VerifyReport(
                    False,
                    chain.records,
                    len(batches),
                    batch.first_seq,
                    None,
                    "missing_proof",
                    batch.proof,
                )
            try:
                detached = DetachedProof.read(proof_path)
            except ProofError as exc:
                return VerifyReport(
                    False,
                    chain.records,
                    len(batches),
                    batch.first_seq,
                    None,
                    "malformed_proof",
                    str(exc),
                )
            if detached.digest != root:
                return VerifyReport(
                    False,
                    chain.records,
                    len(batches),
                    batch.first_seq,
                    None,
                    "proof_mismatch",
                    batch.batch_id,
                )
        expected_first = batch.last_seq + 1
    return VerifyReport(True, chain.records, len(batches))


class AuditLog:
    """Append-only JSONL log of agent actions.

    The log file is the source of record hashes. Batch manifests live in a
    sidecar named ``<log>.batches.jsonl``. Detached proofs live in
    ``<log>.proofs/``. A lock file ``<log>.lock`` serialises writers on one
    machine.

    ``append`` stores digests of ``input`` and ``output``. The raw values are
    not written. Pass ``input_digest`` or ``output_digest`` when the caller
    already has a digest. Omitted content is recorded as the digest of empty
    bytes.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @property
    def batches_path(self) -> Path:
        return batches_path_for(self.path)

    @property
    def proofs_dir(self) -> Path:
        return proofs_dir_for(self.path)

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        thread = _thread_lock(self.path)
        thread.acquire()
        handle = open(str(self.path) + ".lock", "a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()
            thread.release()

    def append(
        self,
        *,
        actor: str,
        action: str,
        input: bytes | str | None = None,
        output: bytes | str | None = None,
        input_digest: str | None = None,
        output_digest: str | None = None,
        metadata: dict[str, Any] | None = None,
        ts: datetime | None = None,
    ) -> Record:
        """Append one record and return it.

        Refuses to extend a log whose existing chain does not verify.
        """

        actor = _require_text(actor, "actor")
        action = _require_text(action, "action")
        in_digest = _content_digest(input, input_digest, "input")
        out_digest = _content_digest(output, output_digest, "output")
        meta = _freeze_metadata(metadata)
        stamp = format_timestamp(ts)
        with self._exclusive():
            report = verify_chain(self.path)
            if not report.ok:
                raise ChainIntegrityError(report.first_bad_seq, report.reason, report.detail)
            previous = GENESIS_PREV_HASH
            if report.records:
                previous = read_records(self.path)[-1].hash
            body: dict[str, Any] = {
                "seq": report.records + 1,
                "ts": stamp,
                "actor": actor,
                "action": action,
                "input_digest": in_digest,
                "output_digest": out_digest,
                "metadata": meta,
                "prev_hash": previous,
            }
            body["hash"] = record_hash(body)
            line = canonical_dumps(body)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
            return _record_from_obj(body)

    def seal_batch(self) -> BatchManifest:
        """Seal every record since the previous seal into one Merkle batch.

        Raises :class:`SealError` when there is nothing new to seal.
        """

        with self._exclusive():
            report = verify_chain(self.path)
            if not report.ok:
                raise ChainIntegrityError(report.first_bad_seq, report.reason, report.detail)
            records = read_records(self.path) if report.records else []
            batches = load_batches(self.path)
            last_seq = batches[-1].last_seq if batches else 0
            fresh = [record for record in records if record.seq > last_seq]
            if not fresh:
                raise SealError("no records since the last seal")
            if fresh[0].seq != last_seq + 1:
                raise SealError("unsealed records do not continue from the last batch")
            leaves = [bytes.fromhex(record.hash) for record in fresh]
            root = merkle_root(leaves)
            manifest = BatchManifest(
                batch_id=f"batch-{len(batches) + 1:04d}",
                first_seq=fresh[0].seq,
                last_seq=fresh[-1].seq,
                root=root.hex(),
                leaf_count=len(fresh),
            )
            _save_batches(self.path, [*batches, manifest])
            return manifest

    def stamp(
        self,
        batch_id: str | None = None,
        *,
        offline: bool = False,
        calendars: tuple[str, ...] | list[str] | None = None,
        client: Any = None,
        timeout: float = 20.0,
    ) -> StampResult:
        """Anchor a sealed root to OpenTimestamps calendars.

        ``offline`` records the batch as not submitted and does not open a
        network connection. The default calendar list is
        :data:`agent_audit_anchor.ots.DEFAULT_CALENDARS`. A batch that
        already has a submitted proof is left unchanged and raises
        :class:`StampError`.
        """

        with self._exclusive():
            batches = load_batches(self.path)
            if not batches:
                raise StampError("no sealed batch")
            if batch_id is None:
                batch = batches[-1]
            else:
                match = [item for item in batches if item.batch_id == batch_id]
                if not match:
                    raise StampError(f"unknown batch {batch_id}")
                batch = match[0]
            if batch.anchor == "submitted":
                raise StampError("batch already has a proof")
            root = bytes.fromhex(batch.root)
            chosen_id = batch.batch_id
            if offline:
                updated = replace(batch, anchor="offline", proof=None)
                _save_batches(self.path, [_swap(item, updated) for item in batches])
                return StampResult(batch_id=chosen_id, offline=True, proof_path=None)

        outcome = stamp_digest(
            root,
            DEFAULT_CALENDARS if calendars is None else calendars,
            client=client,
            timeout=timeout,
        )
        proof_path = self.proofs_dir / f"{chosen_id}.ots"
        DetachedProof(outcome.timestamp).write(proof_path)
        relative = f"{self.path.name}.proofs/{chosen_id}.ots"
        with self._exclusive():
            batches = load_batches(self.path)
            current = next((item for item in batches if item.batch_id == chosen_id), None)
            if current is None:
                raise StampError(f"unknown batch {chosen_id}")
            if current.anchor == "submitted":
                raise StampError("batch already has a proof")
            if current.root != root.hex():
                raise StampError("batch root changed before the proof was saved")
            updated = replace(current, anchor="submitted", proof=relative)
            _save_batches(self.path, [_swap(item, updated) for item in batches])
        return StampResult(
            batch_id=chosen_id,
            offline=False,
            proof_path=proof_path,
            submitted=outcome.submitted,
            failed=outcome.failed,
        )

    def prove(self, seq: int) -> InclusionProof:
        """Return the Merkle path for ``seq`` inside its sealed batch."""

        report = verify_log(self.path)
        if not report.ok:
            raise ChainIntegrityError(report.first_bad_seq, report.reason, report.detail)
        if type(seq) is not int or seq < 1:
            raise SealError("seq must be a positive integer")
        records = read_records(self.path)
        record = next((item for item in records if item.seq == seq), None)
        if record is None:
            raise SealError(f"seq {seq} is not in the log")
        batches = load_batches(self.path)
        batch = next((item for item in batches if item.first_seq <= seq <= item.last_seq), None)
        if batch is None:
            raise SealError(f"seq {seq} is not in a sealed batch")
        subset = [item for item in records if batch.first_seq <= item.seq <= batch.last_seq]
        leaves = [bytes.fromhex(item.hash) for item in subset]
        root, steps = merkle_proof(leaves, seq - batch.first_seq)
        return InclusionProof(
            seq=seq,
            batch_id=batch.batch_id,
            leaf_index=seq - batch.first_seq,
            leaf_count=len(leaves),
            leaf_hash=record.hash,
            root=root.hex(),
            steps=steps,
        )


def _swap(current: BatchManifest, updated: BatchManifest) -> BatchManifest:
    if current.batch_id == updated.batch_id:
        return updated
    return current
