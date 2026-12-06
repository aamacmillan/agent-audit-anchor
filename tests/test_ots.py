"""OpenTimestamps proof bytes, calendar parsing, stamp, and upgrade."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from agent_audit_anchor.errors import ProofError, StampError
from agent_audit_anchor.ots import (
    BITCOIN_TAG,
    DEFAULT_CALENDARS,
    HEADER_MAGIC,
    MAJOR_VERSION,
    PENDING_TAG,
    BitcoinAttestation,
    DetachedProof,
    Op,
    PendingAttestation,
    Timestamp,
    UnknownAttestation,
    calendar_hosts,
    check_bitcoin_attestations,
    describe_timestamp,
    inspect_proof,
    op_append,
    op_prepend,
    op_sha256,
    stamp_digest,
    upgrade_proof,
)

FIXTURE = Path(__file__).parent / "fixtures" / "calendar_response.bin"
PROBE = b"agent-audit-anchor probe"


def _pending_chain(message: bytes, nonce: bytes, uri: str) -> Timestamp:
    first = op_append(nonce)
    mid_message = first.apply(message)
    second = op_sha256()
    leaf = Timestamp(second.apply(mid_message))
    leaf.add_attestation(PendingAttestation(uri))
    mid = Timestamp(mid_message)
    mid.add_edge(second, leaf)
    root = Timestamp(message)
    root.add_edge(first, mid)
    return root


def test_magic_and_default_calendars() -> None:
    assert len(HEADER_MAGIC) == 31
    assert HEADER_MAGIC.startswith(b"\x00OpenTimestamps\x00\x00Proof\x00")
    assert DEFAULT_CALENDARS == (
        "https://a.pool.opentimestamps.org",
        "https://b.pool.opentimestamps.org",
        "https://a.pool.eternitywall.com",
    )


def test_manual_pending_proof_bytes() -> None:
    digest = bytes([0x11]) * 32
    uri = b"https://cal.example/a"
    payload = bytes([len(uri)]) + uri
    body = b"\x00" + PENDING_TAG + bytes([len(payload)]) + payload
    blob = HEADER_MAGIC + bytes([MAJOR_VERSION, 0x08]) + digest + body
    proof = DetachedProof.from_bytes(blob)
    assert proof.to_bytes() == blob
    statuses = describe_timestamp(proof.timestamp)
    assert statuses[0].kind == "pending"
    assert statuses[0].uri == "https://cal.example/a"


def test_bitcoin_height_zero_bytes() -> None:
    digest = bytes([0x22]) * 32
    body = b"\x00" + BITCOIN_TAG + bytes([0x01, 0x00])
    blob = HEADER_MAGIC + bytes([MAJOR_VERSION, 0x08]) + digest + body
    proof = DetachedProof.from_bytes(blob)
    assert proof.to_bytes() == blob
    assert describe_timestamp(proof.timestamp)[0].height == 0
    again = BitcoinAttestation(123456)
    node = Timestamp(digest)
    node.add_attestation(again)
    parsed = Timestamp.from_bytes(node.to_bytes(), digest)
    assert parsed.attestations == [BitcoinAttestation(123456)]


def test_attestation_sort_and_fork() -> None:
    digest = bytes([0x33]) * 32
    node = Timestamp(digest)
    node.add_attestation(PendingAttestation("https://cal.example/b"))
    node.add_attestation(BitcoinAttestation(9))
    raw = node.to_bytes()
    assert raw.startswith(b"\xff\x00" + BITCOIN_TAG)
    assert PENDING_TAG in raw
    merged = Timestamp(digest)
    merged.merge(_pending_chain(digest, b"nonce-a!", "https://calendar.example/a"))
    merged.merge(_pending_chain(digest, b"nonce-b!", "https://calendar.example/b"))
    proof = DetachedProof(merged)
    assert proof.to_bytes() == DetachedProof.from_bytes(proof.to_bytes()).to_bytes()
    assert b"\xff" in proof.to_bytes()
    kinds = [item.kind for item in describe_timestamp(proof.timestamp)]
    assert kinds.count("pending") == 2


def test_recorded_calendar_response_round_trip() -> None:
    digest = hashlib.sha256(PROBE).digest()
    raw = FIXTURE.read_bytes()
    timestamp = Timestamp.from_bytes(raw, digest)
    assert timestamp.to_bytes() == raw
    pending = [item for item in describe_timestamp(timestamp) if item.kind == "pending"]
    assert len(pending) == 1
    assert pending[0].uri == "https://alice.btc.calendar.opentimestamps.org"
    proof = DetachedProof(timestamp)
    assert proof.digest == digest
    assert DetachedProof.from_bytes(proof.to_bytes()).to_bytes() == proof.to_bytes()


def test_unknown_attestation_and_unary_ops_round_trip() -> None:
    message = b"ab"
    node = Timestamp(message)
    reverse = Op(0xF2)
    child = Timestamp(reverse.apply(message))
    hexlify = Op(0xF3)
    hex_node = Timestamp(hexlify.apply(child.message))
    sha1 = Op(0x02)
    leaf = Timestamp(sha1.apply(hex_node.message))
    leaf.add_attestation(UnknownAttestation(b"\x01" * 8, b"\x02\x03"))
    hex_node.add_edge(sha1, leaf)
    child.add_edge(hexlify, hex_node)
    node.add_edge(reverse, child)
    assert Timestamp.from_bytes(node.to_bytes(), message).to_bytes() == node.to_bytes()
    assert describe_timestamp(node)[0].kind == "unknown"


def test_ripemd160_round_trip() -> None:
    try:
        hashlib.new("ripemd160", usedforsecurity=False)
    except ValueError:
        pytest.skip("RIPEMD-160 is not available")
    message = b"ripemd"
    op = Op(0x03)
    leaf = Timestamp(op.apply(message))
    leaf.add_attestation(PendingAttestation("https://cal.example/a"))
    node = Timestamp(message)
    node.add_edge(op, leaf)
    assert Timestamp.from_bytes(node.to_bytes(), message).to_bytes() == node.to_bytes()


def test_parse_errors() -> None:
    digest = bytes([0x44]) * 32
    with pytest.raises(ProofError):
        DetachedProof.from_bytes(b"not a proof")
    bad_version = bytearray(HEADER_MAGIC + bytes([2, 0x08]) + digest)
    with pytest.raises(ProofError):
        DetachedProof.from_bytes(bytes(bad_version))
    valid = DetachedProof(
        Timestamp.from_bytes(
            _pending_chain(digest, b"nonce-a!", "https://calendar.example/a").to_bytes(),
            digest,
        )
    )
    with pytest.raises(ProofError):
        DetachedProof.from_bytes(valid.to_bytes() + b"\x00")
    with pytest.raises(ProofError):
        Timestamp.from_bytes(b"\x67", digest)
    with pytest.raises(ProofError):
        Op(0xF0, b"")
    with pytest.raises(ProofError):
        PendingAttestation("https://bad.example/?q=1")
    with pytest.raises(ProofError):
        BitcoinAttestation(-1)
    with pytest.raises(ProofError):
        BitcoinAttestation(2**32)
    with pytest.raises(ProofError):
        UnknownAttestation(PENDING_TAG, b"")
    with pytest.raises(ProofError):
        DetachedProof(Timestamp(b"short"))


def test_nesting_limit() -> None:
    message = bytes([0x01]) * 32
    node = Timestamp(message)
    current = node
    current_message = message
    for index in range(300):
        op = op_prepend(bytes([index % 255 + 1]))
        current_message = op.apply(current_message)
        child = Timestamp(current_message)
        current.add_edge(op, child)
        current = child
    current.add_attestation(PendingAttestation("https://cal.example/a"))
    with pytest.raises(ProofError):
        Timestamp.from_bytes(node.to_bytes(), message)


def test_merge_rejects_a_different_message() -> None:
    left = Timestamp(b"\x01" * 32)
    right = Timestamp(b"\x02" * 32)
    with pytest.raises(ProofError):
        left.merge(right)


def _handler(digest: bytes, status_for_b: int = 200) -> httpx.MockTransport:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.content == digest
        assert request.url.path == "/digest"
        if "down.example" in request.url.host:
            return httpx.Response(503)
        nonce = b"aaaa" if request.url.host.startswith("a.") else b"bbbb"
        uri = f"https://calendar.example/{request.url.host[0]}"
        if status_for_b != 200 and request.url.host.startswith("b."):
            return httpx.Response(status_for_b)
        return httpx.Response(200, content=_pending_chain(digest, nonce, uri).to_bytes())

    return httpx.MockTransport(respond)


def test_stamp_submits_the_digest_only() -> None:
    digest = bytes([0x55]) * 32
    client = httpx.Client(transport=_handler(digest))
    outcome = stamp_digest(
        digest,
        [
            "https://a.pool.opentimestamps.org",
            "https://b.pool.opentimestamps.org/",
        ],
        client=client,
    )
    assert len(outcome.submitted) == 2
    assert outcome.failed == ()
    proof = DetachedProof(outcome.timestamp)
    assert proof.digest == digest
    assert b"\xff" in proof.to_bytes()


def test_stamp_keeps_a_partial_success() -> None:
    digest = bytes([0x66]) * 32
    client = httpx.Client(transport=_handler(digest, status_for_b=500))
    outcome = stamp_digest(
        digest,
        ["https://a.example", "https://b.example"],
        client=client,
    )
    assert outcome.submitted == ("https://a.example",)
    assert outcome.failed[0][0] == "https://b.example"
    with pytest.raises(StampError):
        stamp_digest(
            digest, ["https://down.example"], client=httpx.Client(transport=_handler(digest))
        )
    with pytest.raises(StampError):
        stamp_digest(b"short")
    with pytest.raises(StampError):
        stamp_digest(digest, [])
    with pytest.raises(StampError):
        stamp_digest(digest, ["http://insecure.example"])


def test_upgrade_and_inspect(tmp_path: Path) -> None:
    digest = bytes([0x77]) * 32
    stamped = _pending_chain(digest, b"nonce-a!", "https://calendar.example/a")
    proof_path = tmp_path / "batch.ots"
    DetachedProof(stamped).write(proof_path)
    pending_message = next(
        message
        for message, attestation in stamped.iter_attestations()
        if isinstance(attestation, PendingAttestation)
    )

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(pending_message.hex()):
            upgraded = Timestamp(pending_message)
            upgraded.add_attestation(BitcoinAttestation(424242))
            return httpx.Response(200, content=upgraded.to_bytes())
        return httpx.Response(404)

    allowed = ["https://calendar.example"]
    result = upgrade_proof(
        proof_path,
        calendars=allowed,
        client=httpx.Client(transport=httpx.MockTransport(respond)),
    )
    assert result.changed
    inspection = inspect_proof(proof_path)
    assert inspection.digest == digest
    assert [item.kind for item in inspection.attestations] == ["bitcoin"]
    assert inspection.attestations[0].height == 424242
    second = upgrade_proof(
        proof_path,
        calendars=allowed,
        client=httpx.Client(transport=httpx.MockTransport(respond)),
    )
    assert not second.changed


def test_upgrade_keeps_pending_on_404_and_records_errors(tmp_path: Path) -> None:
    digest = bytes([0x88]) * 32
    proof_path = tmp_path / "batch.ots"
    DetachedProof(_pending_chain(digest, b"nonce-a!", "https://calendar.example/a")).write(
        proof_path
    )
    allowed = ["https://calendar.example"]
    missing = upgrade_proof(
        proof_path,
        calendars=allowed,
        client=httpx.Client(transport=httpx.MockTransport(lambda _request: httpx.Response(404))),
    )
    assert not missing.changed
    assert inspect_proof(proof_path).attestations[0].kind == "pending"

    def boom(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    failed = upgrade_proof(
        proof_path,
        calendars=allowed,
        client=httpx.Client(transport=httpx.MockTransport(boom)),
    )
    assert not failed.changed
    assert failed.errors


def test_upgrade_follows_the_recorded_calendar_host(tmp_path: Path) -> None:
    digest = hashlib.sha256(PROBE).digest()
    stamped = Timestamp(digest)
    stamped.merge(Timestamp.from_bytes(FIXTURE.read_bytes(), digest))
    pending = [
        (message, attestation)
        for message, attestation in stamped.iter_attestations()
        if isinstance(attestation, PendingAttestation)
    ]
    assert len(pending) == 1
    message, attestation = pending[0]
    assert attestation.uri == "https://alice.btc.calendar.opentimestamps.org"
    proof_path = tmp_path / "batch.ots"
    DetachedProof(stamped).write(proof_path)
    seen: list[tuple[str, str, str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.host, request.url.path))
        return httpx.Response(404)

    upgrade_proof(proof_path, client=httpx.Client(transport=httpx.MockTransport(respond)))
    assert seen == [
        (
            "GET",
            "alice.btc.calendar.opentimestamps.org",
            f"/timestamp/{message.hex()}",
        )
    ]


def test_upgrade_ignores_a_host_outside_the_allowlist(tmp_path: Path) -> None:
    digest = bytes([0x89]) * 32
    proof_path = tmp_path / "batch.ots"
    DetachedProof(_pending_chain(digest, b"nonce-a!", "https://calendar.example/a")).write(
        proof_path
    )
    calls: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(500)

    result = upgrade_proof(
        proof_path,
        client=httpx.Client(transport=httpx.MockTransport(respond)),
    )
    assert calls == []
    assert not result.changed
    assert any("not allowlisted" in error for error in result.errors)
    assert calendar_hosts() == {
        "a.pool.opentimestamps.org",
        "b.pool.opentimestamps.org",
        "a.pool.eternitywall.com",
    }


class _Headers:
    def __init__(self, roots: dict[int, bytes | None]) -> None:
        self._roots = roots

    def merkle_root(self, height: int) -> bytes | None:
        return self._roots.get(height)


def test_bitcoin_header_extension_point() -> None:
    digest = bytes([0x99]) * 32
    direct = Timestamp(digest)
    direct.add_attestation(BitcoinAttestation(10))
    other = Timestamp(bytes([0x10]) * 32)
    other.add_attestation(BitcoinAttestation(11))
    child = Timestamp(op_append(b"\x02").apply(digest))
    child.add_attestation(BitcoinAttestation(12))
    direct.add_edge(op_append(b"\x02"), child)
    proof = DetachedProof(direct)
    checks = check_bitcoin_attestations(
        proof,
        _Headers({10: digest, 11: bytes(32), 12: None}),
    )
    by_height = {item.height: item.status for item in checks}
    assert by_height[10] == "matched"
    assert by_height[12] == "bad_digest"
    mismatch = check_bitcoin_attestations(DetachedProof(other), _Headers({11: bytes([3]) * 32}))
    assert mismatch[0].status == "mismatch"
    unavailable = check_bitcoin_attestations(DetachedProof(other), _Headers({}))
    assert unavailable[0].status == "unavailable"


def test_optional_ots_info(tmp_path: Path) -> None:
    ots = shutil.which("ots")
    if ots is None:
        pytest.skip("ots client is not installed")
    digest = bytes([0xAB]) * 32
    proof_path = tmp_path / "sample.ots"
    DetachedProof(_pending_chain(digest, b"nonce-a!", "https://calendar.example/a")).write(
        proof_path
    )
    completed = subprocess.run([ots, "info", str(proof_path)], check=False, capture_output=True)
    assert completed.returncode == 0
    assert b"Pending" in completed.stdout or b"pending" in completed.stdout.lower()


@pytest.mark.live
def test_live_calendar_accepts_a_digest() -> None:
    digest = hashlib.sha256(b"agent-audit-anchor live test").digest()
    outcome = stamp_digest(digest, ["https://a.pool.opentimestamps.org"], timeout=30)
    assert outcome.submitted
    assert any(item.kind == "pending" for item in describe_timestamp(outcome.timestamp))
