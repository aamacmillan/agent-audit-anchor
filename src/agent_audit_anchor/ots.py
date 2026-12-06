"""Detached OpenTimestamps proofs and calendar submission.

File layout of a detached proof:

* 31-byte magic ``00 OpenTimestamps 00 00 Proof 00 bf 89 e2 e8 84 e8 92 94``.
* One-byte major version. This package reads and writes version 1.
* File-hash tag ``08`` (SHA-256) and the raw 32-byte digest. The length is
  implied by the hash, so there is no separate length prefix.
* A timestamp tree for that digest.

A timestamp is a tree. The node message is not stored again; it is the
result of applying the edge to the parent message. Every branch except the
last is prefixed with ``ff``. A branch is either ``00`` followed by an
attestation, or an operation followed by the child timestamp. Attestations
are written first, sorted by tag, then operations, sorted by tag and
argument. Integers are unsigned little-endian base-128 (LEB128). A
variable-length byte string is a LEB128 length followed by the bytes.

Operations used here:

* ``f0`` append, ``f1`` prepend, each followed by a non-empty argument.
* ``f2`` reverse, ``f3`` lowercase hex.
* ``02`` SHA-1, ``03`` RIPEMD-160, ``08`` SHA-256.

Attestations this package interprets:

* Pending calendar, tag ``83dfe30d2ef90c8e``. The payload is a length-prefixed
  URI. The URI is restricted to letters, digits, and ``-._/:``.
* Bitcoin block header, tag ``0588960d73d71901``. The payload is the block
  height as a LEB128 integer. The message at that node is the block merkle
  root in internal byte order. The attestation does not carry the header or
  the block time.

Any other 8-byte tag is preserved and reported as unknown.

Calendar protocol: ``POST {calendar}/digest`` with the raw 32-byte digest,
and ``GET {calendar}/timestamp/{hex}`` for an upgrade. Only that digest, or
the hex of an intermediate commitment already inside the proof, is sent.

Block-header verification is an extension point. :func:`check_bitcoin_attestations`
compares a committed digest with a merkle root supplied by the caller. It
does not fetch headers. To check a Bitcoin attestation against the chain
today, use the reference client, which needs access to a Bitcoin node:
``ots verify -d <hex-root> <proof>.ots``. ``ots info`` reads the attestation
without checking the header.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

import httpx

from agent_audit_anchor.errors import ProofError, StampError

HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
MAJOR_VERSION = 1
SHA256_TAG = 0x08
PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")

MAX_MESSAGE_LENGTH = 4096
MAX_RESULT_LENGTH = 4096
MAX_PAYLOAD_LENGTH = 8192
MAX_URI_LENGTH = 1000
MAX_BLOCK_HEIGHT = 2**32 - 1
MAX_TIMESTAMP_DEPTH = 256
MAX_RESPONSE_BYTES = 1_048_576
_URI_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:")

USER_AGENT = "agent-audit-anchor/0.1.0"
DEFAULT_CALENDARS: tuple[str, ...] = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
)
# Pending attestations from those pools name a backend calendar host.
# The reference client allows those hosts by suffix, not only the pool host.
_CALENDAR_HOST_SUFFIXES: tuple[str, ...] = (
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
)

_APPEND = 0xF0
_PREPEND = 0xF1
_REVERSE = 0xF2
_HEXLIFY = 0xF3
_SHA1 = 0x02
_RIPEMD160 = 0x03
_UNARY = frozenset({_REVERSE, _HEXLIFY, _SHA1, _RIPEMD160, SHA256_TAG})


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._index = 0

    def eof(self) -> bool:
        return self._index >= len(self._data)

    def read(self, size: int) -> bytes:
        end = self._index + size
        if size < 0 or end > len(self._data):
            raise ProofError("truncated proof")
        chunk = self._data[self._index : end]
        self._index = end
        return chunk

    def read_byte(self) -> int:
        return self.read(1)[0]

    def read_varuint(self) -> int:
        value = 0
        shift = 0
        for _ in range(9):
            byte = self.read_byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
        raise ProofError("varuint is too long")

    def read_varbytes(self, max_len: int, *, min_len: int = 0) -> bytes:
        length = self.read_varuint()
        if length > max_len or length < min_len:
            raise ProofError(f"byte string length {length} is outside {min_len}..{max_len}")
        return self.read(length)


class _Writer:
    def __init__(self) -> None:
        self._buf = bytearray()

    def raw(self, data: bytes) -> None:
        self._buf.extend(data)

    def byte(self, value: int) -> None:
        if value < 0 or value > 255:
            raise ProofError("byte out of range")
        self._buf.append(value)

    def varuint(self, value: int) -> None:
        if value < 0:
            raise ProofError("varuint must be non-negative")
        if value == 0:
            self.byte(0)
            return
        while value:
            piece = value & 0x7F
            value >>= 7
            if value:
                piece |= 0x80
            self.byte(piece)

    def varbytes(self, data: bytes) -> None:
        self.varuint(len(data))
        self.raw(data)

    def getvalue(self) -> bytes:
        return bytes(self._buf)


def _check_uri(uri: str) -> None:
    raw = uri.encode("utf-8")
    if not raw or len(raw) > MAX_URI_LENGTH:
        raise ProofError("calendar URI length is invalid")
    if any(byte not in _URI_CHARS for byte in raw):
        raise ProofError("calendar URI contains a character that is not allowed")


@dataclass(frozen=True)
class Op:
    """One edge in a timestamp tree."""

    tag: int
    argument: bytes = b""

    def __post_init__(self) -> None:
        if self.tag in (_APPEND, _PREPEND):
            if not self.argument or len(self.argument) > MAX_RESULT_LENGTH:
                raise ProofError("append or prepend argument length is invalid")
            return
        if self.tag not in _UNARY:
            raise ProofError(f"unsupported operation 0x{self.tag:02x}")
        if self.argument:
            raise ProofError("this operation does not take an argument")

    def sort_key(self) -> tuple[int, bytes]:
        return (self.tag, self.argument)

    def apply(self, message: bytes) -> bytes:
        if len(message) > MAX_MESSAGE_LENGTH:
            raise ProofError("message is too long")
        if self.tag == _APPEND:
            result = message + self.argument
        elif self.tag == _PREPEND:
            result = self.argument + message
        elif self.tag == _REVERSE:
            if not message:
                raise ProofError("cannot reverse an empty message")
            result = message[::-1]
        elif self.tag == _HEXLIFY:
            if not message or len(message) > MAX_RESULT_LENGTH // 2:
                raise ProofError("hexlify input length is invalid")
            result = message.hex().encode("ascii")
        elif self.tag == _SHA1:
            result = hashlib.sha1(message, usedforsecurity=False).digest()
        elif self.tag == _RIPEMD160:
            try:
                result = hashlib.new("ripemd160", message, usedforsecurity=False).digest()
            except ValueError as exc:
                raise ProofError("RIPEMD-160 is not available in this Python build") from exc
        elif self.tag == SHA256_TAG:
            result = hashlib.sha256(message).digest()
        else:
            raise ProofError(f"unsupported operation 0x{self.tag:02x}")
        if not result or len(result) > MAX_RESULT_LENGTH:
            raise ProofError("operation result length is invalid")
        return result

    def write(self, writer: _Writer) -> None:
        writer.byte(self.tag)
        if self.tag in (_APPEND, _PREPEND):
            writer.varbytes(self.argument)


def op_append(data: bytes) -> Op:
    return Op(_APPEND, data)


def op_prepend(data: bytes) -> Op:
    return Op(_PREPEND, data)


def op_sha256() -> Op:
    return Op(SHA256_TAG)


@dataclass(frozen=True)
class PendingAttestation:
    """A calendar has stored the commitment and may later add a Bitcoin attestation."""

    uri: str

    def __post_init__(self) -> None:
        _check_uri(self.uri)

    def sort_key(self) -> tuple[bytes, bytes]:
        return (PENDING_TAG, self.uri.encode("ascii"))


@dataclass(frozen=True)
class BitcoinAttestation:
    """The commitment is the merkle root of the Bitcoin block at ``height``.

    v0.1 does not fetch the block header. See :func:`check_bitcoin_attestations`.
    """

    height: int

    def __post_init__(self) -> None:
        if type(self.height) is not int or not 0 <= self.height <= MAX_BLOCK_HEIGHT:
            raise ProofError("Bitcoin block height is outside 0..2**32-1")

    def sort_key(self) -> tuple[bytes, bytes]:
        return (BITCOIN_TAG, self.height.to_bytes(8, "big"))


@dataclass(frozen=True)
class UnknownAttestation:
    """An attestation tag this package does not interpret. The bytes are kept."""

    tag: bytes
    payload: bytes

    def __post_init__(self) -> None:
        if len(self.tag) != 8:
            raise ProofError("attestation tag must be 8 bytes")
        if self.tag in (PENDING_TAG, BITCOIN_TAG):
            raise ProofError("known attestation tag cannot be stored as unknown")
        if len(self.payload) > MAX_PAYLOAD_LENGTH:
            raise ProofError("attestation payload is too long")

    def sort_key(self) -> tuple[bytes, bytes]:
        return (self.tag, self.payload)


Attestation = PendingAttestation | BitcoinAttestation | UnknownAttestation


def _write_attestation(attestation: Attestation, writer: _Writer) -> None:
    if isinstance(attestation, PendingAttestation):
        writer.raw(PENDING_TAG)
        inner = _Writer()
        inner.varbytes(attestation.uri.encode("ascii"))
        writer.varbytes(inner.getvalue())
        return
    if isinstance(attestation, BitcoinAttestation):
        writer.raw(BITCOIN_TAG)
        inner = _Writer()
        inner.varuint(attestation.height)
        writer.varbytes(inner.getvalue())
        return
    writer.raw(attestation.tag)
    writer.varbytes(attestation.payload)


def _read_attestation(reader: _Reader) -> Attestation:
    tag = reader.read(8)
    payload = reader.read_varbytes(MAX_PAYLOAD_LENGTH)
    inner = _Reader(payload)
    if tag == PENDING_TAG:
        raw = inner.read_varbytes(MAX_URI_LENGTH)
        if not inner.eof():
            raise ProofError("trailing bytes in a pending attestation")
        try:
            uri = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ProofError("calendar URI is not ASCII") from exc
        return PendingAttestation(uri)
    if tag == BITCOIN_TAG:
        height = inner.read_varuint()
        if height > MAX_BLOCK_HEIGHT:
            raise ProofError("Bitcoin block height is too large")
        if not inner.eof():
            raise ProofError("trailing bytes in a Bitcoin attestation")
        return BitcoinAttestation(height)
    return UnknownAttestation(tag, payload)


@dataclass
class Timestamp:
    """A commitment tree for one message."""

    message: bytes
    attestations: list[Attestation] = field(default_factory=list)
    edges: list[tuple[Op, Timestamp]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.message, bytes):
            raise ProofError("timestamp message must be bytes")
        if len(self.message) > MAX_MESSAGE_LENGTH:
            raise ProofError("timestamp message is too long")

    def add_attestation(self, attestation: Attestation) -> None:
        if attestation not in self.attestations:
            self.attestations.append(attestation)

    def add_edge(self, op: Op, child: Timestamp) -> None:
        if child.message != op.apply(self.message):
            raise ProofError("child message does not match the operation")
        if any(existing == op for existing, _child in self.edges):
            raise ProofError("operation already exists on this timestamp")
        self.edges.append((op, child))

    def merge(self, other: Timestamp) -> None:
        """Add attestations and edges from ``other``. Both must share a message."""

        if other.message != self.message:
            raise ProofError("cannot merge timestamps for different messages")
        for attestation in other.attestations:
            self.add_attestation(attestation)
        for op, child in other.edges:
            existing = next((item for edge, item in self.edges if edge == op), None)
            if existing is None:
                self.add_edge(op, child)
            else:
                existing.merge(child)

    def iter_attestations(self) -> list[tuple[bytes, Attestation]]:
        found: list[tuple[bytes, Attestation]] = []
        for attestation in self.attestations:
            found.append((self.message, attestation))
        for _op, child in self.edges:
            found.extend(child.iter_attestations())
        return found

    def write(self, writer: _Writer) -> None:
        if not self.attestations and not self.edges:
            raise ProofError("empty timestamp cannot be serialized")
        for op, child in self.edges:
            if child.message != op.apply(self.message):
                raise ProofError("timestamp edge does not match its operation")
        attestations = sorted(self.attestations, key=lambda item: item.sort_key())
        if len(attestations) > 1:
            for attestation in attestations[:-1]:
                writer.raw(b"\xff\x00")
                _write_attestation(attestation, writer)
        if not self.edges:
            writer.raw(b"\x00")
            _write_attestation(attestations[-1], writer)
            return
        if attestations:
            writer.raw(b"\xff\x00")
            _write_attestation(attestations[-1], writer)
        edges = sorted(self.edges, key=lambda item: item[0].sort_key())
        for op, child in edges[:-1]:
            writer.byte(0xFF)
            op.write(writer)
            child.write(writer)
        last_op, last_child = edges[-1]
        last_op.write(writer)
        last_child.write(writer)

    def to_bytes(self) -> bytes:
        writer = _Writer()
        self.write(writer)
        return writer.getvalue()

    @classmethod
    def from_bytes(cls, data: bytes, message: bytes) -> Timestamp:
        reader = _Reader(data)
        timestamp = _parse_timestamp(reader, message, MAX_TIMESTAMP_DEPTH)
        if not reader.eof():
            raise ProofError("trailing bytes after timestamp")
        return timestamp


def _parse_op(reader: _Reader, tag: int) -> Op:
    if tag in (_APPEND, _PREPEND):
        return Op(tag, reader.read_varbytes(MAX_RESULT_LENGTH, min_len=1))
    if tag in _UNARY:
        return Op(tag)
    raise ProofError(f"unsupported operation 0x{tag:02x}")


def _parse_timestamp(reader: _Reader, message: bytes, depth: int) -> Timestamp:
    if depth <= 0:
        raise ProofError("timestamp nesting is too deep")
    node = Timestamp(message)

    def take_branch(tag: int) -> None:
        if tag == 0x00:
            attestation = _read_attestation(reader)
            if attestation in node.attestations:
                raise ProofError("repeated attestation")
            node.attestations.append(attestation)
            return
        op = _parse_op(reader, tag)
        if any(existing == op for existing, _child in node.edges):
            raise ProofError("repeated operation")
        try:
            result = op.apply(message)
        except ProofError as exc:
            raise ProofError(f"invalid operation result: {exc}") from exc
        child = _parse_timestamp(reader, result, depth - 1)
        node.edges.append((op, child))

    tag = reader.read_byte()
    while tag == 0xFF:
        take_branch(reader.read_byte())
        tag = reader.read_byte()
    take_branch(tag)
    if not node.attestations and not node.edges:
        raise ProofError("empty timestamp")
    return node


@dataclass
class DetachedProof:
    """A detached proof whose digest is ``timestamp.message``."""

    timestamp: Timestamp

    def __post_init__(self) -> None:
        if len(self.timestamp.message) != 32:
            raise ProofError("detached proof digest must be 32 bytes")

    @property
    def digest(self) -> bytes:
        return self.timestamp.message

    def to_bytes(self) -> bytes:
        writer = _Writer()
        writer.raw(HEADER_MAGIC)
        writer.byte(MAJOR_VERSION)
        writer.byte(SHA256_TAG)
        writer.raw(self.timestamp.message)
        self.timestamp.write(writer)
        return writer.getvalue()

    def write(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.to_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> DetachedProof:
        reader = _Reader(data)
        magic = reader.read(len(HEADER_MAGIC))
        if magic != HEADER_MAGIC:
            raise ProofError("bad proof magic")
        major = reader.read_byte()
        if major != MAJOR_VERSION:
            raise ProofError(f"unsupported proof version {major}")
        file_hash = reader.read_byte()
        if file_hash != SHA256_TAG:
            raise ProofError("only SHA-256 file digests are supported")
        digest = reader.read(32)
        timestamp = _parse_timestamp(reader, digest, MAX_TIMESTAMP_DEPTH)
        if not reader.eof():
            raise ProofError("trailing bytes after proof")
        return cls(timestamp)

    @classmethod
    def read(cls, path: str | Path) -> DetachedProof:
        return cls.from_bytes(Path(path).read_bytes())


@dataclass(frozen=True)
class AttestationStatus:
    """One attestation found in a proof."""

    kind: str
    uri: str | None = None
    height: int | None = None
    message_length: int = 0


@dataclass(frozen=True)
class Inspection:
    """Digest plus every attestation in the tree."""

    digest: bytes
    attestations: tuple[AttestationStatus, ...]


def describe_timestamp(timestamp: Timestamp) -> tuple[AttestationStatus, ...]:
    """List attestations in tree order."""

    items: list[AttestationStatus] = []
    for message, attestation in timestamp.iter_attestations():
        if isinstance(attestation, PendingAttestation):
            items.append(
                AttestationStatus("pending", uri=attestation.uri, message_length=len(message))
            )
        elif isinstance(attestation, BitcoinAttestation):
            items.append(
                AttestationStatus(
                    "bitcoin",
                    height=attestation.height,
                    message_length=len(message),
                )
            )
        else:
            items.append(AttestationStatus("unknown", message_length=len(message)))
    return tuple(items)


def inspect_proof(path: str | Path) -> Inspection:
    """Report pending calendars and Bitcoin heights in a proof file."""

    proof = DetachedProof.read(path)
    return Inspection(digest=proof.digest, attestations=describe_timestamp(proof.timestamp))


class BlockHeaderSource(Protocol):
    """Supplied by a later version, or by the caller, to check Bitcoin attestations.

    ``merkle_root`` returns the 32-byte merkle root of the block at ``height``
    in internal byte order (the byte order stored in the header, not the
    reversed order used in block explorers). Return None when the header is
    not available. v0.1 does not implement a source and does not contact the
    network from this path.
    """

    def merkle_root(self, height: int) -> bytes | None:
        """Return the internal-byte-order merkle root, or None."""


@dataclass(frozen=True)
class HeaderCheck:
    """Result of comparing one Bitcoin attestation with a header source."""

    height: int
    status: str


def check_bitcoin_attestations(
    proof: DetachedProof,
    source: BlockHeaderSource,
) -> list[HeaderCheck]:
    """Compare Bitcoin attestations with merkle roots from ``source``.

    Status is ``matched``, ``mismatch``, ``unavailable``, or ``bad_digest``.
    ``bad_digest`` means the committed message is not 32 bytes, so it cannot
    be a block merkle root. This function does not fetch headers and does not
    read the block time. A matched root is evidence that the commitment is
    the merkle root at that height in the source the caller trusts. The block
    time still has to be read from that header by the caller.

    To perform this check today without a header source, install the reference
    client and run ``ots verify -d <hex-root> <proof>.ots``. That command
    needs access to a Bitcoin node. ``ots info`` prints the height without
    checking the header.
    """

    results: list[HeaderCheck] = []
    for message, attestation in proof.timestamp.iter_attestations():
        if not isinstance(attestation, BitcoinAttestation):
            continue
        if len(message) != 32:
            results.append(HeaderCheck(attestation.height, "bad_digest"))
            continue
        root = source.merkle_root(attestation.height)
        if root is None:
            results.append(HeaderCheck(attestation.height, "unavailable"))
        elif root == message:
            results.append(HeaderCheck(attestation.height, "matched"))
        else:
            results.append(HeaderCheck(attestation.height, "mismatch"))
    return results


@dataclass
class StampOutcome:
    """Calendars that accepted a digest, and those that did not."""

    timestamp: Timestamp
    submitted: tuple[str, ...]
    failed: tuple[tuple[str, str], ...]


def _https_base(url: str) -> str:
    base = url.strip().rstrip("/")
    if not base.startswith("https://") or len(base) <= len("https://"):
        raise StampError(f"calendar URL must use https: {url}")
    return base


def _client(client: httpx.Client | None, timeout: float) -> tuple[httpx.Client, bool]:
    if client is not None:
        return client, False
    created = httpx.Client(timeout=httpx.Timeout(timeout), follow_redirects=False)
    return created, True


def _post_digest(client: httpx.Client, base: str, digest: bytes) -> Timestamp:
    try:
        response = client.post(
            base + "/digest",
            content=digest,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/octet-stream",
            },
        )
    except httpx.HTTPError as exc:
        raise StampError(str(exc)) from exc
    if response.status_code != 200:
        raise StampError(f"HTTP {response.status_code}")
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise StampError("response too large")
    try:
        return Timestamp.from_bytes(response.content, digest)
    except ProofError as exc:
        raise StampError(f"calendar response is not a timestamp: {exc}") from exc


def stamp_digest(
    digest: bytes,
    calendars: Sequence[str] | None = None,
    *,
    client: httpx.Client | None = None,
    timeout: float = 20.0,
) -> StampOutcome:
    """Submit a 32-byte digest to each calendar and merge the responses.

    Raises :class:`StampError` when every calendar fails. A partial success
    still returns a proof tree covering the calendars that accepted it.
    """

    if len(digest) != 32:
        raise StampError("digest must be 32 bytes")
    chosen = DEFAULT_CALENDARS if calendars is None else tuple(calendars)
    if not chosen:
        raise StampError("at least one calendar is required")
    bases: list[str] = []
    for url in chosen:
        base = _https_base(url)
        if base not in bases:
            bases.append(base)

    root = Timestamp(digest)
    submitted: list[str] = []
    failed: list[tuple[str, str]] = []
    http, close = _client(client, timeout)
    try:
        for base in bases:
            try:
                root.merge(_post_digest(http, base, digest))
            except StampError as exc:
                failed.append((base, str(exc)))
                continue
            submitted.append(base)
    finally:
        if close:
            http.close()
    if not submitted:
        detail = "; ".join(f"{url}: {reason}" for url, reason in failed)
        raise StampError(f"no calendar accepted the digest: {detail}")
    return StampOutcome(root, tuple(submitted), tuple(failed))


def host_is_allowed(host: str, calendars: Sequence[str] | None = None) -> bool:
    """True for a configured calendar host or a public calendar suffix.

    Configured hosts are matched exactly. A host is also allowed when it
    ends with ``.calendar.opentimestamps.org`` or
    ``.calendar.eternitywall.com``, which is where pool responses place
    the pending attestation.
    """

    normalized = host.lower()
    if normalized in calendar_hosts(calendars):
        return True
    return any(normalized.endswith(suffix) for suffix in _CALENDAR_HOST_SUFFIXES)


def calendar_hosts(calendars: Sequence[str] | None = None) -> frozenset[str]:
    """Exact hostnames of ``calendars``, or of :data:`DEFAULT_CALENDARS`."""

    chosen = DEFAULT_CALENDARS if calendars is None else tuple(calendars)
    hosts: set[str] = set()
    for url in chosen:
        host = urlsplit(_https_base(url)).hostname
        if not host:
            raise StampError(f"calendar URL has no host: {url}")
        hosts.add(host.lower())
    return frozenset(hosts)


def _uri_host(uri: str) -> str | None:
    if not uri.startswith("https://"):
        return None
    host = urlsplit(uri).hostname
    if host is None:
        return None
    return host.lower()


def _fetch_timestamp(client: httpx.Client, uri: str, message: bytes) -> Timestamp | None:
    if not uri.startswith("https://"):
        raise StampError("calendar URI must use https")
    url = uri.rstrip("/") + "/timestamp/" + message.hex()
    try:
        response = client.get(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/vnd.opentimestamps.v1",
            },
        )
    except httpx.HTTPError as exc:
        raise StampError(str(exc)) from exc
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise StampError(f"HTTP {response.status_code}")
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise StampError("response too large")
    try:
        return Timestamp.from_bytes(response.content, message)
    except ProofError as exc:
        raise StampError(f"calendar response is not a timestamp: {exc}") from exc


def _only_this_pending(timestamp: Timestamp, attestation: PendingAttestation) -> bool:
    return (
        not timestamp.edges
        and len(timestamp.attestations) == 1
        and timestamp.attestations[0] == attestation
    )


def _upgrade(
    node: Timestamp,
    client: httpx.Client,
    errors: list[str],
    calendars: Sequence[str] | None,
    depth: int,
) -> bool:
    if depth > 64:
        errors.append("upgrade depth limit reached")
        return False
    changed = False
    for _op, child in list(node.edges):
        changed = _upgrade(child, client, errors, calendars, depth + 1) or changed
    pending = [item for item in node.attestations if isinstance(item, PendingAttestation)]
    for attestation in pending:
        host = _uri_host(attestation.uri)
        if host is None or not host_is_allowed(host, calendars):
            errors.append(f"{attestation.uri}: calendar host is not allowlisted")
            continue
        try:
            fetched = _fetch_timestamp(client, attestation.uri, node.message)
        except StampError as exc:
            errors.append(f"{attestation.uri}: {exc}")
            continue
        if fetched is None or _only_this_pending(fetched, attestation):
            continue
        edge_count = len(node.edges)
        node.merge(fetched)
        changed = True
        for _op, child in node.edges[edge_count:]:
            changed = _upgrade(child, client, errors, calendars, depth + 1) or changed
        if node.edges or any(item != attestation for item in node.attestations):
            node.attestations = [item for item in node.attestations if item != attestation]
    return changed


@dataclass(frozen=True)
class UpgradeResult:
    """Whether an upgrade changed the proof, plus any calendar errors."""

    changed: bool
    errors: tuple[str, ...]
    attestations: tuple[AttestationStatus, ...]


def upgrade_proof(
    path: str | Path,
    *,
    calendars: Sequence[str] | None = None,
    client: httpx.Client | None = None,
    timeout: float = 20.0,
) -> UpgradeResult:
    """Query pending calendars and merge any completed attestations.

    Only ``https`` URIs on the allowlist are fetched. The allowlist is the
    hosts of ``calendars`` (default :data:`DEFAULT_CALENDARS`) plus hosts
    ending in ``.calendar.opentimestamps.org`` or
    ``.calendar.eternitywall.com``. A pending URI on any other host is
    reported and left unchanged.

    The proof file is rewritten only when the tree changes. A calendar that
    still has no Bitcoin attestation is left as a pending entry. Errors from
    individual calendars are returned and do not discard the other branches.
    """

    target = Path(path)
    proof = DetachedProof.read(target)
    errors: list[str] = []
    http, close = _client(client, timeout)
    try:
        changed = _upgrade(proof.timestamp, http, errors, calendars, 0)
    finally:
        if close:
            http.close()
    if changed:
        proof.write(target)
    return UpgradeResult(changed, tuple(errors), describe_timestamp(proof.timestamp))
