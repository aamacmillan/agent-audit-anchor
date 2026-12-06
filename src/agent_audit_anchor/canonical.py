"""Canonical record encoding and content digests.

The hash of a record is SHA-256 over the UTF-8 bytes of a canonical JSON
object. The object is the record with the ``hash`` field removed. Every other
field that is present is included, so an extra key is covered by the hash.

Canonical JSON, produced by :func:`canonical_dumps`:

* Encode with ``json.dumps(value, sort_keys=True, separators=(",", ":"),
  ensure_ascii=False, allow_nan=False)``.
* Object keys are sorted at every level by Unicode code point.
* There is no whitespace between tokens. The separator between items is a
  comma, and the separator between a key and a value is a colon.
* Strings use ordinary JSON escaping. Quotation mark, reverse solidus, and
  the control characters U+0000 through U+001F are escaped with the standard
  short forms. Every other character is written as UTF-8 rather than as a
  four-digit u-escape. Solidus is not escaped.
* Integers have no decimal point and no exponent. Booleans are ``true`` and
  ``false``. Null is ``null``.
* Floating-point numbers are rejected in stored metadata. ``allow_nan`` is
  false, so non-finite numbers cannot be encoded.
* The digest is SHA-256 of those UTF-8 bytes, written as 64 lowercase hex
  characters.

``prev_hash`` of the first record is 64 zero characters. Later records set
``prev_hash`` to the previous record's ``hash``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def canonical_dumps(value: object) -> str:
    """Return the canonical JSON text for ``value``."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def record_hash(record: Mapping[str, Any]) -> str:
    """Hash a record object, ignoring a top-level ``hash`` field."""

    body = {key: item for key, item in record.items() if key != "hash"}
    return hashlib.sha256(canonical_dumps(body).encode("utf-8")).hexdigest()


def digest_bytes(data: bytes) -> str:
    """SHA-256 hex digest of raw bytes."""

    return hashlib.sha256(data).hexdigest()


def digest_text(text: str) -> str:
    """SHA-256 hex digest of a Unicode string encoded as UTF-8."""

    return digest_bytes(text.encode("utf-8"))


def digest_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """SHA-256 hex digest of a file, read in chunks.

    The file contents are not returned. Use this for prompts, documents, or
    other values that should not be copied into the audit log.
    """

    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def normalize_digest(value: str) -> str:
    """Return a lowercase SHA-256 hex digest, or raise ``ValueError``."""

    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError("digest must be 64 hex characters")
    return value.lower()


def is_hex64(value: object) -> bool:
    """True when ``value`` is a 64-character hex string."""

    return isinstance(value, str) and _HEX64.fullmatch(value) is not None
