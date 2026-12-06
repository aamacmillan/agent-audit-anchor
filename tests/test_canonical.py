"""Fixed vectors for canonical JSON and content digests."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from agent_audit_anchor.canonical import (
    GENESIS_PREV_HASH,
    canonical_dumps,
    digest_bytes,
    digest_file,
    digest_text,
    is_hex64,
    normalize_digest,
    record_hash,
)

_RECORD = {
    "action": "search",
    "actor": "agent-a",
    "input_digest": "ab" * 32,
    "metadata": {"k": "v", "n": 1},
    "output_digest": "cd" * 32,
    "prev_hash": "00" * 32,
    "seq": 1,
    "ts": "2026-01-15T00:00:00.000000Z",
}
_RECORD_JSON = (
    '{"action":"search","actor":"agent-a","input_digest":"'
    + ("ab" * 32)
    + '","metadata":{"k":"v","n":1},"output_digest":"'
    + ("cd" * 32)
    + '","prev_hash":"'
    + ("00" * 32)
    + '","seq":1,"ts":"2026-01-15T00:00:00.000000Z"}'
)
_RECORD_HASH = "3ef72edf24e57917d32d66a75e66e05a9c2a797eb5ba24abfbce5999c44093df"


def test_canonical_record_vector() -> None:
    assert canonical_dumps(_RECORD) == _RECORD_JSON
    assert hashlib.sha256(_RECORD_JSON.encode("utf-8")).hexdigest() == _RECORD_HASH
    assert record_hash(_RECORD) == _RECORD_HASH
    with_hash = dict(_RECORD)
    with_hash["hash"] = "ff" * 32
    assert record_hash(with_hash) == _RECORD_HASH


def test_key_order_does_not_change_the_digest() -> None:
    reversed_keys = {key: _RECORD[key] for key in reversed(list(_RECORD))}
    assert record_hash(reversed_keys) == _RECORD_HASH


def test_unicode_and_control_characters() -> None:
    encoded = canonical_dumps({"actor": "agent-é", "note": "line\n"})
    assert encoded == '{"actor":"agent-é","note":"line\\n"}'
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    assert digest == "89f2e3fe7b0e927514c840f13e18cbb943499f8964b861cb459ee0f4a7d7efb9"
    assert "\\u00e9" not in encoded


def test_nested_metadata_keys_are_sorted() -> None:
    assert canonical_dumps({"metadata": {"b": 1, "a": {"d": True, "c": None}}}) == (
        '{"metadata":{"a":{"c":null,"d":true},"b":1}}'
    )


def test_digest_helpers_and_file_chunks(tmp_path: Path) -> None:
    assert digest_text("abc") == hashlib.sha256(b"abc").hexdigest()
    assert digest_bytes(b"abc") == digest_text("abc")
    target = tmp_path / "blob.bin"
    payload = b"xyz" * 1000
    target.write_bytes(payload)
    assert digest_file(target, chunk_size=3) == hashlib.sha256(payload).hexdigest()
    with pytest.raises(ValueError):
        digest_file(target, chunk_size=0)


def test_normalize_digest() -> None:
    assert normalize_digest("AB" * 32) == "ab" * 32
    assert is_hex64("ab" * 32)
    assert not is_hex64("ab" * 31)
    assert not is_hex64(None)
    with pytest.raises(ValueError):
        normalize_digest("zz" * 32)
    assert GENESIS_PREV_HASH == "0" * 64


def test_non_finite_float_is_rejected() -> None:
    with pytest.raises(ValueError):
        canonical_dumps({"n": float("nan")})
    with pytest.raises(TypeError):
        canonical_dumps({"n": object()})
