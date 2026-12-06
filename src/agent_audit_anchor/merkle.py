"""Merkle tree over record hashes.

Construction, with RFC 6962 domain separation:

* Leaves are the 32-byte record hashes, in ascending ``seq`` order.
* A leaf hash is SHA-256(0x00 || record hash). An internal node is
  SHA-256(0x01 || left || right). The prefixes keep an internal node from
  being substituted for a leaf.
* A level with one node is the root. A one-leaf tree therefore has no
  parent, and the root is SHA-256(0x00 || record hash), not the raw record
  hash.
* A level with an odd number of nodes greater than one promotes the last
  node to the next level unchanged. It is not duplicated and it is not
  paired with itself, so the root of ``[a, b, c]`` differs from the root
  of ``[a, b, c, c]``.
* Parents are a single SHA-256, not double SHA-256.

An inclusion step records the sibling hash at that level and whether the
sibling sits on the right. A promoted node has no sibling at that level,
so the path has no step there. ``steps_match_index`` checks that those
sides, and the number of steps, are the ones a tree of ``leaf_count``
produces for ``leaf_index``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class InclusionStep:
    """One sibling on the path from a leaf to the root."""

    sibling: bytes
    sibling_on_right: bool


def _leaf_hash(record_hash: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + record_hash).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _build(
    leaves: Sequence[bytes],
    index: int | None,
) -> tuple[bytes, tuple[InclusionStep, ...]]:
    if not leaves:
        raise ValueError("merkle tree needs at least one leaf")
    level: list[bytes] = []
    for leaf in leaves:
        if not isinstance(leaf, bytes) or len(leaf) != 32:
            raise ValueError("merkle leaf must be 32 bytes")
        level.append(_leaf_hash(leaf))
    if index is not None and (index < 0 or index >= len(leaves)):
        raise ValueError("leaf index out of range")

    cursor = index
    steps: list[InclusionStep] = []
    while len(level) > 1:
        if cursor is not None:
            if cursor % 2 == 1:
                steps.append(InclusionStep(sibling=level[cursor - 1], sibling_on_right=False))
            elif cursor + 1 < len(level):
                steps.append(InclusionStep(sibling=level[cursor + 1], sibling_on_right=True))
            cursor //= 2
        nxt: list[bytes] = []
        pair = 0
        while pair < len(level):
            if pair + 1 == len(level):
                nxt.append(level[pair])
                break
            nxt.append(_node_hash(level[pair], level[pair + 1]))
            pair += 2
        level = nxt
    return level[0], tuple(steps)


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Return the 32-byte Merkle root of ``leaves``."""

    root, _steps = _build(leaves, None)
    return root


def merkle_proof(
    leaves: Sequence[bytes],
    index: int,
) -> tuple[bytes, tuple[InclusionStep, ...]]:
    """Return the root and the inclusion steps for ``leaves[index]``."""

    return _build(leaves, index)


def steps_match_index(
    leaf_count: int,
    leaf_index: int,
    steps: Sequence[InclusionStep],
) -> bool:
    """True when ``steps`` has the sides a tree of this size assigns to ``leaf_index``."""

    if type(leaf_count) is not int or type(leaf_index) is not int:
        return False
    if leaf_count < 1 or leaf_index < 0 or leaf_index >= leaf_count:
        return False
    width = leaf_count
    cursor = leaf_index
    expected: list[bool] = []
    while width > 1:
        if cursor % 2 == 1:
            expected.append(False)
        elif cursor + 1 < width:
            expected.append(True)
        cursor //= 2
        width = (width + 1) // 2
    if len(expected) != len(steps):
        return False
    for on_right, step in zip(expected, steps, strict=True):
        if step.sibling_on_right != on_right or len(step.sibling) != 32:
            return False
    return True


def verify_inclusion(
    leaf: bytes,
    root: bytes,
    steps: Sequence[InclusionStep],
) -> bool:
    """Check that the record hash ``leaf`` reaches ``root`` through ``steps``.

    The record hash is prefixed with 0x00 before the first step. Each step
    hashes with the 0x01 internal-node prefix. Returns False for a bad length
    or a path that does not match. It does not raise for a failed check.
    """

    if len(leaf) != 32 or len(root) != 32:
        return False
    current = _leaf_hash(leaf)
    for step in steps:
        if len(step.sibling) != 32:
            return False
        if step.sibling_on_right:
            current = _node_hash(current, step.sibling)
        else:
            current = _node_hash(step.sibling, current)
    return current == root
