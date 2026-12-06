"""Merkle root and inclusion proofs, including an odd leaf and 1,000 leaves."""

from __future__ import annotations

import hashlib

import pytest

from agent_audit_anchor.log import InclusionProof
from agent_audit_anchor.merkle import InclusionStep, merkle_proof, merkle_root, verify_inclusion

# Fixed roots for record hashes 0x11.., 0x22.., 0x33.. and for
# SHA-256(uint32be(i)) for i in 0..999. Leaf = SHA-256(0x00 || record hash),
# node = SHA-256(0x01 || left || right). A lone odd node is promoted.
_ROOT_1 = "4635e1fa62a599a7880a8d14a56f720a1d40f6e5448ab5a5e39bedc8bd87fa8e"
_ROOT_2 = "cc15b132263fd4fd2748c0e7cb9e1c4ad0afe70fcf9382ee644c4da8af0286a5"
_ROOT_3 = "9bee4401962e94b921336a7910a5a9718836ffcbc545dde0a3f34d858beb5752"
_ROOT_1000 = "3cfb26f4fa8d860fa8b1c9340cb2b8f4dfeb9278d6e99a68140b7ed38a0ac72b"


def _leaf(prefix: int) -> bytes:
    return bytes.fromhex(f"{prefix:02x}" * 32)


def _reference(leaves: list[bytes]) -> bytes:
    level = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    while len(level) > 1:
        nxt: list[bytes] = []
        index = 0
        while index < len(level):
            if index + 1 == len(level):
                nxt.append(level[index])
                break
            nxt.append(hashlib.sha256(b"\x01" + level[index] + level[index + 1]).digest())
            index += 2
        level = nxt
    return level[0]


def test_fixed_roots_for_one_two_three_and_one_thousand() -> None:
    one = [_leaf(0x11)]
    two = [_leaf(0x11), _leaf(0x22)]
    three = [*two, _leaf(0x33)]
    thousand = [hashlib.sha256(index.to_bytes(4, "big")).digest() for index in range(1000)]
    assert merkle_root(one).hex() == _ROOT_1
    assert merkle_root(two).hex() == _ROOT_2
    assert merkle_root(three).hex() == _ROOT_3
    assert merkle_root(thousand).hex() == _ROOT_1000
    assert _reference(thousand).hex() == _ROOT_1000


def test_one_and_two_leaves() -> None:
    left = _leaf(0x11)
    right = _leaf(0x22)
    root, steps = merkle_proof([left], 0)
    assert root.hex() == _ROOT_1 and steps == ()
    assert verify_inclusion(left, root, steps)
    proved, path = merkle_proof([left, right], 1)
    assert proved.hex() == _ROOT_2
    assert path[0].sibling == hashlib.sha256(b"\x00" + left).digest()
    assert not path[0].sibling_on_right
    assert verify_inclusion(right, proved, path)


def test_three_leaves_promote_the_last() -> None:
    first, second, third = _leaf(0x11), _leaf(0x22), _leaf(0x33)
    left = hashlib.sha256(b"\x00" + first).digest()
    mid = hashlib.sha256(b"\x00" + second).digest()
    last = hashlib.sha256(b"\x00" + third).digest()
    parent = hashlib.sha256(b"\x01" + left + mid).digest()
    root = hashlib.sha256(b"\x01" + parent + last).digest()
    assert merkle_root([first, second, third]) == root
    assert root.hex() == _ROOT_3
    assert merkle_root([first, second, third]) != merkle_root([first, second, third, third])
    proved, steps = merkle_proof([first, second, third], 2)
    assert proved == root
    assert len(steps) == 1
    assert steps[0].sibling == parent and not steps[0].sibling_on_right
    assert verify_inclusion(third, root, steps)
    assert not verify_inclusion(second, root, steps)
    assert not verify_inclusion(third, root, ())
    proof = InclusionProof(
        seq=3,
        batch_id="batch-0001",
        leaf_index=2,
        leaf_count=3,
        leaf_hash=third.hex(),
        root=root.hex(),
        steps=steps,
    )
    assert proof.verify()


def test_one_thousand_leaves_round_trip_inclusion() -> None:
    leaves = [hashlib.sha256(index.to_bytes(4, "big")).digest() for index in range(1000)]
    root = merkle_root(leaves)
    for index in (0, 1, 500, 999):
        proved, steps = merkle_proof(leaves, index)
        assert proved == root
        assert verify_inclusion(leaves[index], root, steps)
    flipped = bytearray(leaves[999])
    flipped[0] ^= 0x01
    _root, steps = merkle_proof(leaves, 999)
    assert not verify_inclusion(bytes(flipped), root, steps)


def test_internal_node_is_not_accepted_as_a_leaf() -> None:
    leaves = [bytes([index]) * 32 for index in (1, 2, 3, 4)]
    hashed = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    left = hashlib.sha256(b"\x01" + hashed[0] + hashed[1]).digest()
    right = hashlib.sha256(b"\x01" + hashed[2] + hashed[3]).digest()
    root = hashlib.sha256(b"\x01" + left + right).digest()
    assert merkle_root(leaves) == root
    shortened = (InclusionStep(sibling=right, sibling_on_right=True),)
    assert not verify_inclusion(left, root, shortened)
    full = merkle_proof(leaves, 0)[1]
    assert verify_inclusion(leaves[0], root, full)


def test_wrong_leaf_index_fails() -> None:
    leaves = [_leaf(0x11), _leaf(0x22)]
    root, steps = merkle_proof(leaves, 0)
    proof = InclusionProof(
        seq=1,
        batch_id="batch-0001",
        leaf_index=0,
        leaf_count=2,
        leaf_hash=leaves[0].hex(),
        root=root.hex(),
        steps=steps,
    )
    assert proof.verify()
    moved = InclusionProof(
        seq=1,
        batch_id="batch-0001",
        leaf_index=1,
        leaf_count=2,
        leaf_hash=leaves[0].hex(),
        root=root.hex(),
        steps=steps,
    )
    assert not moved.verify()
    wrong_count = InclusionProof(
        seq=1,
        batch_id="batch-0001",
        leaf_index=0,
        leaf_count=4,
        leaf_hash=leaves[0].hex(),
        root=root.hex(),
        steps=steps,
    )
    assert not wrong_count.verify()


def test_rejects_bad_inputs() -> None:
    with pytest.raises(ValueError):
        merkle_root([])
    with pytest.raises(ValueError):
        merkle_root([b"short"])
    leaf = bytes(32)
    with pytest.raises(ValueError):
        merkle_proof([leaf], 1)
    assert not verify_inclusion(b"short", leaf, ())
