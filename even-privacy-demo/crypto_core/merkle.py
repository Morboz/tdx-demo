from __future__ import annotations

import base64
import hashlib
from typing import List, Tuple


def hash_leaf(leaf_bytes: bytes) -> bytes:
    """RFC 6962 Section 2.1: MTH({d(0)}) = SHA-256(0x00 || d(0))."""
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 Section 2.1: MTH(D[n]) = SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_tree_hash(leaf_hashes: List[bytes]) -> bytes:
    """Compute RFC 6962 Merkle Tree Head (MTH) over a list of leaf hashes."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return hash_children(
        merkle_tree_hash(leaf_hashes[:k]),
        merkle_tree_hash(leaf_hashes[k:]),
    )


def generate_inclusion_proof(leaf_hashes: List[bytes], index: int) -> List[bytes]:
    """Generate RFC 6962 Merkle audit path (inclusion proof) for leaf at `index`."""
    n = len(leaf_hashes)
    if index < 0 or index >= n:
        raise ValueError(f"index {index} out of bounds for tree size {n}")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        path = generate_inclusion_proof(leaf_hashes[:k], index)
        path.append(merkle_tree_hash(leaf_hashes[k:]))
        return path
    else:
        path = generate_inclusion_proof(leaf_hashes[k:], index - k)
        path.append(merkle_tree_hash(leaf_hashes[:k]))
        return path


def verify_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    inclusion_hashes_b64: List[str],
    expected_root_b64: str,
) -> bool:
    """
    Offline RFC 6962 Section 2.1.3.2 inclusion proof verification.
    Recomputes the Merkle root from leaf_bytes + sibling hashes and compares against expected_root_b64.
    """
    if log_index < 0 or log_index >= tree_size:
        return False

    proof = [base64.b64decode(h) for h in inclusion_hashes_b64]
    expected_root = base64.b64decode(expected_root_b64)

    fn = log_index
    sn = tree_size - 1
    r = hash_leaf(leaf_bytes)

    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


class RekorMerkleTree:
    """In-memory RFC 6962 append-only Merkle Tree backing the simulated Rekor log."""

    def __init__(self, initial_entries: List[bytes] | None = None):
        self._leaf_hashes: List[bytes] = []
        if initial_entries:
            for entry in initial_entries:
                self.append(entry)

    def append(self, leaf_bytes: bytes) -> Tuple[int, int, bytes, List[bytes]]:
        """Append leaf and return (log_index, tree_size, root_hash, inclusion_proof)."""
        idx = len(self._leaf_hashes)
        self._leaf_hashes.append(hash_leaf(leaf_bytes))
        root = merkle_tree_hash(self._leaf_hashes)
        proof = generate_inclusion_proof(self._leaf_hashes, idx)
        return idx, len(self._leaf_hashes), root, proof

    @property
    def size(self) -> int:
        return len(self._leaf_hashes)

    def root_hash(self) -> bytes:
        return merkle_tree_hash(self._leaf_hashes)

    def inclusion_proof(self, index: int) -> List[bytes]:
        return generate_inclusion_proof(self._leaf_hashes, index)
