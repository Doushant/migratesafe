"""Merkle tree over record hashes.

Domain separation as in RFC 6962 (Certificate Transparency):
    leaf node     = SHA-256(0x00 || record_hash)
    interior node = SHA-256(0x01 || left || right)
so a leaf can never be passed off as an interior node (second-preimage attack).
An odd node at the end of a level is promoted unchanged to the next level.

Leaves must be supplied in a fixed order (MigrateSafe sorts by record key), so
the source and the target build the identical tree from identical data.
"""
import hashlib

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def _leaf(h):
    return hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _levels(leaf_hashes):
    level = [_leaf(h) for h in leaf_hashes]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_node(level[i], level[i + 1]))
        if len(level) % 2:
            nxt.append(level[-1])          # promote the odd node
        level = nxt
        levels.append(level)
    return levels


def merkle_root(leaf_hashes):
    """Hex root of a list of hex record hashes (in the order given)."""
    if not leaf_hashes:
        return EMPTY_ROOT
    return _levels(leaf_hashes)[-1][0].hex()


def merkle_proof(leaf_hashes, index):
    """Audit path for leaf `index`: list of (side, sibling_hex), side 'L' or 'R'."""
    levels = _levels(leaf_hashes)
    proof = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            side = "L" if sibling < index else "R"
            proof.append((side, level[sibling].hex()))
        # else: this node was promoted; nothing to add at this level
        index //= 2
    return proof


def verify_proof(record_hash_hex, proof, root_hex):
    """True if the record hash is included in the tree with this root."""
    node = _leaf(record_hash_hex)
    for side, sibling_hex in proof:
        sibling = bytes.fromhex(sibling_hex)
        node = _node(sibling, node) if side == "L" else _node(node, sibling)
    return node.hex() == root_hex
