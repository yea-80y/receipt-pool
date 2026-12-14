"""Batch layout and proofs, from the format text: 25 bodies then 25 tags in one 4,000-byte chunk payload.

A chunk is 128 segments of 32 bytes. Body of place i = segments 4i .. 4i + 3; tag of place i = segment 100 + i;
segments 125-127 are the zero padding past the 4,000 bytes. The BMT hashes segments pairwise with keccak256 up to
one root; the chunk address is keccak256(span (8 bytes, little-endian) || that root).
"""

from .keccak import keccak256

PLACES = 25
SEG = 32
SEGMENTS = 128
DEPTH = 7
PAYLOAD = 4000
TAG_SEGMENT0 = 100
BODY_SEGMENTS = 4


def _segments(payload: bytes):
    data = payload + bytes(SEGMENTS * SEG - len(payload))
    return [data[k * SEG:(k + 1) * SEG] for k in range(SEGMENTS)]


def _tree(payload: bytes):
    """tree[(level, index)] for every node: level 0 = the segments, level 7 = the root."""
    tree = {(0, k): s for k, s in enumerate(_segments(payload))}
    for level in range(1, DEPTH + 1):
        for k in range(SEGMENTS >> level):
            tree[(level, k)] = keccak256(tree[(level - 1, 2 * k)] + tree[(level - 1, 2 * k + 1)])
    return tree


def _address(bmt_root: bytes) -> bytes:
    return keccak256(PAYLOAD.to_bytes(8, "little") + bmt_root)


def build_batch(entries):
    """entries: 25 entries of 160 bytes (tag || body). Raises on anything else."""
    if len(entries) != PLACES or any(len(e) != 160 for e in entries):
        raise ValueError("a batch is 25 entries of 160 bytes")
    bodies = b"".join(e[32:] for e in entries)
    tags = b"".join(e[:32] for e in entries)
    return bodies + tags


def tag_at(payload: bytes, i: int) -> bytes:
    s = (TAG_SEGMENT0 + i) * SEG
    return payload[s:s + SEG]


def entry_at(payload: bytes, i: int) -> bytes:
    """tag_i || body_i."""
    if len(payload) != PAYLOAD or not 0 <= i < PLACES:
        raise ValueError("not a batch payload or not a place")
    b = BODY_SEGMENTS * i * SEG
    return tag_at(payload, i) + payload[b:b + BODY_SEGMENTS * SEG]


def entry_segments(i: int):
    """The segment of each 32-byte piece of entry i, in entry byte order: the tag, then the four body segments."""
    return [TAG_SEGMENT0 + i] + [BODY_SEGMENTS * i + k for k in range(BODY_SEGMENTS)]


def segment_path(payload: bytes, segment: int):
    tree = _tree(payload)
    return [tree[(level, (segment >> level) ^ 1)] for level in range(DEPTH)]


def _is32(x) -> bool:
    return isinstance(x, (bytes, bytearray)) and len(x) == SEG


def verify_segment(root: bytes, span: int, segment: int, value: bytes, path) -> bool:
    if not _is32(root) or not _is32(value) or not isinstance(path, list) or len(path) != DEPTH:
        return False
    if not isinstance(segment, int) or not 0 <= segment < SEGMENTS or not isinstance(span, int) or span < 0:
        return False
    h = value
    for level, sibling in enumerate(path):
        if not _is32(sibling):
            return False
        h = keccak256(sibling + h) if (segment >> level) & 1 else keccak256(h + sibling)
    return keccak256(span.to_bytes(8, "little") + h) == root


def entry_proof(payload: bytes, i: int):
    return [segment_path(payload, s) for s in entry_segments(i)]


def verify_entry_proof(root: bytes, i, entry, paths) -> bool:
    if not isinstance(i, int) or not 0 <= i < PLACES:
        return False
    if not isinstance(entry, (bytes, bytearray)) or len(entry) != 160:
        return False
    if not isinstance(paths, list) or len(paths) != 5:
        return False
    pieces = [entry[k * SEG:(k + 1) * SEG] for k in range(5)]
    return all(verify_segment(root, PAYLOAD, s, piece, path)
               for s, piece, path in zip(entry_segments(i), pieces, paths))


# The three nodes a tags proof carries, as (level, index): a node at level j covers 2^j segments.
TAGS_PROOF_NODES = [(2, 24), (5, 2), (6, 0)]  # segments 96-99, 64-95, 0-63


def tags_proof(payload: bytes):
    tree = _tree(payload)
    return [tree[n] for n in TAGS_PROOF_NODES]


def verify_tags_proof(root, tags, proof) -> bool:
    """Rebuilds the BMT root from the 25 tags, the three zero padding segments and the three given nodes."""
    if not _is32(root) or not isinstance(tags, list) or not isinstance(proof, list):
        return False
    if len(tags) != PLACES or len(proof) != len(TAGS_PROOF_NODES):
        return False
    if not all(_is32(t) for t in tags) or not all(_is32(p) for p in proof):
        return False
    given = dict(zip(TAGS_PROOF_NODES, proof))

    def node(level, k):
        if (level, k) in given:
            return given[(level, k)]
        if level == 0:
            # Only the tag corner can be reached: every other subtree is covered by a given node.
            return tags[k - TAG_SEGMENT0] if k < TAG_SEGMENT0 + PLACES else bytes(SEG)
        return keccak256(node(level - 1, 2 * k) + node(level - 1, 2 * k + 1))

    return _address(node(DEPTH, 0)) == root
