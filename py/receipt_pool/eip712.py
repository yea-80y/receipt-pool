"""EIP-712 digests of the signed types the first claim and the poster's batch add (Paid and Post), and the door's
Refuse.

Domain {name "Receipt Pool", version "1", chainId, verifyingContract = the stream}, the one domain of every type.
"""

from .keccak import keccak256
from .reader import H, addr_word, domain_separator, u256

PAID_TYPEHASH = keccak256(b"Paid(bytes32 eventKey,uint32 slot,bytes32 tag,uint8 flags,address owner,bytes32 ref)")
POST_TYPEHASH = keccak256(b"Post(bytes32 root,uint48 deadline,uint48 seq)")
REFUSE_TYPEHASH = keccak256(b"Refuse(bytes32 eventKey,uint32 slot,uint32 epoch)")


def _typed_digest(chain_id: int, pool: bytes, struct_hash: bytes) -> bytes:
    return keccak256(b"\x19\x01" + domain_separator(chain_id, pool) + struct_hash)


def paid_struct_hash(event_key: bytes, slot: int, tag: bytes, flags: int, owner: bytes, ref: bytes) -> bytes:
    if not 0 <= slot < 2**32 or not 0 <= flags < 256:
        raise ValueError("slot is a uint32 and flags a uint8")
    return H(PAID_TYPEHASH, event_key, u256(slot), tag, u256(flags), addr_word(owner), ref)


def paid_digest(chain_id: int, pool: bytes, event_key: bytes, slot: int, tag: bytes, flags: int, owner: bytes,
                ref: bytes) -> bytes:
    return _typed_digest(chain_id, pool, paid_struct_hash(event_key, slot, tag, flags, owner, ref))


def post_struct_hash(root: bytes, deadline: int, seq: int) -> bytes:
    if not 0 <= deadline < 2**48 or not 0 <= seq < 2**48:
        raise ValueError("deadline and seq are uint48")
    return H(POST_TYPEHASH, root, u256(deadline), u256(seq))


def post_digest(chain_id: int, pool: bytes, root: bytes, deadline: int, seq: int) -> bytes:
    return _typed_digest(chain_id, pool, post_struct_hash(root, deadline, seq))


def refuse_struct_hash(event_key: bytes, slot: int, epoch: int) -> bytes:
    if len(event_key) != 32:
        raise ValueError("eventKey is 32 bytes")
    if not 0 <= slot < 2**32 or not 0 <= epoch < 2**32:
        raise ValueError("slot and epoch are uint32")
    return H(REFUSE_TYPEHASH, event_key, u256(slot), u256(epoch))


def refuse_digest(chain_id: int, pool: bytes, event_key: bytes, slot: int, epoch: int) -> bytes:
    return _typed_digest(chain_id, pool, refuse_struct_hash(event_key, slot, epoch))
