"""The hidden first claim, from the format text: found only by a holder of the event's claim key.

entry (160) = tag (32) || mac (6) || ct (122)
  S   = X25519(claimSecret, reveal(tag)); an all-zero S is not a claim
  K   = H(DOM_hc-key, chainId, pool, eventKey, S, tag)
  pt  = slot (4, big-endian) || kind (1) = 1 || flags (1) || owner (20) || ref (32) || sig (64)
  ct  = pt XOR the first 122 bytes of H(DOM_hc-ks, K, 0) || ... || H(DOM_hc-ks, K, 3)
  mac = first 6 bytes of H(DOM_hc-mac, K, keccak256(ct))
  b   = H(DOM_hc-secret, chainId, pool, eventKey, S, tag, slot), the ticket's secret from then on
The mac only filters a search: whether a claim counts rests on its Paid signature and on the reader's rule.
"""

from dataclasses import dataclass

from .eip712 import paid_digest
from .elligator import reveal_public
from .keccak import keccak256
from .reader import KIND_CLAIM, H, addr_word, dom, u256
from .secp256k1 import recover_compact
from .x25519 import public_key, shared_secret

DOM_CLAIM_KEY = dom("claim-key")
DOM_HC_KEY = dom("hc-key")
DOM_HC_KS = dom("hc-ks")
DOM_HC_MAC = dom("hc-mac")
DOM_HC_SECRET = dom("hc-secret")

TAG_SIZE = 32
MAC_SIZE = 6
PT_SIZE = 122
ENTRY_SIZE = TAG_SIZE + MAC_SIZE + PT_SIZE


def claim_key_of(event_key: bytes, k_e: bytes):
    """(secret, public) of the event's claim key, from the organiser's event secret k_E."""
    secret = H(DOM_CLAIM_KEY, event_key, k_e)
    return secret, public_key(secret)


def hc_key(chain_id: int, pool: bytes, event_key: bytes, s: bytes, tag: bytes) -> bytes:
    return H(DOM_HC_KEY, u256(chain_id), addr_word(pool), event_key, s, tag)


def hc_keystream(k: bytes) -> bytes:
    return b"".join(H(DOM_HC_KS, k, u256(j)) for j in range(4))[:PT_SIZE]


def hc_mac(k: bytes, ct: bytes) -> bytes:
    return H(DOM_HC_MAC, k, keccak256(ct))[:MAC_SIZE]


def ticket_secret(chain_id: int, pool: bytes, event_key: bytes, s: bytes, tag: bytes, slot: int) -> bytes:
    return H(DOM_HC_SECRET, u256(chain_id), addr_word(pool), event_key, s, tag, u256(slot))


@dataclass
class FoundClaim:
    slot: int
    flags: int
    owner: bytes
    ref: bytes
    tag: bytes
    signer: object  # 20 bytes, or None when the Paid signature is not valid
    ticket_secret: bytes


def try_open_claim(chain_id: int, pool: bytes, event_key: bytes, claim_secret: bytes, entry: bytes):
    """The claim in one entry, or None when it is not a claim of this event under this claim key."""
    if len(entry) != ENTRY_SIZE:
        raise ValueError("an entry is 160 bytes")
    tag = entry[:TAG_SIZE]
    s = shared_secret(claim_secret, reveal_public(tag))
    if s is None:
        return None
    k = hc_key(chain_id, pool, event_key, s, tag)
    ct = entry[TAG_SIZE + MAC_SIZE:]
    if hc_mac(k, ct) != entry[TAG_SIZE:TAG_SIZE + MAC_SIZE]:
        return None
    pt = bytes(a ^ b for a, b in zip(ct, hc_keystream(k)))
    if pt[4] != KIND_CLAIM:
        return None
    slot = int.from_bytes(pt[0:4], "big")
    flags, owner, ref, sig = pt[5], pt[6:26], pt[26:58], pt[58:122]
    signer = recover_compact(paid_digest(chain_id, pool, event_key, slot, tag, flags, owner, ref), sig)
    return FoundClaim(slot, flags, owner, ref, tag, signer, ticket_secret(chain_id, pool, event_key, s, tag, slot))
