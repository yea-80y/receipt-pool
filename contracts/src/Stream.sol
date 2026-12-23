// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/// @title Receipt Pool stream
/// @notice An append-only list of 4,000-byte batches. No admin, no fee, no cap, no branching on content: the
/// payload stays in the posting transaction's input, and the stream keeps each batch's record, a running
/// fingerprint `acc` over every record's fields in order, and for each poster the list of its own batches with a running
/// fingerprint of its own, so a reader can ask for the batches of the posters it reads and nothing else.
///
/// A batch names the last second it may land (`deadline`). Its poster is the key that sent it (`post`) or the key
/// that signed it (`postFor`, sent and paid for by anyone); a signed batch lands once, in the order its poster
/// signed, because it names the number of batches that poster has so far.
contract Stream {
    uint256 private constant PAYLOAD_SIZE = 4000;
    /// @dev post: 4 (selector) + 32 (offset) + 32 (deadline) + 32 (length) + 4,000 (payload).
    uint256 private constant POST_HEAD_WORDS = 2;
    /// @dev postFor: 4 (selector) + 32 (offset) + 32 (poster) + 32 (deadline) + 32 (seq) + 32 (r) + 32 (vs)
    /// + 32 (length) + 4,000.
    uint256 private constant POST_FOR_HEAD_WORDS = 6;
    /// @dev The Swarm span of a 4,000-byte chunk: uint64 4,000, little-endian, in the top 8 bytes of a word.
    uint256 private constant SPAN_WORD = 0xa00f000000000000 << 192;

    /// @dev The entries' EIP-712 domain: {name "Receipt Pool", version "1", chainId, verifyingContract = this stream}.
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("Receipt Pool");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 private constant POST_TYPEHASH = keccak256("Post(bytes32 root,uint48 deadline,uint48 seq)");
    /// @dev Half the secp256k1 group order: a signature's s must not be above it.
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    /// @dev The low 48 bits of a poster's word are its count; the high 208 bits its fingerprint.
    uint256 private constant COUNT_MASK = (1 << 48) - 1;

    event Posted(uint256 indexed index, address indexed poster, bytes32 root, bytes32 acc);

    error NotPlainKey();
    error BadPayload();
    error Expired();
    error BadSignature();
    error BadSeq();
    error OutOfRange();

    uint256 private _count;
    bytes32 private _acc;
    /// @dev Batch k: _records[2k] = root, _records[2k + 1] = poster (20) || time (uint48) || blockNumber (uint48),
    /// so the two words are the batch's 64-byte record as they stand.
    mapping(uint256 => bytes32) private _records;
    /// @dev A poster's word: its fingerprint (26 bytes) || the number of its batches (uint48).
    mapping(address => uint256) private _posters;
    /// @dev _own[poster][j] = the stream indexes of that poster's batches 5j .. 5j + 4, 48 bits each, the first in
    /// the lowest bits: four posts in five update a word instead of taking a new one.
    mapping(address => mapping(uint256 => uint256)) private _own;

    /// @notice Posts one batch as the sender. Only a top-level call from an address with no code on this chain: no
    /// contract here, no key delegated here. On a chain that takes transactions as deposits from another chain the
    /// sender may still be a contract there (under its aliased address), or code this key delegated to there: a poster
    /// key signs no EIP-7702 authorisation on any chain. Refused after `deadline` (a block timestamp).
    function post(bytes calldata, uint48 deadline) external {
        _plainKeyOnly();
        _shaped(POST_HEAD_WORDS);
        if (block.timestamp > deadline) revert Expired();
        _append(msg.sender, _posters[msg.sender], _root(POST_HEAD_WORDS));
    }

    /// @notice Posts one batch for `poster`, the key that signed `Post(root, deadline, seq)`: anyone sends it and
    /// pays. The same rule for the sender as `post`; `poster` itself is checked by its signature only, not for code. `seq` is the number of batches the poster has in the stream so
    /// far, so a signature works once, and of two signed batches with one number only the first to land counts. A
    /// batch the poster sends itself (`post` names no number) takes the next number whenever it lands: it stops a
    /// signed batch only when it lands before it. `seq` fixes a batch's number, not which batch came before it: a poster
    /// that needs both keeps one signed batch unlanded at a time. `r`, `vs`: the compact signature (EIP-2098), s in the lower half.
    /// A signature that is not `poster`'s is refused, so a call that succeeds always landed under the key asked.
    function postFor(bytes calldata, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs) external {
        _plainKeyOnly();
        _shaped(POST_FOR_HEAD_WORDS);
        if (block.timestamp > deadline) revert Expired();
        bytes32 root = _root(POST_FOR_HEAD_WORDS);
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, keccak256(abi.encode(POST_TYPEHASH, root, deadline, seq))));
        uint256 s = uint256(vs) & (type(uint256).max >> 1);
        if (s > HALF_N) revert BadSignature();
        address signer = ecrecover(digest, uint8(27 + (uint256(vs) >> 255)), r, bytes32(s));
        // A failed recovery reads as address 0, which must never pass by being the key asked for.
        if (signer == address(0) || signer != poster) revert BadSignature();
        uint256 own = _posters[poster];
        if (seq != (own & COUNT_MASK)) revert BadSeq();
        _append(poster, own, root);
    }

    function _plainKeyOnly() private view {
        if (msg.sender != tx.origin || msg.sender.code.length != 0) revert NotPlainKey();
    }

    /// @dev The input is exactly the canonical encoding of a 4,000-byte payload after `headWords` head words.
    function _shaped(uint256 headWords) private pure {
        bool shaped;
        assembly ("memory-safe") {
            let head := shl(5, headWords)
            shaped := and(
                eq(calldatasize(), add(add(36, head), PAYLOAD_SIZE)),
                and(eq(calldataload(4), head), eq(calldataload(add(4, head)), PAYLOAD_SIZE))
            )
        }
        if (!shaped) revert BadPayload();
    }

    /// @dev The Swarm chunk address of the payload: keccak256(span || BMT root of the payload zero-padded to 4,096).
    function _root(uint256 headWords) private pure returns (bytes32 root) {
        assembly ("memory-safe") {
            // The payload zero-padded to 4,096 bytes, then the binary Merkle tree over its 128 segments, in place.
            let m := mload(0x40)
            calldatacopy(m, add(36, shl(5, headWords)), PAYLOAD_SIZE)
            mstore(add(m, 4000), 0)
            mstore(add(m, 4032), 0)
            mstore(add(m, 4064), 0)
            for { let len := 4096 } gt(len, 32) { len := shr(1, len) } {
                let half := shr(1, len)
                for { let i := 0 } lt(i, half) { i := add(i, 32) } {
                    mstore(add(m, i), keccak256(add(m, shl(1, i)), 64))
                }
            }
            let bmt := mload(m)
            mstore(m, SPAN_WORD)
            mstore(add(m, 8), bmt)
            root := keccak256(m, 40)
        }
    }

    /// @dev `own` is `who`'s word as read by the caller. A count cannot reach 2^48 (that many batches would take
    /// about 5 x 10^19 gas), so `k + 1` never carries into the fingerprint and an index always fits its 48 bits.
    /// A poster's fingerprint covers each of its records whole, so a reader checks the 64 bytes as it was given
    /// them and has no field left to take on trust.
    function _append(address who, uint256 own, bytes32 root) private {
        uint256 index = _count;
        uint48 time = uint48(block.timestamp);
        uint48 blockNumber = uint48(block.number);
        _records[2 * index] = root;
        bytes32 meta = bytes32((uint256(uint160(who)) << 96) | (uint256(time) << 48) | uint256(blockNumber));
        _records[2 * index + 1] = meta;
        bytes32 acc = keccak256(abi.encode(_acc, root, who, time, blockNumber));
        _acc = acc;
        _count = index + 1;
        uint256 k = own & COUNT_MASK;
        _own[who][k / 5] |= index << (48 * (k % 5));
        uint256 mine = uint256(keccak256(abi.encode(own & ~COUNT_MASK, index, root, meta)));
        _posters[who] = (mine & ~COUNT_MASK) | (k + 1);
        emit Posted(index, who, root, acc);
    }

    function count() external view returns (uint256) {
        return _count;
    }

    function head() external view returns (uint256 count_, bytes32 acc) {
        return (_count, _acc);
    }

    function batch(uint256 index) external view returns (bytes32 root, address poster_, uint48 time, uint48 blockNumber) {
        if (index >= _count) revert OutOfRange();
        root = _records[2 * index];
        uint256 meta = uint256(_records[2 * index + 1]);
        poster_ = address(uint160(meta >> 96));
        time = uint48(meta >> 48);
        blockNumber = uint48(meta);
    }

    /// @notice The 64-byte records of batches from .. from + n - 1, in order.
    function records(uint256 from, uint256 n) external view returns (bytes memory out) {
        uint256 total = _count;
        if (from > total || n > total - from) revert OutOfRange();
        out = new bytes(64 * n);
        for (uint256 k = 0; k < n; k++) {
            _copyRecord(out, k, from + k);
        }
    }

    /// @notice The 64-byte records of the batches at `indexes`, in the order asked.
    function recordsAt(uint256[] calldata indexes) external view returns (bytes memory out) {
        uint256 total = _count;
        out = new bytes(64 * indexes.length);
        for (uint256 k = 0; k < indexes.length; k++) {
            if (indexes[k] >= total) revert OutOfRange();
            _copyRecord(out, k, indexes[k]);
        }
    }

    /// @notice How many batches `who` has in the stream, and the fingerprint of them: zero for none, then for each
    /// in order the first 26 bytes of the keccak256 of 128 bytes: the fingerprint before as a word (26 bytes, then
    /// 6 zero bytes), the batch's index as a word, then the batch's 64-byte record.
    function headOf(address who) external view returns (uint48 count_, bytes26 fingerprint) {
        uint256 own = _posters[who];
        return (uint48(own), bytes26(bytes32(own)));
    }

    /// @notice `headOf` for several keys at one block: each word is fingerprint (26 bytes) || count (uint48).
    function headsOf(address[] calldata who) external view returns (bytes32[] memory out) {
        out = new bytes32[](who.length);
        for (uint256 k = 0; k < who.length; k++) {
            out[k] = bytes32(_posters[who[k]]);
        }
    }

    /// @notice The stream indexes of `who`'s batches from .. from + n - 1, in order.
    function indexesOf(address who, uint48 from, uint48 n) external view returns (uint48[] memory out) {
        _inOwnRange(who, from, n);
        out = new uint48[](n);
        for (uint256 k = 0; k < n; k++) {
            out[k] = uint48(_ownAt(who, uint256(from) + k));
        }
    }

    /// @notice `indexesOf` and the 64-byte records of those batches, in one answer.
    function ownRecords(address who, uint48 from, uint48 n) external view returns (uint48[] memory indexes, bytes memory out) {
        _inOwnRange(who, from, n);
        indexes = new uint48[](n);
        out = new bytes(64 * uint256(n));
        for (uint256 k = 0; k < n; k++) {
            uint256 index = _ownAt(who, uint256(from) + k);
            indexes[k] = uint48(index);
            _copyRecord(out, k, index);
        }
    }

    function _ownAt(address who, uint256 k) private view returns (uint256) {
        return (_own[who][k / 5] >> (48 * (k % 5))) & COUNT_MASK;
    }

    function _inOwnRange(address who, uint48 from, uint48 n) private view {
        uint256 total = _posters[who] & COUNT_MASK;
        if (from > total || n > total - from) revert OutOfRange();
    }

    function _copyRecord(bytes memory out, uint256 place, uint256 index) private view {
        bytes32 root = _records[2 * index];
        bytes32 meta = _records[2 * index + 1];
        assembly ("memory-safe") {
            let p := add(add(out, 0x20), shl(6, place))
            mstore(p, root)
            mstore(add(p, 32), meta)
        }
    }
}
