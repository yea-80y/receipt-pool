// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/// @title Receipt Pool stream
/// @notice An append-only list of 4,000-byte batches. No admin, no fee, no cap, no branching on content: the
/// payload stays in the posting transaction's input, and the stream keeps each batch's record and a running
/// fingerprint `acc` over every record in order.
contract Stream {
    /// @dev 4 (selector) + 32 (offset) + 32 (length) + 4,000 (payload).
    uint256 private constant CALLDATA_SIZE = 4068;
    uint256 private constant PAYLOAD_SIZE = 4000;
    /// @dev The Swarm span of a 4,000-byte chunk: uint64 4,000, little-endian, in the top 8 bytes of a word.
    uint256 private constant SPAN_WORD = 0xa00f000000000000 << 192;

    event Posted(uint256 indexed index, bytes32 root, bytes32 acc);

    error NotPlainKey();
    error BadPayload();
    error OutOfRange();

    uint256 private _count;
    bytes32 private _acc;
    /// @dev Batch k: _records[2k] = root, _records[2k + 1] = poster (20) || time (uint48) || blockNumber (uint48),
    /// so the two words are the batch's 64-byte record as they stand.
    mapping(uint256 => bytes32) private _records;

    /// @notice Posts one batch. Only a top-level call by a plain key: not a contract, not a delegated key.
    function post(bytes calldata) external {
        if (msg.sender != tx.origin || msg.sender.code.length != 0) revert NotPlainKey();
        bool shaped;
        assembly ("memory-safe") {
            shaped := and(eq(calldatasize(), CALLDATA_SIZE), and(eq(calldataload(4), 0x20), eq(calldataload(36), PAYLOAD_SIZE)))
        }
        if (!shaped) revert BadPayload();
        bytes32 root;
        assembly ("memory-safe") {
            // The payload zero-padded to 4,096 bytes, then the binary Merkle tree over its 128 segments, in place.
            let m := mload(0x40)
            calldatacopy(m, 68, PAYLOAD_SIZE)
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
        uint256 index = _count;
        uint48 time = uint48(block.timestamp);
        uint48 blockNumber = uint48(block.number);
        bytes32 meta = bytes32((uint256(uint160(msg.sender)) << 96) | (uint256(time) << 48) | uint256(blockNumber));
        _records[2 * index] = root;
        _records[2 * index + 1] = meta;
        bytes32 acc = keccak256(abi.encode(_acc, root, msg.sender, time, blockNumber));
        _acc = acc;
        _count = index + 1;
        emit Posted(index, root, acc);
    }

    function count() external view returns (uint256) {
        return _count;
    }

    function head() external view returns (uint256 count_, bytes32 acc) {
        return (_count, _acc);
    }

    function batch(uint256 index) external view returns (bytes32 root, address poster, uint48 time, uint48 blockNumber) {
        if (index >= _count) revert OutOfRange();
        root = _records[2 * index];
        uint256 meta = uint256(_records[2 * index + 1]);
        poster = address(uint160(meta >> 96));
        time = uint48(meta >> 48);
        blockNumber = uint48(meta);
    }

    /// @notice The 64-byte records of batches from .. from + n - 1, in order.
    function records(uint256 from, uint256 n) external view returns (bytes memory out) {
        uint256 total = _count;
        if (from > total || n > total - from) revert OutOfRange();
        out = new bytes(64 * n);
        for (uint256 k = 0; k < n; k++) {
            bytes32 root = _records[2 * (from + k)];
            bytes32 meta = _records[2 * (from + k) + 1];
            assembly ("memory-safe") {
                let p := add(add(out, 0x20), shl(6, k))
                mstore(p, root)
                mstore(add(p, 32), meta)
            }
        }
    }
}
