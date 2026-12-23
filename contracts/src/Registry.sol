// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {DataCode} from "./DataCode.sol";
import {Stream} from "./Stream.sol";

/// @title Receipt Pool registry
/// @notice Events and their terms versions, and each account's issuer keys. No signatures, no admin: the account
/// is msg.sender. Every terms version is kept as contract code (DataCode); the views return the bytes.
contract Registry {
    uint256 public constant MAX_TERMS = 8192;
    bytes32 private constant DOM_EVENT_KEY = keccak256("receipt-pool/v1/event-key");

    Stream public immutable stream;

    struct Ev {
        address account;
        uint32 N;
        bool cancelled;
        uint48 cancelledFromBatch;
        bytes32 root;
    }

    mapping(bytes32 => Ev) private _events;
    /// @dev Each word: terms pointer (20) || fromBatch (uint48) || time (uint48).
    mapping(bytes32 => uint256[]) private _versions;
    /// @dev Each word: key (20) || fromBatch (uint48), low 6 bytes unused.
    mapping(address => uint256[]) private _keys;

    event KeySet(address indexed account, address key, uint256 fromBatch);
    event Registered(bytes32 indexed eventKey, address indexed account, uint32 N, bytes32 root);
    event TermsAdded(bytes32 indexed eventKey, uint256 indexed version, uint256 fromBatch);
    event Cancelled(bytes32 indexed eventKey, uint256 fromBatch);

    error ZeroKey();
    error NoKey();
    error ZeroSlots();
    error TermsTooLong();
    error EventExists();
    error NotAccount();
    error EventCancelled();
    error OutOfRange();

    constructor(Stream stream_) {
        stream = stream_;
    }

    /// @notice Sets the account's key, for every event it has. The account is `msg.sender`, here and in every call: on
    /// a chain that takes deposits from another chain that includes code the account delegated to there (EIP-7702), so
    /// an organiser's account is a contract on this chain, or a key that never signs such an authorisation anywhere.
    function setKey(address key) external {
        if (key == address(0)) revert ZeroKey();
        uint48 fromBatch = uint48(stream.count());
        _keys[msg.sender].push((uint256(uint160(key)) << 96) | (uint256(fromBatch) << 48));
        emit KeySet(msg.sender, key, fromBatch);
    }

    function register(bytes32 salt, uint32 N, bytes32 root, bytes calldata terms) external returns (bytes32 eventKey) {
        if (_keys[msg.sender].length == 0) revert NoKey();
        if (N == 0) revert ZeroSlots();
        if (terms.length > MAX_TERMS) revert TermsTooLong();
        eventKey = keccak256(abi.encode(DOM_EVENT_KEY, block.chainid, address(this), msg.sender, salt));
        if (_events[eventKey].account != address(0)) revert EventExists();
        _events[eventKey] = Ev({account: msg.sender, N: N, cancelled: false, cancelledFromBatch: 0, root: root});
        emit Registered(eventKey, msg.sender, N, root);
        _addVersion(eventKey, terms);
    }

    function update(bytes32 eventKey, bytes calldata terms) external {
        Ev storage e = _events[eventKey];
        if (e.account != msg.sender) revert NotAccount();
        if (e.cancelled) revert EventCancelled();
        if (terms.length > MAX_TERMS) revert TermsTooLong();
        _addVersion(eventKey, terms);
    }

    function cancel(bytes32 eventKey) external {
        Ev storage e = _events[eventKey];
        if (e.account != msg.sender) revert NotAccount();
        if (e.cancelled) revert EventCancelled();
        uint48 fromBatch = uint48(stream.count());
        e.cancelled = true;
        e.cancelledFromBatch = fromBatch;
        emit Cancelled(eventKey, fromBatch);
    }

    function eventOf(bytes32 eventKey)
        external
        view
        returns (address account, uint32 N, bytes32 root, bool cancelled, uint256 cancelledFromBatch, uint256 versionCount)
    {
        Ev storage e = _events[eventKey];
        return (e.account, e.N, e.root, e.cancelled, e.cancelledFromBatch, _versions[eventKey].length);
    }

    function version(bytes32 eventKey, uint256 k) external view returns (bytes memory terms, uint256 fromBatch, uint256 time) {
        uint256[] storage vs = _versions[eventKey];
        if (k >= vs.length) revert OutOfRange();
        uint256 w = vs[k];
        return (DataCode.read(address(uint160(w >> 96))), uint48(w >> 48), uint48(w));
    }

    function keyCount(address account) external view returns (uint256) {
        return _keys[account].length;
    }

    function keyAt(address account, uint256 k) external view returns (address key, uint256 fromBatch) {
        uint256[] storage ks = _keys[account];
        if (k >= ks.length) revert OutOfRange();
        uint256 w = ks[k];
        return (address(uint160(w >> 96)), uint48(w >> 48));
    }

    function _addVersion(bytes32 eventKey, bytes calldata terms) private {
        address pointer = DataCode.write(terms);
        uint48 fromBatch = uint48(stream.count());
        uint256[] storage vs = _versions[eventKey];
        vs.push((uint256(uint160(pointer)) << 96) | (uint256(fromBatch) << 48) | uint256(uint48(block.timestamp)));
        emit TermsAdded(eventKey, vs.length - 1, fromBatch);
    }
}
