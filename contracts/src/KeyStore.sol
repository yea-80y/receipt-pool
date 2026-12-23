// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {DataCode} from "./DataCode.sol";
import {Registry} from "./Registry.sol";

/// @title Receipt Pool key store
/// @notice An append-only list of notes per event, written only by the event's account: for example a sealed copy of
/// the event's key and its public class table. Never read by the reader rule or a module. It also lists every event
/// of an account that has a note, so an organiser can find its events from chain state alone.
contract KeyStore {
    uint256 public constant MAX_NOTE = 2048;

    Registry public immutable registry;

    mapping(address => bytes32[]) private _accountEvents;
    /// @dev Each word: note pointer (20) || time (uint48), low 6 bytes unused.
    mapping(bytes32 => uint256[]) private _notes;

    event Kept(bytes32 indexed eventKey, address indexed account, uint256 index);

    error NotAccount();
    error BadNote();
    error OutOfRange();

    constructor(Registry registry_) {
        registry = registry_;
    }

    /// @notice Adds a note to an event of the caller's. Also after the event is cancelled: its key may still be needed.
    function keep(bytes32 eventKey, bytes calldata note) external {
        (address account,,,,,) = registry.eventOf(eventKey);
        if (account == address(0) || account != msg.sender) revert NotAccount();
        if (note.length == 0 || note.length > MAX_NOTE) revert BadNote();
        uint256[] storage notes = _notes[eventKey];
        if (notes.length == 0) _accountEvents[msg.sender].push(eventKey);
        notes.push((uint256(uint160(DataCode.write(note))) << 96) | (uint256(uint48(block.timestamp)) << 48));
        emit Kept(eventKey, msg.sender, notes.length - 1);
    }

    function eventCount(address account) external view returns (uint256) {
        return _accountEvents[account].length;
    }

    function eventAt(address account, uint256 k) external view returns (bytes32) {
        bytes32[] storage es = _accountEvents[account];
        if (k >= es.length) revert OutOfRange();
        return es[k];
    }

    function noteCount(bytes32 eventKey) external view returns (uint256) {
        return _notes[eventKey].length;
    }

    function noteAt(bytes32 eventKey, uint256 k) external view returns (bytes memory note, uint256 time) {
        uint256[] storage ns = _notes[eventKey];
        if (k >= ns.length) revert OutOfRange();
        uint256 w = ns[k];
        return (DataCode.read(address(uint160(w >> 96))), uint48(w >> 48));
    }
}
