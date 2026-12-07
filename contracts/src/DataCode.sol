// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/// @notice Bytes kept as the code of a contract that holds nothing else: as permanent as storage, cheaper to write
/// and to read. The code is 0x00 (STOP) followed by the bytes, so calling it does nothing.
library DataCode {
    error DataTooLong();
    error WriteFailed();

    /// @dev A raw CREATE that runs out of gas returns address 0 and the caller goes on with the gas left over
    /// (1/64 of what it had): both results are checked, so a failed write always reverts the whole call.
    function write(bytes calldata data) internal returns (address pointer) {
        // Runtime size 1 + length must fit the PUSH2 below and the code size limit (24,576 bytes).
        if (data.length > 0x5fff) revert DataTooLong();
        // Init code: PUSH2 size, DUP1, PUSH1 10, RETURNDATASIZE (0), CODECOPY, RETURNDATASIZE (0), RETURN
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df3", hex"00", data);
        assembly ("memory-safe") {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        if (pointer == address(0) || pointer.code.length != data.length + 1) revert WriteFailed();
    }

    function read(address pointer) internal view returns (bytes memory out) {
        uint256 size = pointer.code.length - 1;
        out = new bytes(size);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(out, 0x20), 1, size)
        }
    }
}
