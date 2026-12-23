// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test, console} from "forge-std/Test.sol";
import {SeatBook} from "../src/SeatBook.sol";

/// @notice The seat book's pinned build, apart from Build.t.sol until the book is frozen. A compiler, setting or source
/// change moves this hash: then the change is deliberate and the hash is updated here.
/// This test needs no P-256 check, so it runs under BOTH profiles. The seat book's other tests run only under the
/// osaka profile; this pin passing under both is what shows they test the very bytes the default profile builds.
contract SeatBookBuildTest is Test {
    bytes32 constant SEATBOOK_INIT = 0x5e07811460d8820adac8f6380e4708aea9b808885a815cfa6d59e22e05844976;

    function test_printHash() public view {
        console.log("SeatBook init code hash (without its argument), evm version", vm.getEvmVersion());
        console.logBytes32(keccak256(type(SeatBook).creationCode));
    }

    function test_pinnedBuild_underEveryProfile() public pure {
        assertEq(keccak256(type(SeatBook).creationCode), SEATBOOK_INIT, "SeatBook build moved");
    }

    function test_runtimeFitsTheSizeLimit() public {
        SeatBook b = new SeatBook(address(0xBEEF));
        assertLt(address(b).code.length, 24_576);
        assertEq(b.registry(), address(0xBEEF));
    }
}
