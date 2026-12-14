// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";

/// @dev What the seat book's test files share. Under the default (pinned) profile forge's EVM has no P-256 check at
/// 0x100, so every seat book test is skipped there, and forge says so; FOUNDRY_PROFILE=osaka runs them. Under any other
/// EVM version a missing check FAILS setUp: a run that cannot test the book must never look like one that passed.
abstract contract SeatBookBase is Test {
    uint256 internal constant P25519 = 2 ** 255 - 19;

    function _needsP256() internal {
        if (keccak256(bytes(vm.getEvmVersion())) == keccak256("prague")) {
            vm.skip(true, "the seat book's tests need the P-256 check at 0x100: run them with FOUNDRY_PROFILE=osaka");
        }
        bytes32 d = sha256("probe");
        (uint256 x, uint256 y) = vm.publicKeyP256(1001);
        (bytes32 r, bytes32 s) = vm.signP256(1001, d);
        (bool ok, bytes memory out) = address(0x100).staticcall(abi.encode(d, r, s, x, y));
        require(ok && out.length == 32 && abi.decode(out, (uint256)) == 1, "no P-256 check at 0x100 in this EVM");
    }

    /// The five small-order residues, as the library lists them (X25519_SMALL_ORDER_U), read from its fixture.
    function _smallOrderU() internal view returns (uint256[] memory) {
        return vm.parseJsonUintArray(vm.readFile("test/fixtures/seat-key-parts.json"), ".smallOrderU");
    }

    /// An independent decision, written here from RFC 7748 and not from the contract's seven constants: read the 32
    /// bytes as a little-endian number, clear bit 255, reduce mod p, and compare with the five residues.
    function _refSmallOrder(bytes32 key, uint256[] memory fiveU) internal pure returns (bool) {
        uint256 u;
        for (uint256 i = 0; i < 32; i++) {
            u |= uint256(uint8(key[i])) << (8 * i);
        }
        u &= ~(uint256(1) << 255);
        u %= P25519;
        for (uint256 i = 0; i < fiveU.length; i++) {
            if (u == fiveU[i]) return true;
        }
        return false;
    }

    /// The 32 bytes of `u` little-endian, as an X25519 key is written.
    function _littleEndian(uint256 u) internal pure returns (bytes32 key) {
        bytes memory b = new bytes(32);
        for (uint256 i = 0; i < 32; i++) {
            b[i] = bytes1(uint8(u >> (8 * i)));
        }
        key = bytes32(b);
    }

    function _withTop(bytes32 key) internal pure returns (bytes32) {
        return key | bytes32(uint256(0x80));
    }
}
