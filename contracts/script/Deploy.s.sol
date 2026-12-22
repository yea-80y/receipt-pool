// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Script, console} from "forge-std/Script.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";
import {SeatBook} from "../src/SeatBook.sol";

/// @notice Deploys the four contracts through the deterministic CREATE2 factory, so their addresses depend only on
/// the pinned build and the salt: the same on every chain that has the factory. No constructor takes an owner.
/// Only what is missing is sent. An address that already holds the build's runtime code is skipped; any other code at
/// any of the four addresses refuses the whole run before anything is sent, since CREATE2 cannot replace it and a pool
/// wired to other code is not this build. The checks after the sends run in forge's simulation, so the check of the
/// chain itself is a second run: it must find all four already there and send nothing.
contract Deploy is Script {
    bytes32 public constant SALT = keccak256("receipt-pool/v1");

    /// The init code of each, with its argument: the stream takes none, the registry the stream, the key store and the
    /// seat book the registry.
    function initCodes() public pure returns (bytes[4] memory init) {
        (address stream, address registry,,) = addresses();
        init[0] = type(Stream).creationCode;
        init[1] = abi.encodePacked(type(Registry).creationCode, abi.encode(stream));
        init[2] = abi.encodePacked(type(KeyStore).creationCode, abi.encode(registry));
        init[3] = abi.encodePacked(type(SeatBook).creationCode, abi.encode(registry));
    }

    function addresses() public pure returns (address stream, address registry, address keyStore, address seatBook) {
        stream = vm.computeCreate2Address(SALT, keccak256(type(Stream).creationCode), CREATE2_FACTORY);
        registry = vm.computeCreate2Address(SALT, keccak256(abi.encodePacked(type(Registry).creationCode, abi.encode(stream))), CREATE2_FACTORY);
        keyStore = vm.computeCreate2Address(SALT, keccak256(abi.encodePacked(type(KeyStore).creationCode, abi.encode(registry))), CREATE2_FACTORY);
        seatBook = vm.computeCreate2Address(SALT, keccak256(abi.encodePacked(type(SeatBook).creationCode, abi.encode(registry))), CREATE2_FACTORY);
    }

    function run() external returns (Stream s, Registry r, KeyStore k, SeatBook b) {
        string[4] memory names = ["Stream", "Registry", "KeyStore", "SeatBook"];
        address[4] memory at;
        (at[0], at[1], at[2], at[3]) = addresses();
        bytes[4] memory init = initCodes();
        bytes32[4] memory want;
        bool[4] memory missing;
        // Every address first, so a refusal sends nothing.
        for (uint256 i; i < 4; i++) {
            want[i] = _runtimeHash(init[i]);
            if (at[i].code.length == 0) missing[i] = true;
            else if (keccak256(at[i].code) != want[i]) revert(string.concat(names[i], ": the code at its address is not the pinned build's"));
        }
        if (missing[0] || missing[1] || missing[2] || missing[3]) {
            require(CREATE2_FACTORY.code.length != 0, "this chain has no CREATE2 factory at 0x4e59b44847b379578588920cA78FbF26c0B4956C");
        }
        for (uint256 i; i < 4; i++) {
            if (!missing[i]) {
                console.log(names[i], "already there, skipped:", at[i]);
                continue;
            }
            vm.startBroadcast();
            (bool ok, bytes memory ret) = CREATE2_FACTORY.call(abi.encodePacked(SALT, init[i]));
            vm.stopBroadcast();
            require(ok && ret.length == 20 && address(bytes20(ret)) == at[i], string.concat(names[i], ": the factory did not deploy it"));
            // Printed by forge's simulation, before anything is sent, and in a run without --broadcast too.
            console.log(names[i], "missing, to deploy:", at[i]);
        }
        for (uint256 i; i < 4; i++) require(keccak256(at[i].code) == want[i], string.concat(names[i], ": code after the run is not the build's"));
        (s, r, k, b) = (Stream(at[0]), Registry(at[1]), KeyStore(at[2]), SeatBook(at[3]));
        require(address(r.stream()) == at[0] && address(k.registry()) == at[1] && b.registry() == at[1], "wiring");
    }

    /// The runtime code this init code makes, run here in the script's own simulation: a creation outside a broadcast
    /// is never sent. The constructors only store their argument, so the result does not depend on where it runs.
    function _runtimeHash(bytes memory init) private returns (bytes32 h) {
        address a;
        assembly ("memory-safe") {
            a := create(0, add(init, 0x20), mload(init))
        }
        require(a != address(0), "init code reverted");
        h = keccak256(a.code);
    }
}
