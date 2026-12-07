// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Script, console} from "forge-std/Script.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";

/// @notice Deploys the three contracts through the deterministic CREATE2 factory, so their addresses depend only on
/// the pinned build and the salt: the same on every chain that has the factory. No constructor takes an owner.
contract Deploy is Script {
    bytes32 public constant SALT = keccak256("receipt-pool/v1");

    function addresses() public pure returns (address stream, address registry, address keyStore) {
        stream = vm.computeCreate2Address(SALT, keccak256(type(Stream).creationCode), CREATE2_FACTORY);
        registry = vm.computeCreate2Address(SALT, keccak256(abi.encodePacked(type(Registry).creationCode, abi.encode(stream))), CREATE2_FACTORY);
        keyStore = vm.computeCreate2Address(SALT, keccak256(abi.encodePacked(type(KeyStore).creationCode, abi.encode(registry))), CREATE2_FACTORY);
    }

    function run() external returns (Stream s, Registry r, KeyStore k) {
        (address ws, address wr, address wk) = addresses();
        vm.startBroadcast();
        s = new Stream{salt: SALT}();
        r = new Registry{salt: SALT}(s);
        k = new KeyStore{salt: SALT}(r);
        vm.stopBroadcast();
        require(address(s) == ws && address(r) == wr && address(k) == wk, "addresses differ from the pinned build");
        require(address(r.stream()) == address(s) && address(k.registry()) == address(r), "wiring");
        console.log("Stream  ", address(s));
        console.log("Registry", address(r));
        console.log("KeyStore", address(k));
    }
}
