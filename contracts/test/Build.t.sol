// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test, console} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";
import {Deploy} from "../script/Deploy.s.sol";

/// @notice The pinned build. A compiler, setting or source change moves these hashes: then the change is deliberate,
/// the hashes are updated here, and the deployment record and the audit scope follow.
contract BuildTest is Test {
    bytes32 constant STREAM_INIT = 0xc8a7bfa25f32232b5f886c727386e07e629ea545760d5f82d40b1c631e93cea8;
    bytes32 constant REGISTRY_INIT = 0x8b06e63419f9a36c7f4b7ff9f79c1f4f6027cf55897eec1c71a56851951e8b19;
    bytes32 constant KEYSTORE_INIT = 0x4fc25d10c2dc72ff93b1129aa2fe75eb0fd60684007605e5a5c3018dccf53c0e;

    function test_printHashes() public view {
        console.log("Stream   init code hash");
        console.logBytes32(keccak256(type(Stream).creationCode));
        console.log("Registry init code hash (without its argument)");
        console.logBytes32(keccak256(type(Registry).creationCode));
        console.log("KeyStore init code hash (without its argument)");
        console.logBytes32(keccak256(type(KeyStore).creationCode));
    }

    function test_pinnedBuild() public pure {
        assertEq(keccak256(type(Stream).creationCode), STREAM_INIT, "Stream build moved");
        assertEq(keccak256(type(Registry).creationCode), REGISTRY_INIT, "Registry build moved");
        assertEq(keccak256(type(KeyStore).creationCode), KEYSTORE_INIT, "KeyStore build moved");
    }

    function test_deployMatchesPredictedAddresses() public {
        Deploy d = new Deploy();
        (address ws, address wr, address wk) = d.addresses();
        (Stream s, Registry r, KeyStore k) = d.run();
        assertEq(address(s), ws);
        assertEq(address(r), wr);
        assertEq(address(k), wk);
        // Immutable and ownerless: no function besides the specified ones changes state.
        assertEq(address(r.stream()), ws);
        assertEq(address(k.registry()), wr);
    }
}
