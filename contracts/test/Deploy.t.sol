// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";
import {SeatBook} from "../src/SeatBook.sol";
import {Deploy} from "../script/Deploy.s.sol";

/// @notice The deploy script deploys only what is missing. A contract whose address already holds the build's code is
/// skipped; any other code at any of the addresses refuses the whole run before anything is sent, because CREATE2
/// cannot replace it and a pool wired to other code is not this build. The script is called through its selectors
/// only, so this file builds against any version of it.
contract DeployTest is Test {
    bytes32 constant SALT = keccak256("receipt-pool/v1");
    // The pinned build's four addresses under this salt (the same on every chain with the factory), and the runtime
    // code each one holds. The runtime hashes cover the immutables, so they are this deployment's, not the build's
    // alone. Measured 12-19 by running each init code on anvil and checked against the artifacts.
    address constant STREAM = 0xD966CbdA6b8D59B27d0309F466a3Ba6270FddBa7;
    address constant REGISTRY = 0x08A5E9819DD39A36E69518F575DcC997fAB6c1Dc;
    address constant KEYSTORE = 0xaDf24AF3852e3232f47c0510e25519031C324089;
    address constant SEATBOOK = 0xB2Eb19A6F1A6ae1511bf28676564cA7f0fa97D45;
    bytes32 constant STREAM_RUNTIME = 0x4458ed76700cf036a2e3f6083061f3b0ffeb397114070cacc8ffe1adbe8543b5;
    bytes32 constant REGISTRY_RUNTIME = 0xb396b865f4e69c9ebf93c4c423de30238f70821cbf0f210dcb2bd778c49ce1dc;
    bytes32 constant KEYSTORE_RUNTIME = 0x8a6abc1a195f6c7754ac0f720a8019fdf74ce610a8d47285d06df7309e9f79a3;
    bytes32 constant SEATBOOK_RUNTIME = 0x05921a39ff717e419a2ee69b03ac79cdb36fca2b47685c2d237ed88be547add0;

    Deploy d;

    function setUp() public {
        d = new Deploy();
    }

    function _run() internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(d).call(abi.encodeWithSignature("run()"));
    }

    function _deployCall(uint256 i) internal pure returns (bytes memory) {
        if (i == 0) return abi.encodePacked(SALT, type(Stream).creationCode);
        if (i == 1) return abi.encodePacked(SALT, type(Registry).creationCode, abi.encode(STREAM));
        if (i == 2) return abi.encodePacked(SALT, type(KeyStore).creationCode, abi.encode(REGISTRY));
        return abi.encodePacked(SALT, type(SeatBook).creationCode, abi.encode(REGISTRY));
    }

    function _refusal(string memory name) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Error(string)", string.concat(name, ": the code at its address is not the pinned build's"));
    }

    function _streamRuntime() internal returns (bytes memory) {
        return address(new Stream()).code;
    }

    function _assertAllFour() internal view {
        assertEq(keccak256(STREAM.code), STREAM_RUNTIME, "Stream code");
        assertEq(keccak256(REGISTRY.code), REGISTRY_RUNTIME, "Registry code");
        assertEq(keccak256(KEYSTORE.code), KEYSTORE_RUNTIME, "KeyStore code");
        assertEq(keccak256(SEATBOOK.code), SEATBOOK_RUNTIME, "SeatBook code");
        assertEq(address(Registry(REGISTRY).stream()), STREAM, "Registry wiring");
        assertEq(address(KeyStore(KEYSTORE).registry()), REGISTRY, "KeyStore wiring");
        assertEq(SeatBook(SEATBOOK).registry(), REGISTRY, "SeatBook wiring");
    }

    function test_addresses_areThePinnedFour() public view {
        (bool ok, bytes memory ret) = address(d).staticcall(abi.encodeWithSignature("addresses()"));
        assertTrue(ok, "addresses()");
        assertEq(ret.length, 128, "four addresses");
        (address s, address r, address k, address b) = abi.decode(ret, (address, address, address, address));
        assertEq(s, STREAM, "Stream");
        assertEq(r, REGISTRY, "Registry");
        assertEq(k, KEYSTORE, "KeyStore");
        assertEq(b, SEATBOOK, "SeatBook");
    }

    function test_freshChain_deploysAllFour() public {
        for (uint256 i; i < 4; i++) vm.expectCall(CREATE2_FACTORY, _deployCall(i), 1);
        (bool ok,) = _run();
        assertTrue(ok, "run");
        _assertAllFour();
    }

    function test_runAgain_sendsNothing() public {
        (bool ok,) = _run();
        assertTrue(ok, "first run");
        vm.expectCall(CREATE2_FACTORY, bytes(""), 0);
        (ok,) = _run();
        assertTrue(ok, "second run");
        _assertAllFour();
    }

    function test_streamAlreadyThere_isSkipped() public {
        vm.etch(STREAM, _streamRuntime());
        vm.expectCall(CREATE2_FACTORY, _deployCall(0), 0);
        for (uint256 i = 1; i < 4; i++) vm.expectCall(CREATE2_FACTORY, _deployCall(i), 1);
        (bool ok,) = _run();
        assertTrue(ok, "run");
        _assertAllFour();
    }

    function test_aChainWithoutTheFactory_isRefusedByName() public {
        vm.etch(CREATE2_FACTORY, bytes(""));
        (bool ok, bytes memory ret) = _run();
        assertFalse(ok, "run must refuse");
        assertEq(ret, abi.encodeWithSignature("Error(string)", "this chain has no CREATE2 factory at 0x4e59b44847b379578588920cA78FbF26c0B4956C"));
    }

    /// Another build of the stream at its address (here one byte changed, the length the same): refused.
    function test_otherCodeAtTheStream_refusesBeforeSending() public {
        bytes memory c = _streamRuntime();
        c[c.length - 1] = c[c.length - 1] ^ 0x01;
        vm.etch(STREAM, c);
        vm.expectCall(CREATE2_FACTORY, bytes(""), 0);
        (bool ok, bytes memory ret) = _run();
        assertFalse(ok, "run must refuse");
        assertEq(ret, _refusal("Stream"));
    }

    /// Code at the LAST address refuses too, and before the first three are sent.
    function test_otherCodeAtTheSeatBook_refusesBeforeSending() public {
        vm.etch(SEATBOOK, hex"00");
        vm.expectCall(CREATE2_FACTORY, bytes(""), 0);
        (bool ok, bytes memory ret) = _run();
        assertFalse(ok, "run must refuse");
        assertEq(ret, _refusal("SeatBook"));
    }
}
