// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test, console} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";

/// @dev The BMT written plainly, to check the stream's assembly against.
library RefBmt {
    function root(bytes memory payload) internal pure returns (bytes32) {
        bytes32[] memory level = new bytes32[](128);
        for (uint256 i = 0; i < 128; i++) {
            bytes32 w;
            for (uint256 j = 0; j < 32; j++) {
                uint256 at = 32 * i + j;
                if (at < payload.length) w |= bytes32(uint256(uint8(payload[at])) << (8 * (31 - j)));
            }
            level[i] = w;
        }
        for (uint256 n = 64; n >= 1; n /= 2) {
            for (uint256 i = 0; i < n; i++) level[i] = keccak256(abi.encodePacked(level[2 * i], level[2 * i + 1]));
            if (n == 1) break;
        }
        return keccak256(abi.encodePacked(bytes8(0xa00f000000000000), level[0]));
    }
}

contract Contract {
    function relay(Stream s, bytes calldata p) external {
        s.post(p);
    }
}

/// @dev While its constructor runs a contract has no code yet: only the origin check refuses it.
contract PostsWhileBeingBuilt {
    constructor(Stream s) {
        s.post(new bytes(4000));
    }
}

contract StreamTest is Test {
    Stream stream;
    address poster = makeAddr("poster");

    function setUp() public {
        stream = new Stream();
    }

    function payloadOf(bytes32 seed, uint256 k) internal pure returns (bytes memory p) {
        p = new bytes(4000);
        for (uint256 j = 0; j < 125; j++) {
            bytes32 w = keccak256(abi.encode(seed, k, j));
            assembly {
                mstore(add(add(p, 0x20), mul(j, 32)), w)
            }
        }
    }

    function postAs(address who, bytes memory p) internal {
        vm.prank(who, who);
        stream.post(p);
    }

    // ---- vectors and fixtures

    function test_batchVector_root() public {
        string memory j = vm.readFile("../vectors/batch.json");
        postAs(poster, vm.parseJsonBytes(j, ".payload"));
        postAs(poster, new bytes(4000));
        (bytes32 r0,,,) = stream.batch(0);
        (bytes32 r1,,,) = stream.batch(1);
        assertEq(r0, vm.parseJsonBytes32(j, ".root"));
        assertEq(r1, vm.parseJsonBytes32(j, ".zeroBatchRoot"));
    }

    function test_fixture_rootsAccAndRecords() public {
        string memory j = vm.readFile("test/fixtures/stream.json");
        bytes32 seed = vm.parseJsonBytes32(j, ".seed");
        uint256 n = 66;
        for (uint256 k = 0; k < n; k++) {
            string memory b = string.concat(".batches[", vm.toString(k), "]");
            vm.warp(vm.parseJsonUint(j, string.concat(b, ".time")));
            vm.roll(vm.parseJsonUint(j, string.concat(b, ".blockNumber")));
            postAs(vm.parseJsonAddress(j, string.concat(b, ".poster")), payloadOf(seed, k));
            (bytes32 root,,,) = stream.batch(k);
            assertEq(root, vm.parseJsonBytes32(j, string.concat(b, ".root")), "root");
            (uint256 c, bytes32 acc) = stream.head();
            assertEq(c, k + 1);
            assertEq(acc, vm.parseJsonBytes32(j, string.concat(b, ".acc")), "acc");
        }
        bytes memory all = vm.parseJsonBytes(j, ".records");
        assertEq(stream.records(0, n), all);
        assertEq(keccak256(stream.records(64, 2)), keccak256(slice(all, 64 * 64, 128)));
        assertEq(stream.records(n, 0).length, 0);
    }

    function testFuzz_rootMatchesPlainBmt(bytes32 seed, uint8 zeros) public {
        bytes memory p = payloadOf(seed, 0);
        // Runs of zero bytes, so padding-like content is covered too.
        for (uint256 i = 0; i < uint256(zeros) * 15 && i < 4000; i++) p[i] = 0;
        postAs(poster, p);
        (bytes32 root,,,) = stream.batch(0);
        assertEq(root, RefBmt.root(p));
    }

    // ---- who may post, and what

    function test_contractCallerRefused() public {
        Contract c = new Contract();
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        c.relay(stream, new bytes(4000));
    }

    function test_contractAsOriginRefused() public {
        Contract c = new Contract();
        vm.prank(address(c), address(c));
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.post(new bytes(4000));
    }

    function test_contractUnderConstructionRefused() public {
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        new PostsWhileBeingBuilt(stream);
    }

    function test_delegatedKeyRefused() public {
        (address key, uint256 pk) = makeAddrAndKey("delegated");
        Contract impl = new Contract();
        vm.signAndAttachDelegation(address(impl), pk);
        assertGt(key.code.length, 0);
        vm.prank(key, key);
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.post(new bytes(4000));
    }

    function test_wrongSizesRefused() public {
        for (uint256 len = 3990; len <= 4010; len++) {
            if (len == 4000) continue;
            vm.prank(poster, poster);
            vm.expectRevert(Stream.BadPayload.selector);
            stream.post(new bytes(len));
        }
    }

    function test_nonCanonicalCalldataRefused() public {
        bytes memory good = abi.encodeCall(Stream.post, (new bytes(4000)));
        // Offset word 0x40 with the payload moved one word on: decodable, not canonical.
        bytes memory moved = bytes.concat(Stream.post.selector, bytes32(uint256(0x40)), bytes32(0), bytes32(uint256(4000)), new bytes(4000));
        // One trailing byte.
        bytes memory longer = bytes.concat(good, hex"00");
        // The right size with offset 0: decodes as an empty payload, so only the offset check refuses it.
        bytes memory offsetZero = bytes.concat(Stream.post.selector, bytes32(0), bytes32(uint256(4000)), new bytes(4000));
        assertEq(offsetZero.length, 4068);
        bytes[3] memory bad = [moved, longer, offsetZero];
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(poster, poster);
            (bool ok,) = address(stream).call(bad[i]);
            assertFalse(ok);
        }
        assertEq(stream.count(), 0);
        vm.prank(poster, poster);
        (bool ok2,) = address(stream).call(good);
        assertTrue(ok2);
    }

    function test_recordsBounds() public {
        postAs(poster, new bytes(4000));
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.records(0, 2);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.records(2, 0);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.records(1, type(uint256).max);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.batch(1);
        assertEq(stream.records(1, 0).length, 0);
    }

    function test_recordFields() public {
        vm.warp(1_900_000_000);
        vm.roll(42);
        postAs(poster, new bytes(4000));
        (bytes32 root, address p, uint48 time, uint48 bn) = stream.batch(0);
        bytes memory r = stream.records(0, 1);
        assertEq(r.length, 64);
        assertEq(bytes32(slice(r, 0, 32)), root);
        assertEq(p, poster);
        assertEq(time, 1_900_000_000);
        assertEq(bn, 42);
        assertEq(bytes32(slice(r, 32, 32)), bytes32((uint256(uint160(poster)) << 96) | (uint256(time) << 48) | bn));
    }

    // ---- gas: never depends on content; under the calldata floor after batch 0

    /// @dev Gas used inside the stream's frame, with its account and storage cold as at the start of a transaction
    /// (a real transaction's `to` is warm, so this is the execution gas it pays).
    function measure(bytes memory p) internal returns (uint256) {
        vm.cool(address(stream));
        vm.prank(poster, poster);
        stream.post(p);
        return vm.lastCallGas().gasTotalUsed;
    }

    function testFuzz_executionGasIndependentOfContent(bytes32 a, bytes32 b) public {
        postAs(poster, payloadOf(a, 9));
        uint256 snap = vm.snapshotState();
        uint256 ga = measure(payloadOf(a, 1));
        vm.revertToState(snap);
        bytes memory pb = payloadOf(b, 2);
        for (uint256 i = 0; i < 400; i++) pb[i * 7] = 0;
        uint256 gb = measure(pb);
        assertEq(ga, gb);
    }

    function test_marginUnderCalldataFloor() public {
        bytes memory p0 = payloadOf(keccak256("floor"), 0);
        uint256 first = measure(p0);
        uint256 later = measure(payloadOf(keccak256("floor"), 1));
        bytes memory data = abi.encodeCall(Stream.post, (payloadOf(keccak256("floor"), 1)));
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) if (data[i] == 0) zeros++;
        uint256 nonzero = data.length - zeros;
        uint256 standard = 21000 + 16 * nonzero + 4 * zeros;
        uint256 floor_ = 21000 + 10 * (4 * nonzero + zeros);
        console.log("calldata bytes", data.length, "zero bytes", zeros);
        console.log("standard (no execution)", standard, "floor", floor_);
        console.log("execution, batch 0", first);
        console.log("execution, later batch", later);
        console.log("later: margin under floor", floor_ - (standard + later));
        if (standard + first > floor_) console.log("batch 0: over floor by", standard + first - floor_);
        // Later batches cost the floor alone: execution is paid for by the calldata already, with this margin.
        assertLt(standard + later + 20_000, floor_);
    }

    function slice(bytes memory b, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[start + i];
    }
}
