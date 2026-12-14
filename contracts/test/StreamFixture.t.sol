// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";

/// @dev The fixture is written by the library's side and checked there by the library's own code. Here the contract
/// replays it: a signed post with its whole call data, and each poster's list and fingerprint after every batch.
/// A slip in either side's layout (a word's alignment, a field's order) shows as a difference in this file.
contract StreamFixtureTest is Test {
    string constant F = "test/fixtures/stream.json";
    uint48 constant NEVER = type(uint48).max;
    Stream stream;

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

    function digestOf(address s, bytes32 root, uint48 deadline, uint48 seq) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Receipt Pool"),
                keccak256("1"),
                block.chainid,
                s
            )
        );
        bytes32 post = keccak256(abi.encode(keccak256("Post(bytes32 root,uint48 deadline,uint48 seq)"), root, deadline, seq));
        return keccak256(abi.encodePacked("\x19\x01", domain, post));
    }

    function test_signedPostEncoding() public {
        string memory j = vm.readFile(F);
        bytes32 seed = vm.parseJsonBytes32(j, ".seed");
        address at = vm.parseJsonAddress(j, ".signedPost.stream");
        vm.chainId(vm.parseJsonUint(j, ".signedPost.chainId"));
        address poster = vm.parseJsonAddress(j, ".signedPost.poster");
        assertEq(vm.addr(vm.parseJsonUint(j, ".signedPost.signerKey")), poster);
        bytes memory p = payloadOf(seed, vm.parseJsonUint(j, ".signedPost.payloadK"));
        uint48 deadline = uint48(vm.parseJsonUint(j, ".signedPost.deadline"));
        uint48 seq = uint48(vm.parseJsonUint(j, ".signedPost.seq"));
        bytes32 r = vm.parseJsonBytes32(j, ".signedPost.r");
        bytes32 vs = vm.parseJsonBytes32(j, ".signedPost.vs");
        assertEq(abi.encodeCall(Stream.postFor, (p, poster, deadline, seq, r, vs)), vm.parseJsonBytes(j, ".signedPost.calldata"));
        assertEq(vm.parseJsonBytes(j, ".signedPost.signature"), abi.encodePacked(r, vs));
        bytes32 digest = vm.parseJsonBytes32(j, ".signedPost.digest");
        assertEq(digestOf(at, vm.parseJsonBytes32(j, ".signedPost.root"), deadline, seq), digest);
        assertEq(ecrecover(digest, uint8(27 + (uint256(vs) >> 255)), r, bytes32(uint256(vs) & (type(uint256).max >> 1))), poster);
    }

    function test_signedPost() public {
        string memory j = vm.readFile(F);
        bytes32 seed = vm.parseJsonBytes32(j, ".seed");
        address at = vm.parseJsonAddress(j, ".signedPost.stream");
        vm.chainId(vm.parseJsonUint(j, ".signedPost.chainId"));
        vm.etch(at, address(stream).code);
        Stream s = Stream(at);
        address poster = vm.parseJsonAddress(j, ".signedPost.poster");
        uint48 deadline = uint48(vm.parseJsonUint(j, ".signedPost.deadline"));
        uint48 seq = uint48(vm.parseJsonUint(j, ".signedPost.seq"));
        bytes memory data = vm.parseJsonBytes(j, ".signedPost.calldata");
        bytes32 root = vm.parseJsonBytes32(j, ".signedPost.root");
        vm.warp(deadline - 10);
        for (uint256 i = 0; i < seq; i++) {
            vm.prank(poster, poster);
            s.post(payloadOf(seed, 5000 + i), deadline);
        }
        address relayer = makeAddr("relayer");
        vm.warp(deadline);
        vm.prank(relayer, relayer);
        (bool ok,) = at.call(data);
        assertTrue(ok);
        (bytes32 landed, address who,,) = s.batch(seq);
        assertEq(landed, root);
        assertEq(who, poster);
        (uint48 c,) = s.headOf(poster);
        assertEq(c, seq + 1);
        (uint48 rc,) = s.headOf(relayer);
        assertEq(rc, 0);
        vm.prank(relayer, relayer);
        (ok,) = at.call(data);
        assertFalse(ok);
    }

    function test_ownStream() public {
        string memory j = vm.readFile(F);
        bytes32 seed = vm.parseJsonBytes32(j, ".seed");
        uint256 n = 12;
        for (uint256 k = 0; k < n; k++) {
            string memory b = string.concat(".ownStream.batches[", vm.toString(k), "]");
            address who = vm.parseJsonAddress(j, string.concat(b, ".poster"));
            vm.warp(vm.parseJsonUint(j, string.concat(b, ".time")));
            vm.roll(vm.parseJsonUint(j, string.concat(b, ".blockNumber")));
            vm.prank(who, who);
            stream.post(payloadOf(seed, vm.parseJsonUint(j, string.concat(b, ".payloadK"))), NEVER);
            (bytes32 root, address poster,,) = stream.batch(k);
            assertEq(root, vm.parseJsonBytes32(j, string.concat(b, ".root")));
            assertEq(poster, who);
            (, bytes32 acc) = stream.head();
            assertEq(acc, vm.parseJsonBytes32(j, string.concat(b, ".acc")));
            (uint48 c, bytes26 f) = stream.headOf(who);
            assertEq(c, vm.parseJsonUint(j, string.concat(b, ".ownCount")));
            assertEq(f, bytes26(vm.parseJsonBytes(j, string.concat(b, ".ownFingerprint"))));
        }
        address[] memory all = new address[](4);
        for (uint256 q = 0; q < 3; q++) all[q] = checkPoster(j, q);
        all[3] = makeAddr("stranger");
        bytes32[] memory words = stream.headsOf(all);
        for (uint256 q = 0; q < 3; q++) {
            assertEq(words[q], vm.parseJsonBytes32(j, string.concat(".ownStream.posters[", vm.toString(q), "].headWord")));
        }
        assertEq(words[3], bytes32(0));
    }

    function checkPoster(string memory j, uint256 q) internal view returns (address who) {
        string memory pk = string.concat(".ownStream.posters[", vm.toString(q), "]");
        who = vm.parseJsonAddress(j, string.concat(pk, ".poster"));
        uint48 count = uint48(vm.parseJsonUint(j, string.concat(pk, ".count")));
        uint256[] memory indexes = vm.parseJsonUintArray(j, string.concat(pk, ".indexes"));
        bytes memory recs = vm.parseJsonBytes(j, string.concat(pk, ".records"));
        uint48[] memory got = stream.indexesOf(who, 0, count);
        assertEq(got.length, indexes.length);
        for (uint256 i = 0; i < got.length; i++) assertEq(got[i], indexes[i]);
        (uint48[] memory oi, bytes memory orec) = stream.ownRecords(who, 0, count);
        assertEq(orec, recs);
        for (uint256 i = 0; i < oi.length; i++) assertEq(oi[i], indexes[i]);
        assertEq(stream.recordsAt(indexes), recs);
        if (count > 1) {
            (uint48[] memory mi, bytes memory mrec) = stream.ownRecords(who, 1, count - 1);
            assertEq(mi[0], indexes[1]);
            assertEq(mrec, slice(recs, 64, 64 * (count - 1)));
        }
        checkHead(j, pk, who, count);
    }

    function checkHead(string memory j, string memory pk, address who, uint48 count) internal view {
        address[] memory one = new address[](1);
        one[0] = who;
        assertEq(stream.headsOf(one)[0], vm.parseJsonBytes32(j, string.concat(pk, ".headWord")));
        (, bytes26 last) = stream.headOf(who);
        assertEq(last, bytes26(vm.parseJsonBytes(j, string.concat(pk, ".fingerprints[", vm.toString(count - 1), "]"))));
    }

    function slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[from + i];
    }
}
