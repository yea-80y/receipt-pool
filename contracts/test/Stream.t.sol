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
    function relay(Stream s, bytes calldata p, uint48 deadline) external {
        s.post(p, deadline);
    }

    function relayFor(Stream s, bytes calldata p, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs) external {
        s.postFor(p, deadline, seq, r, vs);
    }
}

/// @dev While its constructor runs a contract has no code yet: only the origin check refuses it.
contract PostsWhileBeingBuilt {
    constructor(Stream s) {
        s.post(new bytes(4000), type(uint48).max);
    }
}

contract PostsForWhileBeingBuilt {
    constructor(Stream s, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs) {
        s.postFor(new bytes(4000), deadline, seq, r, vs);
    }
}

contract StreamTest is Test {
    uint48 constant NEVER = type(uint48).max;
    /// @dev The secp256k1 group order, and the x coordinate of its generator (a valid r for any test).
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 constant HALF_N = N / 2;
    bytes32 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    Stream stream;
    address poster = makeAddr("poster");
    address relayer = makeAddr("relayer");
    address signer;
    uint256 signerKey;

    function setUp() public {
        stream = new Stream();
        (signer, signerKey) = makeAddrAndKey("signer");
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
        stream.post(p, NEVER);
    }

    /// @dev The EIP-712 digest of Post(root, deadline, seq) for the stream `s`, written out by hand.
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

    function compact(uint8 v, bytes32 s) internal pure returns (bytes32) {
        return bytes32(uint256(s) | (uint256(v - 27) << 255));
    }

    function signFor(address s, uint256 key, bytes memory p, uint48 deadline, uint48 seq) internal view returns (bytes32 r, bytes32 vs) {
        (uint8 v, bytes32 r_, bytes32 s_) = vm.sign(key, digestOf(s, RefBmt.root(p), deadline, seq));
        return (r_, compact(v, s_));
    }

    function sign(uint256 key, bytes memory p, uint48 deadline, uint48 seq) internal view returns (bytes32 r, bytes32 vs) {
        return signFor(address(stream), key, p, deadline, seq);
    }

    function postForAs(address sender, uint256 key, bytes memory p, uint48 deadline, uint48 seq) internal {
        (bytes32 r, bytes32 vs) = sign(key, p, deadline, seq);
        vm.prank(sender, sender);
        stream.postFor(p, deadline, seq, r, vs);
    }

    function countOf(address who) internal view returns (uint48 c) {
        (c,) = stream.poster(who);
    }

    function posterOf(uint256 index) internal view returns (address p) {
        (, p,,) = stream.batch(index);
    }

    // ---- vectors and fixtures

    function test_batchVector_root() public {
        string memory j = vm.readFile("../vectors/batch.json");
        postAs(poster, vm.parseJsonBytes(j, ".payload"));
        postForAs(relayer, signerKey, new bytes(4000), NEVER, 0);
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
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 0, r, vs);
        (bytes32 root,,,) = stream.batch(0);
        (bytes32 rootFor,,,) = stream.batch(1);
        assertEq(root, RefBmt.root(p));
        assertEq(rootFor, root);
    }

    // ---- who may send, and what

    function test_contractCallerRefused() public {
        Contract c = new Contract();
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        c.relay(stream, new bytes(4000), NEVER);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        c.relayFor(stream, new bytes(4000), NEVER, 0, r, vs);
    }

    function test_contractAsOriginRefused() public {
        Contract c = new Contract();
        vm.prank(address(c), address(c));
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.post(new bytes(4000), NEVER);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(address(c), address(c));
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.postFor(new bytes(4000), NEVER, 0, r, vs);
    }

    function test_contractUnderConstructionRefused() public {
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        new PostsWhileBeingBuilt(stream);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        new PostsForWhileBeingBuilt(stream, NEVER, 0, r, vs);
    }

    function test_delegatedKeyRefused() public {
        (address key, uint256 pk) = makeAddrAndKey("delegated");
        Contract impl = new Contract();
        vm.signAndAttachDelegation(address(impl), pk);
        assertGt(key.code.length, 0);
        vm.prank(key, key);
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.post(new bytes(4000), NEVER);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(key, key);
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.postFor(new bytes(4000), NEVER, 0, r, vs);
    }

    /// @dev The rule is about who sends. A signer is known by its signature alone, whatever its account holds.
    function test_delegatedKeyCanSign() public {
        (address key, uint256 pk) = makeAddrAndKey("delegated");
        Contract impl = new Contract();
        vm.signAndAttachDelegation(address(impl), pk);
        assertGt(key.code.length, 0);
        postForAs(relayer, pk, new bytes(4000), NEVER, 0);
        assertEq(posterOf(0), key);
    }

    function test_wrongSizesRefused() public {
        for (uint256 len = 3990; len <= 4010; len++) {
            if (len == 4000) continue;
            vm.prank(poster, poster);
            vm.expectRevert(Stream.BadPayload.selector);
            stream.post(new bytes(len), NEVER);
            vm.prank(poster, poster);
            vm.expectRevert(Stream.BadPayload.selector);
            stream.postFor(new bytes(len), NEVER, 0, GX, bytes32(uint256(1)));
        }
        assertEq(stream.count(), 0);
    }

    function test_nonCanonicalCalldataRefused() public {
        bytes memory p = new bytes(4000);
        bytes32 d = bytes32(uint256(NEVER));
        bytes memory good = abi.encodeCall(Stream.post, (p, NEVER));
        assertEq(good.length, 4100);
        // The payload moved one word on, with the offset word saying so: decodable, not canonical.
        bytes memory moved = bytes.concat(Stream.post.selector, bytes32(uint256(0x60)), d, bytes32(0), bytes32(uint256(4000)), p);
        // One trailing byte.
        bytes memory longer = bytes.concat(good, hex"00");
        // The right size with offset 0: only the offset check refuses it.
        bytes memory offsetZero = bytes.concat(Stream.post.selector, bytes32(0), d, bytes32(uint256(4000)), p);
        assertEq(offsetZero.length, 4100);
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

    function test_nonCanonicalCalldataRefused_postFor() public {
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        bytes memory good = abi.encodeCall(Stream.postFor, (p, NEVER, 0, r, vs));
        assertEq(good.length, 4196);
        bytes memory head = bytes.concat(bytes32(uint256(NEVER)), bytes32(0), r, vs);
        bytes memory moved = bytes.concat(Stream.postFor.selector, bytes32(uint256(0xc0)), head, bytes32(0), bytes32(uint256(4000)), p);
        bytes memory longer = bytes.concat(good, hex"00");
        bytes memory offsetZero = bytes.concat(Stream.postFor.selector, bytes32(0), head, bytes32(uint256(4000)), p);
        assertEq(offsetZero.length, 4196);
        // A post's input sent to postFor's selector, and the other way round: each is the wrong size for the other.
        bytes memory asPost = bytes.concat(Stream.post.selector, slice(good, 4, good.length - 4));
        bytes memory asPostFor = bytes.concat(Stream.postFor.selector, slice(abi.encodeCall(Stream.post, (p, NEVER)), 4, 4096));
        bytes[5] memory bad = [moved, longer, offsetZero, asPost, asPostFor];
        for (uint256 i = 0; i < 5; i++) {
            vm.prank(relayer, relayer);
            (bool ok,) = address(stream).call(bad[i]);
            assertFalse(ok);
        }
        assertEq(stream.count(), 0);
        vm.prank(relayer, relayer);
        (bool ok2,) = address(stream).call(good);
        assertTrue(ok2);
        assertEq(posterOf(0), signer);
    }

    /// @dev A deadline or seq word with anything above its 48 bits is refused, never read as its low 48 bits.
    function test_wideNumbersRefused() public {
        bytes memory p = new bytes(4000);
        uint48 deadline = uint48(block.timestamp + 100);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, deadline, 0);
        bytes memory forGood = abi.encodeCall(Stream.postFor, (p, deadline, 0, r, vs));
        bytes memory postGood = abi.encodeCall(Stream.post, (p, deadline));
        // Byte 25 of a word is the first one above a uint48.
        bytes memory wideDeadline = bytes.concat(forGood);
        wideDeadline[4 + 32 + 25] = 0x01;
        bytes memory wideSeq = bytes.concat(forGood);
        wideSeq[4 + 64 + 25] = 0x01;
        bytes memory widePost = bytes.concat(postGood);
        widePost[4 + 32 + 25] = 0x01;
        bytes memory topBit = bytes.concat(postGood);
        topBit[4 + 32] = 0x80;
        bytes[4] memory bad = [wideDeadline, wideSeq, widePost, topBit];
        for (uint256 i = 0; i < 4; i++) {
            vm.prank(relayer, relayer);
            (bool ok,) = address(stream).call(bad[i]);
            assertFalse(ok);
        }
        assertEq(stream.count(), 0);
        vm.prank(relayer, relayer);
        (bool ok2,) = address(stream).call(forGood);
        assertTrue(ok2);
    }

    // ---- the deadline

    function test_deadline_post() public {
        vm.warp(1_900_000_000);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.Expired.selector);
        stream.post(new bytes(4000), 1_899_999_999);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.Expired.selector);
        stream.post(new bytes(4000), 0);
        // The deadline is the last second a batch may land.
        vm.prank(poster, poster);
        stream.post(new bytes(4000), 1_900_000_000);
        vm.prank(poster, poster);
        stream.post(new bytes(4000), 1_900_000_001);
        assertEq(stream.count(), 2);
    }

    function test_deadline_postFor() public {
        vm.warp(1_900_000_000);
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, 1_899_999_999, 0);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.Expired.selector);
        stream.postFor(p, 1_899_999_999, 0, r, vs);
        postForAs(relayer, signerKey, p, 1_900_000_000, 0);
        // A signed batch waits until its deadline and not a second longer.
        (r, vs) = sign(signerKey, p, 1_900_000_050, 1);
        vm.warp(1_900_000_051);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.Expired.selector);
        stream.postFor(p, 1_900_000_050, 1, r, vs);
        vm.warp(1_900_000_050);
        vm.prank(relayer, relayer);
        stream.postFor(p, 1_900_000_050, 1, r, vs);
        assertEq(countOf(signer), 2);
    }

    // ---- signed batches

    function test_digestIsEip712() public view {
        bytes32 root = keccak256("a root");
        uint48 deadline = 1_900_000_600;
        uint48 seq = 7;
        string memory json = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Post":[{"name":"root","type":"bytes32"},{"name":"deadline","type":"uint48"},{"name":"seq","type":"uint48"}]},',
            '"primaryType":"Post","domain":{"name":"Receipt Pool","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(stream)),
            '"},"message":{"root":"',
            vm.toString(root),
            '","deadline":',
            vm.toString(uint256(deadline)),
            ',"seq":',
            vm.toString(uint256(seq)),
            "}}"
        );
        assertEq(digestOf(address(stream), root, deadline, seq), vm.eip712HashTypedData(json));
    }

    function test_postFor_posterIsTheSigner() public {
        vm.warp(1_900_000_000);
        vm.roll(42);
        bytes memory p = payloadOf(keccak256("for"), 0);
        bytes32 root = RefBmt.root(p);
        bytes32 acc = keccak256(abi.encode(bytes32(0), root, signer, uint48(1_900_000_000), uint48(42)));
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.expectEmit(true, true, true, true, address(stream));
        emit Stream.Posted(0, signer, root, acc);
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 0, r, vs);
        (bytes32 root_, address poster_, uint48 time, uint48 bn) = stream.batch(0);
        assertEq(root_, root);
        assertEq(poster_, signer);
        assertEq(time, 1_900_000_000);
        assertEq(bn, 42);
        // Who sent it is not kept anywhere.
        assertEq(countOf(signer), 1);
        assertEq(countOf(relayer), 0);
    }

    function test_post_event() public {
        vm.warp(1_900_000_000);
        vm.roll(42);
        bytes memory p = payloadOf(keccak256("event"), 0);
        bytes32 root = RefBmt.root(p);
        vm.expectEmit(true, true, true, true, address(stream));
        emit Stream.Posted(0, poster, root, keccak256(abi.encode(bytes32(0), root, poster, uint48(1_900_000_000), uint48(42))));
        postAs(poster, p);
    }

    function test_postFor_landsOnce() public {
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 0, r, vs);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 0, r, vs);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 0, r, vs);
        assertEq(stream.count(), 1);
    }

    function test_postFor_seqIsTheSignersCount() public {
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 1, r, vs);
        // Other posters' batches do not move a signer's count.
        postAs(poster, p);
        postAs(relayer, p);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 1, r, vs);
        postForAs(relayer, signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 1, r, vs);
        // A freshly signed batch with a used number is refused as well.
        (r, vs) = sign(signerKey, p, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 1, r, vs);
        assertEq(countOf(signer), 2);
    }

    function test_postFor_inTheOrderSigned() public {
        bytes memory p0 = payloadOf(keccak256("order"), 0);
        bytes memory p1 = payloadOf(keccak256("order"), 1);
        (bytes32 r0, bytes32 vs0) = sign(signerKey, p0, NEVER, 0);
        (bytes32 r1, bytes32 vs1) = sign(signerKey, p1, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p1, NEVER, 1, r1, vs1);
        vm.prank(relayer, relayer);
        stream.postFor(p0, NEVER, 0, r0, vs0);
        vm.prank(relayer, relayer);
        stream.postFor(p1, NEVER, 1, r1, vs1);
        (bytes32 a,,,) = stream.batch(0);
        (bytes32 b,,,) = stream.batch(1);
        assertEq(a, RefBmt.root(p0));
        assertEq(b, RefBmt.root(p1));
    }

    /// @dev The signer's way out of a signed batch nobody has sent: post something itself.
    function test_postFor_ownPostCancelsASignedOne() public {
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        postAs(signer, payloadOf(keccak256("own"), 0));
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, NEVER, 0, r, vs);
        assertEq(countOf(signer), 1);
        // And the count it signs next is one count for both ways of posting.
        postForAs(relayer, signerKey, p, NEVER, 1);
        postAs(signer, p);
        postForAs(relayer, signerKey, p, NEVER, 3);
        assertEq(countOf(signer), 4);
    }

    function test_postFor_bothParities() public {
        bool[2] memory seen;
        for (uint48 d = 1; !(seen[0] && seen[1]); d++) {
            bytes memory p = payloadOf(keccak256("parity"), d);
            uint48 seq = countOf(signer);
            (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER - d, seq);
            uint256 parity = uint256(vs) >> 255;
            if (seen[parity]) continue;
            seen[parity] = true;
            vm.prank(relayer, relayer);
            stream.postFor(p, NEVER - d, seq, r, vs);
            assertEq(posterOf(seq), signer);
        }
        assertEq(countOf(signer), 2);
    }

    function test_postFor_badSignaturesRefused() public {
        bytes memory p = new bytes(4000);
        bytes32 one = bytes32(uint256(1));
        bytes32[2][6] memory bad = [
            [bytes32(0), bytes32(0)],
            [GX, bytes32(0)],
            [bytes32(0), one],
            [bytes32(N), one],
            // s one above half the order, with either parity.
            [GX, bytes32(HALF_N + 1)],
            [GX, bytes32((HALF_N + 1) | (1 << 255))]
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.prank(relayer, relayer);
            vm.expectRevert(Stream.BadSignature.selector);
            stream.postFor(p, NEVER, 0, bad[i][0], bad[i][1]);
        }
        assertEq(stream.count(), 0);
    }

    /// @dev s at exactly half the order is the highest allowed: the batch lands, under the key those numbers give.
    function test_postFor_sAtHalfTheOrderCounts() public {
        bytes memory p = new bytes(4000);
        address who = ecrecover(digestOf(address(stream), RefBmt.root(p), NEVER, 0), 27, GX, bytes32(HALF_N));
        assertTrue(who != address(0));
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 0, GX, bytes32(HALF_N));
        assertEq(posterOf(0), who);
    }

    /// @dev Every signature has a twin (n - s, the other parity) that plain recovery accepts. The compact form has no
    /// room for it: its top bit reads as the parity, so the twin never counts for the signer.
    function test_postFor_twinSignatureNeverCounts() public {
        bytes memory p = new bytes(4000);
        bytes32 digest = digestOf(address(stream), RefBmt.root(p), NEVER, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        bytes32 twin = bytes32(N - uint256(s));
        assertEq(ecrecover(digest, v == 27 ? 28 : 27, r, twin), signer);
        bytes32[2] memory forms = [twin, bytes32(uint256(twin) ^ (1 << 255))];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(relayer, relayer);
            (bool ok,) = address(stream).call(abi.encodeCall(Stream.postFor, (p, NEVER, 0, r, forms[i])));
            ok;
            assertEq(countOf(signer), 0);
        }
    }

    /// @dev Change anything a signature covers, or the signature, and the batch is refused or lands under some
    /// other key: never under the signer.
    function testFuzz_postFor_changedNeverCountsForSigner(uint8 what, uint256 at, uint48 other) public {
        vm.warp(1_900_000_000);
        bytes memory p = payloadOf(keccak256("changed"), 0);
        uint48 deadline = 1_900_000_600;
        uint48 seq = 0;
        (bytes32 r, bytes32 vs) = sign(signerKey, p, deadline, seq);
        bytes memory q = bytes.concat(p);
        uint48 deadline2 = deadline;
        uint48 seq2 = seq;
        bytes32 r2 = r;
        bytes32 vs2 = vs;
        what = what % 5;
        if (what == 0) {
            q[at % 4000] = bytes1(uint8(q[at % 4000]) ^ uint8(1 << (at % 8)));
        } else if (what == 1) {
            vm.assume(other != deadline);
            deadline2 = other;
        } else if (what == 2) {
            vm.assume(other != seq);
            seq2 = other;
        } else if (what == 3) {
            r2 = bytes32(uint256(r) ^ (1 << (at % 256)));
        } else {
            vs2 = bytes32(uint256(vs) ^ (1 << (at % 256)));
        }
        vm.prank(relayer, relayer);
        (bool ok,) = address(stream).call(abi.encodeCall(Stream.postFor, (q, deadline2, seq2, r2, vs2)));
        assertEq(countOf(signer), 0);
        if (ok) assertTrue(posterOf(0) != signer);
        // The batch as signed still lands.
        uint256 before = stream.count();
        vm.prank(relayer, relayer);
        stream.postFor(p, deadline, seq, r, vs);
        assertEq(posterOf(before), signer);
    }

    function test_postFor_anotherStreamOrChainNeverCounts() public {
        bytes memory p = new bytes(4000);
        Stream other = new Stream();
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        (bool ok,) = address(other).call(abi.encodeCall(Stream.postFor, (p, NEVER, 0, r, vs)));
        ok;
        (uint48 c,) = other.poster(signer);
        assertEq(c, 0);
        uint256 home = block.chainid;
        vm.chainId(home + 1);
        vm.prank(relayer, relayer);
        (ok,) = address(stream).call(abi.encodeCall(Stream.postFor, (p, NEVER, 0, r, vs)));
        assertEq(countOf(signer), 0);
        vm.chainId(home);
        vm.prank(relayer, relayer);
        stream.postFor(p, NEVER, 0, r, vs);
        assertEq(countOf(signer), 1);
    }

    // ---- each poster's own list, against a model written plainly

    struct Model {
        bytes32[] roots;
        address[] posters;
        uint48[] times;
        uint48[] blocks;
        bytes32 acc;
        address[4] who;
        uint256[4] keys;
        uint48[][4] own;
        bytes26[4] accOf;
        uint48[4] counts;
    }

    /// forge-config: default.fuzz.runs = 96
    function testFuzz_ownListsMatchModel(bytes32 seed) public {
        uint256 n = 16;
        Model memory m;
        m.roots = new bytes32[](n);
        m.posters = new address[](n);
        m.times = new uint48[](n);
        m.blocks = new uint48[](n);
        for (uint256 a = 0; a < 4; a++) {
            (m.who[a], m.keys[a]) = makeAddrAndKey(string.concat("poster ", vm.toString(a)));
            m.own[a] = new uint48[](n);
        }
        uint256 time = 1_900_000_000;
        uint256 blockNumber = 30_000_000;
        for (uint256 i = 0; i < n; i++) {
            uint256 x = uint256(keccak256(abi.encode(seed, "step", i)));
            // The first poster gets most batches, so its list runs over several storage words.
            uint256 a = x % 8 < 5 ? 0 : x % 8 - 4;
            // Often the same block and second as the batch before.
            time += (x >> 8) % 3 == 0 ? 0 : (x >> 16) % 600;
            blockNumber += (x >> 32) % 3;
            vm.warp(time);
            vm.roll(blockNumber);
            bytes memory p = payloadOf(seed, i);
            bytes32 root = RefBmt.root(p);
            m.acc = keccak256(abi.encode(m.acc, root, m.who[a], uint48(time), uint48(blockNumber)));
            vm.expectEmit(true, true, true, true, address(stream));
            emit Stream.Posted(i, m.who[a], root, m.acc);
            if ((x >> 40) % 2 == 0) {
                vm.prank(m.who[a], m.who[a]);
                stream.post(p, uint48(time));
            } else {
                postForAs(relayer, m.keys[a], p, uint48(time + (x >> 48) % 100), m.counts[a]);
            }
            m.roots[i] = root;
            m.posters[i] = m.who[a];
            m.times[i] = uint48(time);
            m.blocks[i] = uint48(blockNumber);
            m.own[a][m.counts[a]] = uint48(i);
            m.accOf[a] = bytes26(keccak256(abi.encode(bytes32(m.accOf[a]), i, root, uint48(time), uint48(blockNumber))));
            m.counts[a]++;
            (uint48 c, bytes26 mine) = stream.poster(m.who[a]);
            assertEq(c, m.counts[a], "count after a post");
            assertEq(mine, m.accOf[a], "fingerprint after a post");
        }
        bytes memory all = checkWholeStream(m, n);
        address[] memory asked = new address[](5);
        for (uint256 a = 0; a < 4; a++) asked[a] = m.who[a];
        asked[4] = relayer;
        uint48[] memory counts = stream.countsOf(asked);
        assertEq(counts.length, 5);
        assertEq(counts[4], 0);
        uint256 sum;
        for (uint256 a = 0; a < 4; a++) {
            sum += m.counts[a];
            assertEq(counts[a], m.counts[a]);
            checkOwnList(m, a, all);
            checkOwnPage(m, a, all, seed);
        }
        assertEq(sum, n);
    }

    function checkWholeStream(Model memory m, uint256 n) internal view returns (bytes memory all) {
        (uint256 total, bytes32 acc) = stream.head();
        assertEq(total, n);
        assertEq(acc, m.acc);
        all = stream.records(0, n);
        for (uint256 i = 0; i < n; i++) {
            (bytes32 root, address poster_, uint48 t, uint48 b) = stream.batch(i);
            assertEq(root, m.roots[i]);
            assertEq(poster_, m.posters[i]);
            assertEq(t, m.times[i]);
            assertEq(b, m.blocks[i]);
            assertEq(slice(all, 64 * i, 64), abi.encodePacked(root, poster_, t, b));
        }
    }

    function checkOwnList(Model memory m, uint256 a, bytes memory all) internal view {
        uint48 c = m.counts[a];
        (uint48 c2, bytes26 mine) = stream.poster(m.who[a]);
        assertEq(c2, c);
        assertEq(mine, m.accOf[a]);
        uint48[] memory whole = stream.indexesOf(m.who[a], 0, c);
        assertEq(whole.length, c);
        uint256[] memory wanted = new uint256[](c);
        bytes memory expected;
        for (uint256 k = 0; k < c; k++) {
            assertEq(whole[k], m.own[a][k]);
            assertEq(posterOf(whole[k]), m.who[a]);
            wanted[k] = whole[k];
            expected = bytes.concat(expected, slice(all, 64 * uint256(whole[k]), 64));
        }
        assertEq(stream.batches(wanted), expected);
        (uint48[] memory again, bytes memory wholeRecs) = stream.ownRecords(m.who[a], 0, c);
        assertEq(again.length, c);
        assertEq(wholeRecs, expected);
    }

    /// @dev Any page of the list, and the records beside it, are the same answers cut differently.
    function checkOwnPage(Model memory m, uint256 a, bytes memory all, bytes32 seed) internal view {
        uint48 c = m.counts[a];
        uint48 from = uint48(uint256(keccak256(abi.encode(seed, "from", a))) % (uint256(c) + 1));
        uint48 len = uint48(uint256(keccak256(abi.encode(seed, "len", a))) % (uint256(c - from) + 1));
        uint48[] memory page = stream.indexesOf(m.who[a], from, len);
        (uint48[] memory page2, bytes memory recs) = stream.ownRecords(m.who[a], from, len);
        assertEq(page.length, len);
        assertEq(page2.length, len);
        assertEq(recs.length, 64 * uint256(len));
        for (uint256 k = 0; k < len; k++) {
            assertEq(page[k], m.own[a][from + k]);
            assertEq(page2[k], page[k]);
            assertEq(slice(recs, 64 * k, 64), slice(all, 64 * uint256(page[k]), 64));
        }
    }

    function test_firstBatchIsIndexZeroOfItsPoster() public {
        postAs(poster, new bytes(4000));
        uint48[] memory mine = stream.indexesOf(poster, 0, 1);
        assertEq(mine[0], 0);
        postAs(relayer, new bytes(4000));
        postAs(poster, new bytes(4000));
        mine = stream.indexesOf(poster, 0, 2);
        assertEq(mine[0], 0);
        assertEq(mine[1], 2);
        assertEq(stream.indexesOf(relayer, 0, 1)[0], 1);
    }

    /// @dev A poster's list keeps five indexes to a storage word: every position of a word, the step from one word
    /// to the next, and a neighbour's list in between, read whole and from every starting point.
    function test_ownListAcrossStorageWords() public {
        uint48[] memory mine = new uint48[](13);
        uint48[] memory theirs = new uint48[](26);
        uint256 total;
        uint256 other;
        for (uint256 k = 0; k < 13; k++) {
            // One, two or three batches of the other poster between this poster's.
            for (uint256 j = 0; j <= k % 3; j++) {
                theirs[other++] = uint48(total++);
                postAs(relayer, new bytes(4000));
            }
            mine[k] = uint48(total++);
            if (k % 2 == 0) postAs(signer, new bytes(4000));
            else postForAs(relayer, signerKey, new bytes(4000), NEVER, uint48(k));
            // The list so far, after every batch.
            uint48[] memory soFar = stream.indexesOf(signer, 0, uint48(k + 1));
            for (uint256 i = 0; i <= k; i++) assertEq(soFar[i], mine[i]);
        }
        assertEq(countOf(signer), 13);
        for (uint48 from = 0; from <= 13; from++) {
            for (uint48 len = 0; from + len <= 13; len++) {
                uint48[] memory page = stream.indexesOf(signer, from, len);
                (uint48[] memory page2, bytes memory recs) = stream.ownRecords(signer, from, len);
                assertEq(page.length, len);
                assertEq(page2.length, len);
                for (uint256 i = 0; i < len; i++) {
                    assertEq(page[i], mine[from + i]);
                    assertEq(page2[i], mine[from + i]);
                    assertEq(address(bytes20(slice(recs, 64 * i + 32, 20))), signer);
                }
            }
        }
        uint48[] memory all = stream.indexesOf(relayer, 0, uint48(other));
        for (uint256 i = 0; i < other; i++) {
            assertEq(all[i], theirs[i]);
            assertEq(posterOf(all[i]), relayer);
        }
    }

    function test_batchesInTheOrderAsked() public {
        for (uint256 k = 0; k < 3; k++) postAs(poster, payloadOf(keccak256("asked"), k));
        bytes memory all = stream.records(0, 3);
        uint256[] memory asked = new uint256[](4);
        asked[0] = 2;
        asked[1] = 0;
        asked[2] = 2;
        asked[3] = 1;
        bytes memory got = stream.batches(asked);
        assertEq(got, bytes.concat(slice(all, 128, 64), slice(all, 0, 64), slice(all, 128, 64), slice(all, 64, 64)));
        assertEq(stream.batches(new uint256[](0)).length, 0);
        asked[3] = 3;
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.batches(asked);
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

    function test_ownListBounds() public {
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.indexesOf(poster, 0, 1);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.ownRecords(poster, 0, 1);
        assertEq(stream.indexesOf(poster, 0, 0).length, 0);
        // Another poster's batches do not widen this poster's range.
        postAs(relayer, new bytes(4000));
        postAs(relayer, new bytes(4000));
        postAs(relayer, new bytes(4000));
        postAs(poster, new bytes(4000));
        postAs(poster, new bytes(4000));
        uint48[3][4] memory bad = [[uint48(0), 3, 0], [uint48(3), 0, 0], [uint48(1), 2, 0], [uint48(1), type(uint48).max, 0]];
        for (uint256 i = 0; i < 4; i++) {
            vm.expectRevert(Stream.OutOfRange.selector);
            stream.indexesOf(poster, bad[i][0], bad[i][1]);
            vm.expectRevert(Stream.OutOfRange.selector);
            stream.ownRecords(poster, bad[i][0], bad[i][1]);
        }
        assertEq(stream.indexesOf(poster, 2, 0).length, 0);
        (uint48[] memory none, bytes memory noRecs) = stream.ownRecords(poster, 2, 0);
        assertEq(none.length, 0);
        assertEq(noRecs.length, 0);
        assertEq(stream.indexesOf(poster, 1, 1)[0], 4);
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
        (uint48 c, bytes26 mine) = stream.poster(poster);
        assertEq(c, 1);
        assertEq(mine, bytes26(keccak256(abi.encode(bytes32(0), uint256(0), root, time, bn))));
    }

    // ---- gas: never depends on content; measured against the calldata floor

    /// @dev Gas used inside the stream's frame, with its account and storage cold as at the start of a transaction
    /// (a real transaction's `to` is warm, so this is the execution gas it pays).
    function measure(address sender, bytes memory data) internal returns (uint256) {
        vm.cool(address(stream));
        vm.prank(sender, sender);
        (bool ok,) = address(stream).call(data);
        assertTrue(ok);
        return vm.lastCallGas().gasTotalUsed;
    }

    function postData(bytes memory p) internal pure returns (bytes memory) {
        return abi.encodeCall(Stream.post, (p, 1_900_000_600));
    }

    function postForData(bytes memory p) internal view returns (bytes memory) {
        uint48 seq = countOf(signer);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, 1_900_000_600, seq);
        return abi.encodeCall(Stream.postFor, (p, 1_900_000_600, seq, r, vs));
    }

    function testFuzz_executionGasIndependentOfContent(bytes32 a, bytes32 b) public {
        vm.warp(1_900_000_000);
        postAs(poster, payloadOf(a, 9));
        postAs(signer, payloadOf(a, 10));
        bytes memory pb = payloadOf(b, 2);
        for (uint256 i = 0; i < 400; i++) pb[i * 7] = 0;
        uint256 snap = vm.snapshotState();
        uint256 ga = measure(poster, postData(payloadOf(a, 1)));
        vm.revertToState(snap);
        uint256 gb = measure(poster, postData(pb));
        assertEq(ga, gb);
        vm.revertToState(snap);
        ga = measure(relayer, postForData(payloadOf(a, 1)));
        vm.revertToState(snap);
        gb = measure(relayer, postForData(pb));
        assertEq(ga, gb);
    }

    /// @dev What a transaction with this input pays before any execution, and the least it can pay (EIP-7623).
    function floorOf(bytes memory data) internal pure returns (uint256 standard, uint256 floor_) {
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) if (data[i] == 0) zeros++;
        uint256 nonzero = data.length - zeros;
        standard = 21000 + 16 * nonzero + 4 * zeros;
        floor_ = 21000 + 10 * (4 * nonzero + zeros);
    }

    /// @dev What a transaction pays for this call, and how far that is over the floor (0 = the floor alone). Only
    /// under `isolate`, where each call is a transaction of its own and the figure is the whole transaction's gas
    /// (it matched Base Sepolia's receipts to within the input's zero bytes, 12-14). Without it, a word this test
    /// wrote earlier counts as already changed and each update reads 2,800 gas cheaper than a real one.
    function paid(string memory what, address sender, bytes memory data) internal returns (uint256 over) {
        (, uint256 floor_) = floorOf(data);
        vm.prank(sender, sender);
        (bool ok,) = address(stream).call(data);
        assertTrue(ok);
        uint256 total = vm.lastCallGas().gasTotalUsed;
        assertGe(total, floor_, "run this test under isolate");
        over = total - floor_;
        console.log(what);
        console.log("  input bytes", data.length, "floor", floor_);
        console.log("  pays", total, "over the floor by", over);
    }

    /// forge-config: default.isolate = true
    function test_gasAgainstCalldataFloor() public {
        vm.warp(1_900_000_000);
        bytes32 seed = keccak256("floor");
        // Someone else's batch first, so that no index below is 0 (a stored 0 leaves its word empty).
        postAs(makeAddr("an earlier poster"), payloadOf(seed, 99));
        for (uint256 k = 0; k < 11; k++) {
            uint256 over = paid(string.concat("post, the poster's batch ", vm.toString(k)), poster, postData(payloadOf(seed, k)));
            // Four in five pay the floor alone; the fifth takes a new word for the poster's list.
            if (k % 5 != 0) assertEq(over, 0);
            else if (k != 0) assertLt(over, 7_000);
            else assertLt(over, 25_000);
        }
        for (uint256 k = 0; k < 11; k++) {
            uint256 over = paid(string.concat("postFor, the signer's batch ", vm.toString(k)), relayer, postForData(payloadOf(seed, 20 + k)));
            if (k % 5 != 0) assertEq(over, 0);
            else if (k != 0) assertLt(over, 9_500);
            else assertLt(over, 27_500);
        }
    }

    function slice(bytes memory b, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[start + i];
    }
}
