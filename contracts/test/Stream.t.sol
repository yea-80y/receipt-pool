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

    function relayFor(Stream s, bytes calldata p, address who, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs) external {
        s.postFor(p, who, deadline, seq, r, vs);
    }
}

/// @dev While its constructor runs a contract has no code yet: only the origin check refuses it.
contract PostsWhileBeingBuilt {
    constructor(Stream s) {
        s.post(new bytes(4000), type(uint48).max);
    }
}

contract PostsForWhileBeingBuilt {
    constructor(Stream s, address who, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs) {
        s.postFor(new bytes(4000), who, deadline, seq, r, vs);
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
        stream.postFor(p, vm.addr(key), deadline, seq, r, vs);
    }

    function countOf(address who) internal view returns (uint48 c) {
        (c,) = stream.headOf(who);
    }

    function fingerprintOf(address who) internal view returns (bytes26 f) {
        (, f) = stream.headOf(who);
    }

    /// @dev A record's second word built from its fields by concatenation, not by the shifts the stream uses.
    function metaOf(address who, uint48 time, uint48 blockNumber) internal pure returns (bytes32) {
        return bytes32(abi.encodePacked(who, time, blockNumber));
    }

    /// @dev One step of a poster's fingerprint: the first 26 bytes of keccak256 over the fingerprint before as a
    /// word, the batch's stream index, and its 64-byte record.
    function nextFingerprint(bytes26 before, uint256 index, bytes32 root, bytes32 meta) internal pure returns (bytes26) {
        return bytes26(keccak256(abi.encode(bytes32(before), index, root, meta)));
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
        stream.postFor(p, signer, NEVER, 0, r, vs);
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
        c.relayFor(stream, new bytes(4000), signer, NEVER, 0, r, vs);
    }

    function test_contractAsOriginRefused() public {
        Contract c = new Contract();
        vm.prank(address(c), address(c));
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.post(new bytes(4000), NEVER);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(address(c), address(c));
        vm.expectRevert(Stream.NotPlainKey.selector);
        stream.postFor(new bytes(4000), signer, NEVER, 0, r, vs);
    }

    function test_contractUnderConstructionRefused() public {
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        new PostsWhileBeingBuilt(stream);
        (bytes32 r, bytes32 vs) = sign(signerKey, new bytes(4000), NEVER, 0);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.NotPlainKey.selector);
        new PostsForWhileBeingBuilt(stream, signer, NEVER, 0, r, vs);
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
        stream.postFor(new bytes(4000), signer, NEVER, 0, r, vs);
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
            stream.postFor(new bytes(len), signer, NEVER, 0, GX, bytes32(uint256(1)));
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
        bytes memory good = abi.encodeCall(Stream.postFor, (p, signer, NEVER, 0, r, vs));
        assertEq(good.length, 4228);
        // Six head words (the offset 0xc0, then poster, deadline, seq, r, vs), the length word at byte 196 and the
        // payload from byte 228: the layout the cases below are cut from, checked against the encoder.
        bytes memory head = bytes.concat(bytes32(uint256(uint160(signer))), bytes32(uint256(NEVER)), bytes32(0), r, vs);
        assertEq(bytes.concat(Stream.postFor.selector, bytes32(uint256(0xc0)), head, bytes32(uint256(4000)), p), good);
        bytes memory moved = bytes.concat(Stream.postFor.selector, bytes32(uint256(0xe0)), head, bytes32(0), bytes32(uint256(4000)), p);
        bytes memory longer = bytes.concat(good, hex"00");
        bytes memory offsetZero = bytes.concat(Stream.postFor.selector, bytes32(0), head, bytes32(uint256(4000)), p);
        assertEq(offsetZero.length, 4228);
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
        bytes memory forGood = abi.encodeCall(Stream.postFor, (p, signer, deadline, 0, r, vs));
        bytes memory postGood = abi.encodeCall(Stream.post, (p, deadline));
        // Byte 25 of a word is the first one above a uint48. postFor's head words: offset, poster, deadline, seq.
        bytes memory wideDeadline = bytes.concat(forGood);
        wideDeadline[4 + 64 + 25] = 0x01;
        bytes memory wideSeq = bytes.concat(forGood);
        wideSeq[4 + 96 + 25] = 0x01;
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
        // A poster word with anything in its top 12 bytes is refused, never read as the address below them, though
        // the signature is good for that address.
        for (uint256 i = 0; i < 12; i++) {
            for (uint256 j = 0; j < 2; j++) {
                bytes memory widePoster = bytes.concat(forGood);
                assertEq(widePoster[4 + 32 + i], bytes1(0));
                widePoster[4 + 32 + i] = j == 0 ? bytes1(0x01) : bytes1(0x80);
                vm.prank(relayer, relayer);
                (bool ok,) = address(stream).call(widePoster);
                assertFalse(ok);
            }
        }
        assertEq(stream.count(), 0);
        vm.prank(relayer, relayer);
        (bool ok2,) = address(stream).call(forGood);
        assertTrue(ok2);
        assertEq(posterOf(0), signer);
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
        stream.postFor(p, signer, 1_899_999_999, 0, r, vs);
        postForAs(relayer, signerKey, p, 1_900_000_000, 0);
        // A signed batch waits until its deadline and not a second longer.
        (r, vs) = sign(signerKey, p, 1_900_000_050, 1);
        vm.warp(1_900_000_051);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.Expired.selector);
        stream.postFor(p, signer, 1_900_000_050, 1, r, vs);
        vm.warp(1_900_000_050);
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, 1_900_000_050, 1, r, vs);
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

    function test_postFor_recordAndEvent() public {
        vm.warp(1_900_000_000);
        vm.roll(42);
        bytes memory p = payloadOf(keccak256("for"), 0);
        bytes32 root = RefBmt.root(p);
        bytes32 acc = keccak256(abi.encode(bytes32(0), root, signer, uint48(1_900_000_000), uint48(42)));
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.expectEmit(true, true, true, true, address(stream));
        emit Stream.Posted(0, signer, root, acc);
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, NEVER, 0, r, vs);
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
        stream.postFor(p, signer, NEVER, 0, r, vs);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        vm.prank(poster, poster);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        assertEq(stream.count(), 1);
    }

    /// @dev BadSeq says one thing only: the signature is the poster's, the number is not its count. Every signature
    /// here is the signer's, so a number above the count and one below it are each refused for the number alone.
    function test_postFor_seqIsTheSignersCount() public {
        bytes memory p = new bytes(4000);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, signer, NEVER, 1, r, vs);
        // Other posters' batches do not move a signer's count.
        postAs(poster, p);
        postAs(relayer, p);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, signer, NEVER, 1, r, vs);
        postForAs(relayer, signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, NEVER, 1, r, vs);
        // A freshly signed batch with a used number is refused as well.
        (r, vs) = sign(signerKey, p, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p, signer, NEVER, 1, r, vs);
        assertEq(countOf(signer), 2);
    }

    function test_postFor_inTheOrderSigned() public {
        bytes memory p0 = payloadOf(keccak256("order"), 0);
        bytes memory p1 = payloadOf(keccak256("order"), 1);
        (bytes32 r0, bytes32 vs0) = sign(signerKey, p0, NEVER, 0);
        (bytes32 r1, bytes32 vs1) = sign(signerKey, p1, NEVER, 1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(p1, signer, NEVER, 1, r1, vs1);
        vm.prank(relayer, relayer);
        stream.postFor(p0, signer, NEVER, 0, r0, vs0);
        vm.prank(relayer, relayer);
        stream.postFor(p1, signer, NEVER, 1, r1, vs1);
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
        stream.postFor(p, signer, NEVER, 0, r, vs);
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
            stream.postFor(p, signer, NEVER - d, seq, r, vs);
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
        // Refused whoever is named, and above all when the key named is address 0, which is what a failed recovery
        // reads as.
        address[2] memory named = [signer, address(0)];
        for (uint256 i = 0; i < bad.length; i++) {
            for (uint256 j = 0; j < 2; j++) {
                vm.prank(relayer, relayer);
                vm.expectRevert(Stream.BadSignature.selector);
                stream.postFor(p, named[j], NEVER, 0, bad[i][0], bad[i][1]);
            }
        }
        assertEq(stream.count(), 0);
        assertEq(countOf(address(0)), 0);
    }

    /// @dev s at exactly half the order is the highest allowed: the batch lands, under the key those numbers give.
    function test_postFor_sAtHalfTheOrderCounts() public {
        bytes memory p = new bytes(4000);
        address who = ecrecover(digestOf(address(stream), RefBmt.root(p), NEVER, 0), 27, GX, bytes32(HALF_N));
        assertTrue(who != address(0));
        vm.prank(relayer, relayer);
        stream.postFor(p, who, NEVER, 0, GX, bytes32(HALF_N));
        assertEq(posterOf(0), who);
    }

    /// @dev One above half the order is refused even for the very key plain recovery gives for it: the rule is on
    /// s itself, not a side effect of the poster check. (This s still fits under the compact form's parity bit.)
    function test_postFor_sAboveHalfTheOrderRefused() public {
        bytes memory p = new bytes(4000);
        bytes32 high = bytes32(HALF_N + 1);
        assertLt(uint256(high), 1 << 255);
        address who = ecrecover(digestOf(address(stream), RefBmt.root(p), NEVER, 0), 27, GX, high);
        assertTrue(who != address(0));
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, who, NEVER, 0, GX, high);
        assertEq(stream.count(), 0);
        assertEq(countOf(who), 0);
    }

    /// @dev Every signature has a twin (n - s, the other parity) that plain recovery accepts. The compact form has no
    /// room for it: its top bit reads as the parity, so either way of writing the twin recovers some other key, or
    /// none, and is refused for the signer it was meant to pass for. Nothing lands.
    function test_postFor_twinSignatureRefused() public {
        bytes memory p = new bytes(4000);
        bytes32 digest = digestOf(address(stream), RefBmt.root(p), NEVER, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        bytes32 twin = bytes32(N - uint256(s));
        assertEq(ecrecover(digest, v == 27 ? 28 : 27, r, twin), signer);
        bytes32[2] memory forms = [twin, bytes32(uint256(twin) ^ (1 << 255))];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(relayer, relayer);
            vm.expectRevert(Stream.BadSignature.selector);
            stream.postFor(p, signer, NEVER, 0, r, forms[i]);
        }
        assertEq(stream.count(), 0);
        assertEq(countOf(signer), 0);
        assertEq(fingerprintOf(signer), bytes26(0));
        // The signature as made still lands.
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, NEVER, 0, r, compact(v, s));
        assertEq(posterOf(0), signer);
    }

    /// @dev Change anything a signature covers, or the signature, and the batch is refused for the signer it names:
    /// BadSignature, or Expired first for a deadline moved into the past. Nothing lands, under the signer or any
    /// other key, and the signer's head does not move.
    function testFuzz_postFor_changedIsRefused(uint8 what, uint256 at, uint48 other) public {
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
        bytes4 expected = Stream.BadSignature.selector;
        what = what % 5;
        if (what == 0) {
            q[at % 4000] = bytes1(uint8(q[at % 4000]) ^ uint8(1 << (at % 8)));
        } else if (what == 1) {
            vm.assume(other != deadline);
            deadline2 = other;
            if (other < block.timestamp) expected = Stream.Expired.selector;
        } else if (what == 2) {
            vm.assume(other != seq);
            seq2 = other;
        } else if (what == 3) {
            r2 = bytes32(uint256(r) ^ (1 << (at % 256)));
        } else {
            vs2 = bytes32(uint256(vs) ^ (1 << (at % 256)));
        }
        vm.prank(relayer, relayer);
        vm.expectRevert(expected);
        stream.postFor(q, signer, deadline2, seq2, r2, vs2);
        assertEq(stream.count(), 0);
        assertEq(countOf(signer), 0);
        assertEq(fingerprintOf(signer), bytes26(0));
        // The batch as signed still lands.
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, deadline, seq, r, vs);
        assertEq(posterOf(0), signer);
    }

    /// @dev A signature names its stream and its chain: made for stream B, or for this stream on chain B, it is not
    /// the signer's signature here, and naming the signer is refused.
    function test_postFor_anotherStreamOrChainRefused() public {
        bytes memory p = new bytes(4000);
        Stream other = new Stream();
        (bytes32 r, bytes32 vs) = signFor(address(other), signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        uint256 home = block.chainid;
        vm.chainId(home + 1);
        (r, vs) = sign(signerKey, p, NEVER, 0);
        vm.chainId(home);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        assertEq(stream.count(), 0);
        assertEq(countOf(signer), 0);
        assertEq(fingerprintOf(signer), bytes26(0));
        // Made for this stream on this chain, it lands, here and nowhere else.
        (r, vs) = sign(signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        other.postFor(p, signer, NEVER, 0, r, vs);
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        assertEq(countOf(signer), 1);
        assertEq(other.count(), 0);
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
            m.accOf[a] = nextFingerprint(m.accOf[a], i, root, metaOf(m.who[a], uint48(time), uint48(blockNumber)));
            m.counts[a]++;
            (uint48 c, bytes26 mine) = stream.headOf(m.who[a]);
            assertEq(c, m.counts[a], "count after a post");
            assertEq(mine, m.accOf[a], "fingerprint after a post");
        }
        bytes memory all = checkWholeStream(m, n);
        checkHeads(m);
        uint256 sum;
        for (uint256 a = 0; a < 4; a++) {
            sum += m.counts[a];
            checkOwnList(m, a, all);
            checkOwnPage(m, a, all, seed);
        }
        assertEq(sum, n);
    }

    /// @dev headsOf is headOf for many keys at once, each as the poster's word: fingerprint (26 bytes) || count.
    function checkHeads(Model memory m) internal view {
        address[] memory asked = new address[](6);
        for (uint256 a = 0; a < 4; a++) asked[a] = m.who[a];
        // A key with no batches, between the others and at the end, and a key asked twice.
        asked[4] = relayer;
        asked[5] = m.who[0];
        (asked[3], asked[4]) = (asked[4], asked[3]);
        bytes32[] memory heads = stream.headsOf(asked);
        assertEq(heads.length, 6);
        for (uint256 k = 0; k < 6; k++) {
            (uint48 c, bytes26 f) = stream.headOf(asked[k]);
            assertEq(heads[k], bytes32(uint256(bytes32(f)) | uint256(c)));
        }
        assertEq(heads[3], bytes32(0));
        for (uint256 a = 0; a < 3; a++) {
            assertEq(heads[a], bytes32(uint256(bytes32(m.accOf[a])) | uint256(m.counts[a])));
        }
        assertEq(heads[4], bytes32(uint256(bytes32(m.accOf[3])) | uint256(m.counts[3])));
        assertEq(heads[5], heads[0]);
        assertEq(stream.headsOf(new address[](0)).length, 0);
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
        (uint48 c2, bytes26 mine) = stream.headOf(m.who[a]);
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
        assertEq(stream.recordsAt(wanted), expected);
        (uint48[] memory again, bytes memory wholeRecs) = stream.ownRecords(m.who[a], 0, c);
        assertEq(again.length, c);
        assertEq(wholeRecs, expected);
        assertEq(readerFingerprint(again, wholeRecs), mine);
    }

    /// @dev What a reader does with ownRecords alone: fold each 64-byte record as it was given, after the fingerprint
    /// before as a word and the batch's index. The 128 bytes hashed are the fingerprint word, the index word and the
    /// record, laid end to end.
    function readerFingerprint(uint48[] memory indexes, bytes memory recs) internal pure returns (bytes26 f) {
        assertEq(recs.length, 64 * indexes.length);
        for (uint256 k = 0; k < indexes.length; k++) {
            f = bytes26(keccak256(bytes.concat(bytes32(f), bytes32(uint256(indexes[k])), slice(recs, 64 * k, 64))));
        }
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

    function test_recordsAtInTheOrderAsked() public {
        for (uint256 k = 0; k < 3; k++) postAs(poster, payloadOf(keccak256("asked"), k));
        bytes memory all = stream.records(0, 3);
        uint256[] memory asked = new uint256[](4);
        asked[0] = 2;
        asked[1] = 0;
        asked[2] = 2;
        asked[3] = 1;
        bytes memory got = stream.recordsAt(asked);
        assertEq(got, bytes.concat(slice(all, 128, 64), slice(all, 0, 64), slice(all, 128, 64), slice(all, 64, 64)));
        assertEq(stream.recordsAt(new uint256[](0)).length, 0);
        asked[3] = 3;
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.recordsAt(asked);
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
        (uint48 c, bytes26 mine) = stream.headOf(poster);
        assertEq(c, 1);
        // The fingerprint covers the record whole: its second word as the poster, second and block written end to end.
        bytes32 meta = bytes32(abi.encodePacked(poster, uint48(1_900_000_000), uint48(42)));
        assertEq(mine, bytes26(keccak256(abi.encode(bytes32(0), uint256(0), root, meta))));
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
        return abi.encodeCall(Stream.postFor, (p, signer, 1_900_000_600, seq, r, vs));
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
    /// (it matched Base Sepolia's receipts to within the input's zero bytes). Without it, a word this test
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

    /// @dev What a refused transaction with this input pays, and how far that is over the floor (0 = the floor
    /// alone). Only under `isolate`, as for `paid`.
    function paidRefused(string memory what, address sender, bytes memory data, bytes4 err) internal returns (uint256 over) {
        (, uint256 floor_) = floorOf(data);
        vm.prank(sender, sender);
        (bool ok, bytes memory ret) = address(stream).call(data);
        assertFalse(ok);
        assertEq(ret, abi.encodeWithSelector(err));
        uint256 total = vm.lastCallGas().gasTotalUsed;
        assertGe(total, floor_, "run this test under isolate");
        over = total - floor_;
        console.log(what);
        console.log("  input bytes", data.length, "floor", floor_);
        console.log("  pays", total, "over the floor by", over);
    }

    /// @dev A refused batch costs its sender what its input costs and no more: the checks that refuse it run inside
    /// the gas the floor already charges, so nobody pays extra for a batch that is too late or already overtaken.
    /// forge-config: default.isolate = true
    function test_refusedPostsPayTheFloor() public {
        vm.warp(1_900_000_000);
        bytes32 seed = keccak256("refused");
        bytes memory late = abi.encodeCall(Stream.post, (payloadOf(seed, 0), uint48(1_899_999_999)));
        assertEq(paidRefused("post, past its deadline", poster, late, Stream.Expired.selector), 0);
        // Signed with number 0, then overtaken by the signer's own batch.
        bytes memory overtaken = postForData(payloadOf(seed, 1));
        postAs(signer, payloadOf(seed, 2));
        assertEq(paidRefused("postFor, its number already taken", relayer, overtaken, Stream.BadSeq.selector), 0);
    }

    // ---- the key named is the key that signed

    /// @dev A good signature by the signer, naming another key as the poster, is refused, both when that key has no
    /// batches (so the number would fit it) and when it has some: nobody posts under a key that did not sign.
    /// Naming the signer, the same signature lands under the signer.
    function test_postFor_posterMustBeTheSigner() public {
        address b = makeAddr("named but never signed");
        bytes memory p = payloadOf(keccak256("named"), 0);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, b, NEVER, 0, r, vs);
        assertEq(stream.count(), 0);
        assertEq(countOf(b), 0);
        assertEq(fingerprintOf(b), bytes26(0));
        postAs(b, payloadOf(keccak256("named"), 1));
        postAs(b, payloadOf(keccak256("named"), 2));
        (uint48 cb, bytes26 fb) = stream.headOf(b);
        assertEq(cb, 2);
        // The signer's signature for b's next number, and the one for number 0, both refused for b.
        (bytes32 r2, bytes32 vs2) = sign(signerKey, p, NEVER, 2);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, b, NEVER, 2, r2, vs2);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSignature.selector);
        stream.postFor(p, b, NEVER, 0, r, vs);
        (uint48 cb2, bytes26 fb2) = stream.headOf(b);
        assertEq(cb2, 2);
        assertEq(fb2, fb);
        assertEq(stream.count(), 2);
        assertEq(countOf(signer), 0);
        vm.prank(relayer, relayer);
        stream.postFor(p, signer, NEVER, 0, r, vs);
        assertEq(posterOf(2), signer);
        assertEq(countOf(signer), 1);
        assertEq(countOf(b), 2);
        checkUnrecoverableRefusedForAddressZero();
    }

    /// @dev Signatures that recover no key, which recovery reports as address 0: naming address 0 never lets them
    /// in, with either parity.
    function checkUnrecoverableRefusedForAddressZero() internal {
        bytes memory p = payloadOf(keccak256("named"), 3);
        bytes32 digest = digestOf(address(stream), RefBmt.root(p), NEVER, 0);
        uint256 before = stream.count();
        // r = 0, an r that is no point's x coordinate, r at and above the group order, and s = 0.
        bytes32[2][5] memory sigs = [
            [bytes32(0), bytes32(uint256(1))],
            [bytes32(uint256(5)), bytes32(uint256(1))],
            [bytes32(N), bytes32(uint256(1))],
            [bytes32(type(uint256).max), bytes32(uint256(1))],
            [GX, bytes32(0)]
        ];
        for (uint256 i = 0; i < 5; i++) {
            for (uint256 parity = 0; parity < 2; parity++) {
                assertEq(ecrecover(digest, uint8(27 + parity), sigs[i][0], sigs[i][1]), address(0), "recovers no key");
                bytes32 vs = bytes32(uint256(sigs[i][1]) | (parity << 255));
                vm.prank(relayer, relayer);
                vm.expectRevert(Stream.BadSignature.selector);
                stream.postFor(p, address(0), NEVER, 0, sigs[i][0], vs);
            }
        }
        assertEq(stream.count(), before);
        assertEq(countOf(address(0)), 0);
        assertEq(fingerprintOf(address(0)), bytes26(0));
    }

    // ---- the poster's own batches and its signed ones

    /// @dev A batch the poster sends itself takes the next number when it lands. It stops a signed batch with that
    /// number only by landing first; landing after it, it is just the poster's next batch, and a signed batch with
    /// a later number still lands after it.
    function test_postFor_ownPostStopsOnlyASignedBatchItLandsBefore() public {
        bytes memory x = payloadOf(keccak256("signed"), 0);
        bytes memory y = payloadOf(keccak256("signed"), 1);
        bytes memory own = payloadOf(keccak256("own"), 0);
        (bytes32 rx, bytes32 vsx) = sign(signerKey, x, NEVER, 0);
        (bytes32 ry, bytes32 vsy) = sign(signerKey, y, NEVER, 1);
        uint256 fresh = vm.snapshotState();

        // The own batch lands first: the signed one with number 0 is refused.
        postAs(signer, own);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(x, signer, NEVER, 0, rx, vsx);
        assertEq(stream.count(), 1);
        assertEq(countOf(signer), 1);

        // The signed one lands first: the own batch of the same bytes lands after it, and the bytes are in twice.
        vm.revertToState(fresh);
        vm.prank(relayer, relayer);
        stream.postFor(x, signer, NEVER, 0, rx, vsx);
        postAs(signer, x);
        assertEq(stream.count(), 2);
        assertEq(countOf(signer), 2);
        (bytes32 a,,,) = stream.batch(0);
        (bytes32 b,,,) = stream.batch(1);
        assertEq(a, RefBmt.root(x));
        assertEq(b, a);
        assertEq(posterOf(0), signer);
        assertEq(posterOf(1), signer);

        // Signed 0 and 1, the own batch first: it takes number 0, so 0 is refused and 1 lands after it.
        vm.revertToState(fresh);
        postAs(signer, own);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(x, signer, NEVER, 0, rx, vsx);
        vm.prank(relayer, relayer);
        stream.postFor(y, signer, NEVER, 1, ry, vsy);
        assertEq(countOf(signer), 2);
        uint48[] memory mine = stream.indexesOf(signer, 0, 2);
        assertEq(mine[0], 0);
        assertEq(mine[1], 1);
        (a,,,) = stream.batch(0);
        (b,,,) = stream.batch(1);
        assertEq(a, RefBmt.root(own));
        assertEq(b, RefBmt.root(y));
    }

    /// @dev Two different signed batches with one number: whichever lands first is the poster's batch with that
    /// number, and the other is refused for good, in either order.
    function test_postFor_sameNumberEitherNeverBoth() public {
        bytes memory a = payloadOf(keccak256("same number"), 0);
        bytes memory b = payloadOf(keccak256("same number"), 1);
        (bytes32 ra, bytes32 vsa) = sign(signerKey, a, NEVER, 0);
        (bytes32 rb, bytes32 vsb) = sign(signerKey, b, NEVER, 0);
        uint256 fresh = vm.snapshotState();
        firstLandsSecondNever(a, ra, vsa, b, rb, vsb);
        vm.revertToState(fresh);
        firstLandsSecondNever(b, rb, vsb, a, ra, vsa);
    }

    function firstLandsSecondNever(bytes memory first, bytes32 r1, bytes32 vs1, bytes memory second, bytes32 r2, bytes32 vs2)
        internal
    {
        vm.prank(relayer, relayer);
        stream.postFor(first, signer, NEVER, 0, r1, vs1);
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(second, signer, NEVER, 0, r2, vs2);
        assertEq(stream.count(), 1);
        assertEq(countOf(signer), 1);
        (bytes32 root,,,) = stream.batch(0);
        assertEq(root, RefBmt.root(first));
        // The signer's count only grows, so the refused one never fits again.
        postAs(signer, payloadOf(keccak256("later"), 0));
        vm.prank(relayer, relayer);
        vm.expectRevert(Stream.BadSeq.selector);
        stream.postFor(second, signer, NEVER, 0, r2, vs2);
        assertEq(countOf(signer), 2);
    }

    // ---- value, unknown calls

    /// @dev The stream takes no ether and has no fallback: value with either post, a bare transfer, empty input and
    /// an unknown selector are all refused, and it never holds a wei.
    function test_refusesValueAndUnknownCalls() public {
        vm.deal(poster, 1 ether);
        vm.deal(relayer, 1 ether);
        bytes memory p = new bytes(4000);
        bytes memory postInput = abi.encodeCall(Stream.post, (p, NEVER));
        (bytes32 r, bytes32 vs) = sign(signerKey, p, NEVER, 0);
        bytes memory forInput = abi.encodeCall(Stream.postFor, (p, signer, NEVER, 0, r, vs));
        // The senders can pay: a wei to a plain address goes through.
        vm.prank(poster, poster);
        (bool ok,) = payable(makeAddr("anyone")).call{value: 1}("");
        assertTrue(ok);
        vm.prank(poster, poster);
        (ok,) = address(stream).call{value: 1}(postInput);
        assertFalse(ok);
        vm.prank(relayer, relayer);
        (ok,) = address(stream).call{value: 1}(forInput);
        assertFalse(ok);
        vm.prank(poster, poster);
        (ok,) = address(stream).call{value: 1}("");
        assertFalse(ok);
        vm.prank(poster, poster);
        (ok,) = address(stream).call("");
        assertFalse(ok);
        vm.prank(poster, poster);
        (ok,) = address(stream).call(hex"deadbeef");
        assertFalse(ok);
        vm.prank(poster, poster);
        (ok,) = address(stream).call{value: 1}(hex"deadbeef");
        assertFalse(ok);
        // An unknown selector in front of a post's whole input.
        vm.prank(poster, poster);
        (ok,) = address(stream).call(bytes.concat(bytes4(0xdeadbeef), slice(postInput, 4, postInput.length - 4)));
        assertFalse(ok);
        assertEq(address(stream).balance, 0);
        assertEq(stream.count(), 0);
        // The same two inputs without value land: the value alone refused them.
        vm.prank(poster, poster);
        (ok,) = address(stream).call(postInput);
        assertTrue(ok);
        vm.prank(relayer, relayer);
        (ok,) = address(stream).call(forInput);
        assertTrue(ok);
        assertEq(stream.count(), 2);
        assertEq(address(stream).balance, 0);
    }

    // ---- any one bit of the input flipped

    /// @dev Flips one bit of `good`, chosen by `seed`: half the runs anywhere in it, half in its first `headBytes`
    /// (selector, head words and length word), which a pick over the whole input would rarely reach.
    function flipOne(bytes memory good, uint256 headBytes, uint256 seed) internal pure returns (bytes memory bad, uint256 at) {
        uint256 bit = seed % (8 * ((seed >> 255) == 1 ? headBytes : good.length));
        at = bit / 8;
        bad = bytes.concat(good);
        bad[at] = bytes1(uint8(bad[at]) ^ uint8(1 << (bit % 8)));
    }

    /// @dev One bit of a valid post's input flipped, sent by a plain key. Only two places can still land:
    /// - the payload (bytes 100 to 4,099): it lands, under the sender, with the root of the payload as changed;
    /// - the deadline's low 6 bytes (62 to 67): still a clean uint48, so it lands with the root unchanged, unless the
    ///   new deadline has passed (Expired).
    /// Everything else is refused: the selector (0 to 3), since no function is one bit from post's (the nearest is
    /// 12 bits away) and there is no fallback, and the deadline's top 26 bytes (36 to 61), refused by the decoder,
    /// both with no data; the offset word (4 to 35) and the length word (68 to 99).
    /// forge-config: default.fuzz.runs = 512
    function testFuzz_anyBitOfTheInputFlipped_post(uint256 seed) public {
        vm.warp(1_900_000_000);
        bytes memory good = abi.encodeCall(Stream.post, (payloadOf(keccak256("flip"), 0), uint48(1_900_000_600)));
        assertEq(good.length, 4100);
        (bytes memory bad, uint256 at) = flipOne(good, 100, seed);
        bool lateDeadline = uint48(uint256(bytes32(slice(bad, 36, 32)))) < block.timestamp;
        vm.prank(poster, poster);
        (bool ok, bytes memory ret) = address(stream).call(bad);
        if (at >= 100 || (at >= 62 && at < 68 && !lateDeadline)) {
            assertTrue(ok, "should land");
            (bytes32 root, address who,,) = stream.batch(0);
            assertEq(root, RefBmt.root(slice(bad, 100, 4000)));
            assertEq(who, poster);
            assertEq(stream.count(), 1);
            assertEq(countOf(poster), 1);
        } else {
            assertFalse(ok, "should be refused");
            if (at < 4 || (at >= 36 && at < 62)) assertEq(ret.length, 0);
            if (at >= 62 && at < 68) assertEq(ret, abi.encodeWithSelector(Stream.Expired.selector));
            assertEq(stream.count(), 0);
        }
    }

    /// @dev One bit of a valid postFor's input flipped, sent by a plain key: refused wherever it is, so no bit lands.
    /// The selector (0 to 3): no function is one bit from postFor's (the nearest is 12 bits away), no fallback, no
    /// data. The offset word (4 to 35) and the length word (196 to 227): refused. Above the poster's 20 bytes (36 to
    /// 47), above the deadline's 48 bits (68 to 93) and above seq's (100 to 125): refused by the decoder, no data.
    /// Every other bit is under the signature, so the key it recovers is no longer the key named: the poster's
    /// address (48 to 67), seq (126 to 131), r (132 to 163), vs with its parity bit (164 to 195) and the payload (228
    /// to 4,227) are BadSignature, and the deadline's low 6 bytes (94 to 99) BadSignature, or Expired first when the
    /// new deadline has passed.
    /// forge-config: default.fuzz.runs = 512
    function testFuzz_anyBitOfTheInputFlipped_postFor(uint256 seed) public {
        vm.warp(1_900_000_000);
        bytes memory p = payloadOf(keccak256("flip"), 1);
        (bytes32 r, bytes32 vs) = sign(signerKey, p, 1_900_000_600, 0);
        bytes memory good = abi.encodeCall(Stream.postFor, (p, signer, uint48(1_900_000_600), uint48(0), r, vs));
        assertEq(good.length, 4228);
        (bytes memory bad, uint256 at) = flipOne(good, 228, seed);
        vm.prank(relayer, relayer);
        (bool ok, bytes memory ret) = address(stream).call(bad);
        assertFalse(ok, "a flipped bit landed");
        checkPostForRefusal(at, bad, ret);
        assertEq(stream.count(), 0);
        assertEq(countOf(signer), 0);
        assertEq(fingerprintOf(signer), bytes26(0));
        // The input as signed still lands.
        vm.prank(relayer, relayer);
        (ok,) = address(stream).call(good);
        assertTrue(ok);
        assertEq(posterOf(0), signer);
    }

    function checkPostForRefusal(uint256 at, bytes memory bad, bytes memory ret) internal view {
        bool noData = at < 4 || (at >= 36 && at < 48) || (at >= 68 && at < 94) || (at >= 100 && at < 126);
        bool anyRefusal = (at >= 4 && at < 36) || (at >= 196 && at < 228);
        if (noData) {
            assertEq(ret.length, 0, "refused before the stream's own checks");
        } else if (!anyRefusal) {
            bool late = at >= 94 && at < 100 && uint48(uint256(bytes32(slice(bad, 68, 32)))) < block.timestamp;
            assertEq(ret, abi.encodeWithSelector(late ? Stream.Expired.selector : Stream.BadSignature.selector));
        } else {
            // The offset or the length word: the argument decoder may refuse it first (no data), or the shape check.
            assertTrue(ret.length == 0 || keccak256(ret) == keccak256(abi.encodeWithSelector(Stream.BadPayload.selector)), "refused by the decoder or the shape check");
        }
    }

    // ---- fresh posters, and indexes near the top of 48 bits

    /// @dev A key with no batches reads as nothing: count 0, fingerprint 0, a zero word, an empty list and no first
    /// entry, on an empty stream and among other posters' batches alike.
    function test_headOf_freshPosterIsZero() public {
        address nobody = makeAddr("nobody");
        checkFresh(nobody);
        postAs(poster, new bytes(4000));
        postForAs(relayer, signerKey, new bytes(4000), NEVER, 0);
        checkFresh(nobody);
        // The relayer sent a batch, but for the signer: it has none of its own.
        checkFresh(relayer);
    }

    function checkFresh(address who) internal {
        (uint48 c, bytes26 f) = stream.headOf(who);
        assertEq(c, 0);
        assertEq(f, bytes26(0));
        address[] memory one = new address[](1);
        one[0] = who;
        bytes32[] memory heads = stream.headsOf(one);
        assertEq(heads.length, 1);
        assertEq(heads[0], bytes32(0));
        assertEq(stream.indexesOf(who, 0, 0).length, 0);
        (uint48[] memory none, bytes memory noRecs) = stream.ownRecords(who, 0, 0);
        assertEq(none.length, 0);
        assertEq(noRecs.length, 0);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.indexesOf(who, 0, 1);
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.ownRecords(who, 0, 1);
    }

    struct Big {
        uint256 start;
        uint256 time;
        uint256 blockNumber;
        address[2] who;
        bytes32[12] roots;
        address[12] posters;
        uint48[12] times;
        uint48[12] blocks;
        bytes32 acc;
        uint256[8][2] own;
        uint48[2] counts;
        bytes26[2] fps;
    }

    /// @dev A poster's list keeps 48-bit indexes five to a storage word. Every other test's indexes are small, so a
    /// mask, shift or cast narrowed below 48 bits would pass them; here the stream's count is set near the top of 48
    /// bits by hand (no test could post 2^48 batches), and every view is checked against a model.
    function test_listAndViewsAtLargeIndexes() public {
        Big memory m;
        m.start = (uint256(1) << 48) - 12;
        // slot 0 = _count (checked by forge inspect)
        vm.store(address(stream), bytes32(uint256(0)), bytes32(m.start));
        assertEq(stream.count(), m.start);
        m.who[0] = signer;
        m.who[1] = makeAddr("other poster");
        m.time = 1_900_000_000;
        m.blockNumber = 30_000_000;
        for (uint256 i = 0; i < 12; i++) bigStep(m, i);
        checkBigWhole(m);
        for (uint256 a = 0; a < 2; a++) checkBigOwn(m, a);
        address[] memory both = new address[](2);
        both[0] = m.who[0];
        both[1] = m.who[1];
        bytes32[] memory heads = stream.headsOf(both);
        for (uint256 a = 0; a < 2; a++) assertEq(heads[a], bytes32(uint256(bytes32(m.fps[a])) | uint256(m.counts[a])));
    }

    /// @dev Batch i of 12. The other poster takes batches 2, 5, 9 and 11, the signer the other eight (sent itself
    /// and signed, in turn), so the signer's list runs into a second storage word and the last batch has the highest
    /// index a list holds, 2^48 - 1.
    function bigStep(Big memory m, uint256 i) internal {
        uint256 a = (i == 2 || i == 5 || i == 9 || i == 11) ? 1 : 0;
        m.time += 1 + 7 * i;
        m.blockNumber += 1 + (i % 3);
        vm.warp(m.time);
        vm.roll(m.blockNumber);
        bytes memory p = payloadOf(keccak256("large"), i);
        bytes32 root = RefBmt.root(p);
        uint256 index = m.start + i;
        m.acc = keccak256(abi.encode(m.acc, root, m.who[a], uint48(m.time), uint48(m.blockNumber)));
        vm.expectEmit(true, true, true, true, address(stream));
        emit Stream.Posted(index, m.who[a], root, m.acc);
        if (a == 0 && i % 2 == 1) postForAs(relayer, signerKey, p, NEVER, m.counts[0]);
        else postAs(m.who[a], p);
        m.roots[i] = root;
        m.posters[i] = m.who[a];
        m.times[i] = uint48(m.time);
        m.blocks[i] = uint48(m.blockNumber);
        m.own[a][m.counts[a]] = index;
        m.fps[a] = nextFingerprint(m.fps[a], index, root, metaOf(m.who[a], uint48(m.time), uint48(m.blockNumber)));
        m.counts[a]++;
    }

    function bigRecord(Big memory m, uint256 i) internal pure returns (bytes memory) {
        return abi.encodePacked(m.roots[i], metaOf(m.posters[i], m.times[i], m.blocks[i]));
    }

    function checkBigWhole(Big memory m) internal {
        (uint256 total, bytes32 acc) = stream.head();
        assertEq(total, uint256(1) << 48);
        assertEq(acc, m.acc);
        bytes memory all = stream.records(m.start, 12);
        assertEq(all.length, 12 * 64);
        for (uint256 i = 0; i < 12; i++) {
            (bytes32 root, address who, uint48 t, uint48 b) = stream.batch(m.start + i);
            assertEq(root, m.roots[i]);
            assertEq(who, m.posters[i]);
            assertEq(t, m.times[i]);
            assertEq(b, m.blocks[i]);
            assertEq(slice(all, 64 * i, 64), bigRecord(m, i));
        }
        assertEq(stream.records(m.start + 5, 7), slice(all, 5 * 64, 7 * 64));
        vm.expectRevert(Stream.OutOfRange.selector);
        stream.batch(uint256(1) << 48);
    }

    function checkBigOwn(Big memory m, uint256 a) internal view {
        address who = m.who[a];
        uint48 c = m.counts[a];
        (uint48 c2, bytes26 f) = stream.headOf(who);
        assertEq(c2, c);
        assertEq(f, m.fps[a]);
        uint48[] memory idx = stream.indexesOf(who, 0, c);
        (uint48[] memory idx2, bytes memory recs) = stream.ownRecords(who, 0, c);
        assertEq(idx.length, c);
        assertEq(idx2.length, c);
        uint256[] memory asked = new uint256[](c);
        bytes memory expected;
        for (uint256 k = 0; k < c; k++) {
            assertEq(uint256(idx[k]), m.own[a][k]);
            assertEq(uint256(idx2[k]), m.own[a][k]);
            asked[k] = idx[k];
            expected = bytes.concat(expected, bigRecord(m, m.own[a][k] - m.start));
        }
        assertEq(recs, expected);
        assertEq(stream.recordsAt(asked), expected);
        assertEq(readerFingerprint(idx2, recs), f);
        for (uint48 from = 0; from <= c; from++) {
            for (uint48 len = 0; from + len <= c; len++) checkBigPage(m, a, from, len, expected);
        }
    }

    /// @dev One page of a poster's list, and the records beside it, against the model.
    function checkBigPage(Big memory m, uint256 a, uint48 from, uint48 len, bytes memory expected) internal view {
        uint48[] memory page = stream.indexesOf(m.who[a], from, len);
        (uint48[] memory page2, bytes memory pageRecs) = stream.ownRecords(m.who[a], from, len);
        assertEq(page.length, len);
        assertEq(page2.length, len);
        assertEq(pageRecs, slice(expected, 64 * uint256(from), 64 * uint256(len)));
        for (uint256 k = 0; k < len; k++) {
            assertEq(uint256(page[k]), m.own[a][from + k]);
            assertEq(uint256(page2[k]), m.own[a][from + k]);
        }
    }

    function slice(bytes memory b, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[start + i];
    }
}
