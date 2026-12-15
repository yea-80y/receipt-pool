// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {SeatBook} from "../src/SeatBook.sol";
import {SeatBookBase} from "./SeatBookBase.sol";

/// @dev The library makes these fixtures (scripts/gen-contract-fixtures.ts with src/seatbook.ts); the contract replays
/// them. seat-sales.json: the book's code is put at the fixture's address on the fixture's chain, the event registered
/// by the fixture's account, and every purchase made with signatures over the digests THE LIBRARY computed. If the
/// contract built any digest otherwise (a field, its order, its width, a label), a signature would be refused. After
/// each purchase the head and each seat's word must be what the library folded. seat-key-parts.json: the library's
/// small-order verdict on over two thousand key parts, and the book must agree on every one.
/// Run with FOUNDRY_PROFILE=osaka.
contract SeatBookFixtureTest is SeatBookBase {
    string constant SALES = "test/fixtures/seat-sales.json";
    string constant KEYS = "test/fixtures/seat-key-parts.json";
    uint256 constant PAY = 0xA11CE; // the witnesses' secp256k1 test keys: the digests name no witness
    uint256 constant PASS = 0xB0B;
    bytes32 constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 constant SEAT_PASS = keccak256("SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)");
    bytes32 constant SEAT_PAID = keccak256("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32 seat,uint48 paidUntil)");
    bytes32 constant DOM_RESERVE = keccak256("receipt-pool/v1/sb-reserve");
    bytes32 constant DOM_BUY = keccak256("receipt-pool/v1/sb-buy");

    event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart);

    string internal j;
    SeatBook internal book;
    bytes32 internal ev;

    function setUp() public {
        _needsP256();
    }

    function _at(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".purchases[", vm.toString(i), "].", field);
    }

    function _seats(string memory path) internal view returns (uint32[] memory out) {
        uint256[] memory raw = vm.parseJsonUintArray(j, path);
        out = new uint32[](raw.length);
        for (uint256 k = 0; k < raw.length; k++) out[k] = uint32(raw[k]);
    }

    function _openBook() internal {
        j = vm.readFile(SALES);
        vm.chainId(vm.parseJsonUint(j, ".chainId"));
        address registry = vm.parseJsonAddress(j, ".registry");
        address at = vm.parseJsonAddress(j, ".book");
        vm.etch(at, address(new SeatBook(registry)).code);
        book = SeatBook(at);
        assertEq(book.registry(), registry);
        vm.prank(vm.parseJsonAddress(j, ".account"));
        ev = book.register(
            vm.parseJsonBytes32(j, ".salt"),
            vm.addr(PAY),
            vm.addr(PASS),
            address(0),
            uint32(vm.parseJsonUint(j, ".seats")),
            600,
            1500,
            uint8(vm.parseJsonUint(j, ".maxGroup"))
        );
        assertEq(ev, vm.parseJsonBytes32(j, ".eventKey"), "the registry's key, as the library computes it");
        assertEq(_domain(), vm.parseJsonBytes32(j, ".domainSeparator"), "the book's EIP-712 domain, as the library computes it");
        assertEq(SEAT_PASS, vm.parseJsonBytes32(j, ".typehashes.SeatPass"));
        assertEq(SEAT_PAID, vm.parseJsonBytes32(j, ".typehashes.SeatPaid"));
    }

    /// The book's EIP-712 domain separator, {"Receipt Pool", "1", chainId, the book}, written from the documented formula.
    function _domain() internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Receipt Pool"), keccak256("1"), block.chainid, address(book)));
    }

    function _typed(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", _domain(), structHash));
    }

    function test_sales_fixture_replays() public {
        _openBook();
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".purchases[", vm.toString(n), "]"))) {
            _replay(n);
            n++;
        }
        assertGe(n, 5);
        (uint48 count,) = book.headOf(ev);
        assertGe(count, 10);
    }

    function _buyer(uint256 i) internal view returns (uint256 d, bytes32 keyId) {
        d = uint256(vm.parseJsonBytes32(j, _at(i, "buyer.d")));
        (uint256 x, uint256 y) = vm.publicKeyP256(d);
        assertEq(bytes32(x), vm.parseJsonBytes32(j, _at(i, "buyer.x")));
        assertEq(bytes32(y), vm.parseJsonBytes32(j, _at(i, "buyer.y")));
        keyId = vm.parseJsonBytes32(j, _at(i, "buyer.keyId"));
        assertEq(keyId, keccak256(abi.encode(x, y)));
    }

    function _signedBy(uint256 d, bytes32 digest) internal pure returns (SeatBook.Key memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(d);
        (bytes32 r, bytes32 s) = vm.signP256(d, digest);
        return SeatBook.Key(bytes32(x), bytes32(y), r, s);
    }

    function _sig(uint256 signer, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signer, digest);
        return abi.encodePacked(r, s, v);
    }

    function _replay(uint256 i) internal {
        (uint256 d, bytes32 keyId) = _buyer(i);
        vm.warp(vm.parseJsonUint(j, _at(i, "time")));
        vm.roll(vm.parseJsonUint(j, _at(i, "block")));
        uint32[] memory reserve = _seats(_at(i, "reserve"));
        if (reserve.length > 0) _replayReserve(i, d, keyId, reserve);
        _replayBuy(i, d, keyId);
        _checkAfter(i);
    }

    function _replayReserve(uint256 i, uint256 d, bytes32 keyId, uint32[] memory seats) internal {
        uint48 until = uint48(vm.parseJsonUint(j, _at(i, "passesUntil")));
        bytes32[] memory digests = vm.parseJsonBytes32Array(j, _at(i, "passDigests"));
        bytes[] memory passes = new bytes[](seats.length);
        for (uint256 k = 0; k < seats.length; k++) {
            assertEq(digests[k], _typed(keccak256(abi.encode(SEAT_PASS, ev, keyId, k, until))));
            passes[k] = _sig(PASS, digests[k]);
        }
        bytes memory preimage = vm.parseJsonBytes(j, _at(i, "reservePreimage"));
        assertEq(preimage, abi.encode(DOM_RESERVE, block.chainid, address(book), ev, keccak256(abi.encodePacked(seats))));
        bytes32 digest = vm.parseJsonBytes32(j, _at(i, "reserveDigest"));
        assertEq(sha256(preimage), digest);
        book.reserve(ev, seats, _signedBy(d, digest), passes, until);
    }

    function _purchase(uint256 i, bytes32 keyId) internal view returns (SeatBook.Purchase memory p) {
        p.seats = _seats(_at(i, "seats"));
        p.owners = vm.parseJsonAddressArray(j, _at(i, "owners"));
        p.refs = vm.parseJsonBytes32Array(j, _at(i, "refs"));
        p.keyPart = vm.parseJsonBytes32(j, _at(i, "keyPart"));
        p.paidUntil = uint48(vm.parseJsonUint(j, _at(i, "paidUntil")));
        bytes32[] memory digests = vm.parseJsonBytes32Array(j, _at(i, "paidDigests"));
        p.paid = new bytes[](p.seats.length);
        for (uint256 k = 0; k < p.seats.length; k++) {
            assertEq(digests[k], _typed(keccak256(abi.encode(SEAT_PAID, ev, keyId, p.seats[k], p.paidUntil))));
            p.paid[k] = _sig(PAY, digests[k]);
        }
    }

    function _replayBuy(uint256 i, uint256 d, bytes32 keyId) internal {
        SeatBook.Purchase memory p = _purchase(i, keyId);
        bytes memory preimage = vm.parseJsonBytes(j, _at(i, "buyPreimage"));
        assertEq(
            preimage,
            abi.encode(
                DOM_BUY, block.chainid, address(book), ev,
                keccak256(abi.encodePacked(p.seats)), keccak256(abi.encodePacked(p.owners)), keccak256(abi.encodePacked(p.refs)), p.keyPart
            )
        );
        bytes32 digest = vm.parseJsonBytes32(j, _at(i, "buyDigest"));
        assertEq(sha256(preimage), digest);
        SeatBook.Key memory k = _signedBy(d, digest);
        vm.expectEmit(true, false, false, true, address(book));
        emit Sold(ev, keyId, uint48(vm.parseJsonUint(j, _at(i, "firstIndex"))), p.seats, p.owners, p.refs, p.keyPart);
        book.buy(ev, p, k);
    }

    function _checkAfter(uint256 i) internal view {
        (uint48 count, bytes26 fingerprint) = book.headOf(ev);
        assertEq(count, vm.parseJsonUint(j, _at(i, "head.count")));
        assertEq(bytes32(fingerprint), bytes32(bytes26(vm.parseJsonBytes(j, _at(i, "head.fingerprint")))));
        bytes32[] memory one = new bytes32[](1);
        one[0] = ev;
        assertEq(book.headsOf(one)[0], vm.parseJsonBytes32(j, _at(i, "head.word")));
        uint32[] memory seats = _seats(_at(i, "seats"));
        uint256 block_ = vm.parseJsonUint(j, _at(i, "block"));
        for (uint256 k = 0; k < seats.length; k++) {
            string memory s = string.concat(_at(i, "sales["), vm.toString(k), "]");
            assertEq(vm.parseJsonUint(j, string.concat(s, ".seat")), seats[k]);
            (uint48[] memory b, uint48[] memory x) = book.soldBlocks(ev, seats[k], 1);
            assertEq(b[0], block_, "the seat's block");
            assertEq(x[0], vm.parseJsonUint(j, string.concat(s, ".index")), "the seat's index");
        }
        string memory last = string.concat(_at(i, "sales["), vm.toString(seats.length - 1), "].fingerprint");
        assertEq(bytes32(fingerprint), bytes32(bytes26(vm.parseJsonBytes(j, last))));
    }

    /// Every key part of the fixture: the book refuses it exactly when the library's full decoding calls it small
    /// order, and this file's own decoding (SeatBookBase) agrees with the library on every one.
    function test_key_parts_fixture_replays() public {
        string memory kj = vm.readFile(KEYS);
        bytes32[] memory keys = vm.parseJsonBytes32Array(kj, ".keys");
        bool[] memory refused = vm.parseJsonBoolArray(kj, ".refused");
        uint256[] memory fiveU = vm.parseJsonUintArray(kj, ".smallOrderU");
        assertEq(keys.length, refused.length);
        assertGe(keys.length, 1000);
        _openBook();
        (uint256 x, uint256 y) = vm.publicKeyP256(1001);
        SeatBook.Key memory k = SeatBook.Key(bytes32(x), bytes32(y), bytes32(uint256(1)), bytes32(uint256(1))); // never a signature
        SeatBook.Purchase memory p = _probe(keccak256(abi.encode(x, y)));
        uint256 count;
        for (uint256 i = 0; i < keys.length; i++) {
            assertEq(_refSmallOrder(keys[i], fiveU), refused[i], "this file's decoding against the library's");
            p.keyPart = keys[i];
            _expectVerdict(p, k, refused[i]);
            if (refused[i]) count++;
        }
        assertEq(count, vm.parseJsonUint(kj, ".refusedCount"));
        assertGe(count, 14);
    }

    /// Refused key parts stop at BadKeyPart; any other gets as far as the key's signature, the last check.
    function _expectVerdict(SeatBook.Purchase memory p, SeatBook.Key memory k, bool refused) internal {
        (bool ok, bytes memory ret) = address(book).call(abi.encodeCall(SeatBook.buy, (ev, p, k)));
        assertFalse(ok);
        bytes4 want = refused ? SeatBook.BadKeyPart.selector : SeatBook.BadSignature.selector;
        assertEq(bytes4(ret), want, vm.toString(p.keyPart));
    }

    /// A purchase of seat 0, good in every way but the buyer's key's signature.
    function _probe(bytes32 keyId) internal view returns (SeatBook.Purchase memory p) {
        p.seats = new uint32[](1);
        p.owners = new address[](1);
        p.owners[0] = address(0xA1);
        p.refs = new bytes32[](1);
        p.refs[0] = bytes32("ref");
        p.paidUntil = type(uint48).max;
        p.paid = new bytes[](1);
        p.paid[0] = _sig(PAY, _typed(keccak256(abi.encode(SEAT_PAID, ev, keyId, uint32(0), p.paidUntil))));
    }
}
