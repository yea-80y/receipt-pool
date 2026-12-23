// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {SeatBook} from "../src/SeatBook.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {SeatBookBase} from "./SeatBookBase.sol";

/// Every rule of the seat book. Run with FOUNDRY_PROFILE=osaka (the P-256 check at 0x100); skipped, and said so,
/// under the default profile. The fixture replays (what the library makes) are in SeatBookFixture.t.sol.
contract SeatBookTest is SeatBookBase {
    SeatBook internal book;
    Registry internal registry;
    bytes32 internal ev;
    uint32 internal constant SEATS = 100;
    uint32 internal constant WINDOW = 600;
    uint8 internal constant MAX = 4;
    uint256 internal constant T0 = 1_800_000_000;
    bytes32 internal constant DOM_EVENT_KEY = keccak256("receipt-pool/v1/event-key");
    /// The labels of the witnesses' messages before they became typed data: what a signature over the OLD digest used.
    bytes32 internal constant DOM_PASS = keccak256("receipt-pool/v1/sb-pass");
    bytes32 internal constant DOM_PAID = keccak256("receipt-pool/v1/sb-paid");
    bytes32 internal constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant SEAT_PASS = keccak256("SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)");
    bytes32 internal constant SEAT_PAID = keccak256("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)");
    /// The payment before it named the whole list: one signature a seat.
    bytes32 internal constant SEAT_PAID_ONE = keccak256("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32 seat,uint48 paidUntil)");
    bytes32 internal constant DOM_RESERVE = keccak256("receipt-pool/v1/sb-reserve");
    bytes32 internal constant DOM_BUY = keccak256("receipt-pool/v1/sb-buy");
    address internal constant RETURN = address(uint160(uint256(keccak256("receipt-pool/v1/return"))));
    uint256 internal constant A = 1001; // P-256 test keys
    uint256 internal constant B = 1002;
    uint256 internal constant C = 1003;
    uint256 internal constant D = 1006;
    uint256 internal constant PAY = 0xA11CE; // the witnesses' secp256k1 test keys
    uint256 internal constant PASS = 0xB0B;
    uint256 internal constant STRANGER = 0xBAD;
    address internal constant ORGANISER = address(0x0A11);
    uint32 internal constant NOTICE = WINDOW + 15 minutes; // the least the book allows
    uint48 internal constant FAR = type(uint48).max; // signatures that never run out, for tests about other rules

    event Registered(
        bytes32 indexed eventKey, address payWitness, address passWitness, address controller, uint32 seats, uint32 reserveWindow, uint32 replaceNotice, uint8 maxGroup
    );
    event Reserved(bytes32 indexed eventKey, bytes32 keyId, uint32[] seats, uint64 until);
    event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart);

    function setUp() public {
        _needsP256();
        vm.warp(T0);
        registry = new Registry(new Stream());
        book = new SeatBook(address(registry));
        ev = _register(bytes32("e1"));
    }

    // ---------- helpers ----------
    function _register(bytes32 salt) internal returns (bytes32) {
        return book.register(salt, vm.addr(PAY), vm.addr(PASS), ORGANISER, SEATS, WINDOW, NOTICE, MAX);
    }

    /// The registry's key for `account` and `salt`, written here from the registry's formula.
    function _poolKey(address account, bytes32 salt) internal view returns (bytes32) {
        return keccak256(abi.encode(DOM_EVENT_KEY, block.chainid, address(registry), account, salt));
    }

    function _sig(uint256 signer, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signer, digest);
        return abi.encodePacked(r, s, v);
    }

    function _keyId(uint256 pk) internal pure returns (bytes32) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        return keccak256(abi.encode(x, y));
    }

    function _key(uint256 pk, bytes32 digest) internal pure returns (SeatBook.Key memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        (bytes32 r, bytes32 s) = vm.signP256(pk, digest);
        return SeatBook.Key(bytes32(x), bytes32(y), r, s);
    }

    /// The EIP-712 digest of a witness's message for the book at `at`, in its domain {"Receipt Pool", "1", the chain
    /// the test is on now, at}, written here from the documented formula.
    function _typedAt(address at, bytes32 structHash) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Receipt Pool"), keccak256("1"), block.chainid, at));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _passDigest(address at, bytes32 e, uint256 pk, uint256 i, uint48 until) internal view returns (bytes32) {
        return _typedAt(at, keccak256(abi.encode(SEAT_PASS, e, _keyId(pk), i, until)));
    }

    function _passBy(uint256 signer, bytes32 e, uint256 pk, uint256 i) internal view returns (bytes memory) {
        return _sig(signer, _passDigest(address(book), e, pk, i, FAR));
    }

    function _pass(bytes32 e, uint256 pk, uint256 i) internal view returns (bytes memory) {
        return _passBy(PASS, e, pk, i);
    }

    function _passes(bytes32 e, uint256 pk, uint256 n) internal view returns (bytes[] memory p) {
        p = new bytes[](n);
        for (uint256 i = 0; i < n; i++) p[i] = _pass(e, pk, i);
    }

    function _paidDigest(address at, bytes32 e, uint256 pk, uint32[] memory seats, uint48 until) internal view returns (bytes32) {
        return _typedAt(at, keccak256(abi.encode(SEAT_PAID, e, _keyId(pk), keccak256(abi.encodePacked(seats)), until)));
    }

    function _paidDigest(address at, bytes32 e, uint256 pk, uint32 seat, uint48 until) internal view returns (bytes32) {
        return _paidDigest(at, e, pk, _s(seat), until);
    }

    function _paidBy(uint256 signer, bytes32 e, uint256 pk, uint32[] memory seats) internal view returns (bytes memory) {
        return _sig(signer, _paidDigest(address(book), e, pk, seats, FAR));
    }

    function _paid(bytes32 e, uint256 pk, uint32[] memory seats) internal view returns (bytes memory) {
        return _paidBy(PAY, e, pk, seats);
    }

    function _reserveDigest(address at, bytes32 e, uint32[] memory seats) internal view returns (bytes32) {
        return sha256(abi.encode(DOM_RESERVE, block.chainid, at, e, keccak256(abi.encodePacked(seats))));
    }

    function _reserveKey(bytes32 e, uint256 pk, uint32[] memory seats) internal view returns (SeatBook.Key memory) {
        return _key(pk, _reserveDigest(address(book), e, seats));
    }

    function _reserve(bytes32 e, uint256 pk, uint32[] memory seats) internal {
        SeatBook.Key memory k = _reserveKey(e, pk, seats);
        bytes[] memory p = _passes(e, pk, seats.length);
        book.reserve(e, seats, k, p, FAR);
    }

    function _reserveReverts(bytes32 e, uint256 pk, uint32[] memory seats, bytes memory err) internal {
        SeatBook.Key memory k = _reserveKey(e, pk, seats);
        bytes[] memory p = _passes(e, pk, seats.length);
        vm.expectRevert(err);
        book.reserve(e, seats, k, p, FAR);
    }

    function _purchaseOf(bytes32 e, uint256 pk, uint32[] memory seats) internal view returns (SeatBook.Purchase memory p) {
        uint256 n = seats.length;
        p.seats = seats;
        p.paid = _paid(e, pk, seats);
        p.owners = new address[](n);
        p.refs = new bytes32[](n);
        p.keyPart = keccak256(abi.encode("key part", pk));
        p.paidUntil = FAR;
        for (uint256 i = 0; i < n; i++) {
            p.owners[i] = address(uint160(uint256(keccak256(abi.encode("owner", pk, i)))));
            p.refs[i] = keccak256(abi.encode("ref", pk, i));
        }
    }

    function _buyDigest(address at, bytes32 e, SeatBook.Purchase memory p) internal view returns (bytes32) {
        return sha256(
            abi.encode(
                DOM_BUY, block.chainid, at, e,
                keccak256(abi.encodePacked(p.seats)), keccak256(abi.encodePacked(p.owners)), keccak256(abi.encodePacked(p.refs)), p.keyPart
            )
        );
    }

    function _buyKey(bytes32 e, uint256 pk, SeatBook.Purchase memory p) internal view returns (SeatBook.Key memory) {
        return _key(pk, _buyDigest(address(book), e, p));
    }

    function _send(bytes32 e, uint256 pk, SeatBook.Purchase memory p) internal {
        book.buy(e, p, _buyKey(e, pk, p));
    }

    function _sendReverts(bytes32 e, SeatBook.Key memory k, SeatBook.Purchase memory p, bytes memory err) internal {
        vm.expectRevert(err);
        book.buy(e, p, k);
    }

    function _buyReverts(bytes32 e, uint256 pk, SeatBook.Purchase memory p, bytes memory err) internal {
        _sendReverts(e, _buyKey(e, pk, p), p, err);
    }

    function _s(uint32 a) internal pure returns (uint32[] memory s) {
        s = new uint32[](1);
        s[0] = a;
    }

    function _s(uint32 a, uint32 b) internal pure returns (uint32[] memory s) {
        s = new uint32[](2);
        (s[0], s[1]) = (a, b);
    }

    function _s(uint32 a, uint32 b, uint32 c) internal pure returns (uint32[] memory s) {
        s = new uint32[](3);
        (s[0], s[1], s[2]) = (a, b, c);
    }

    function _run(uint32 from, uint256 n) internal pure returns (uint32[] memory s) {
        s = new uint32[](n);
        for (uint256 i = 0; i < n; i++) s[i] = from + uint32(i);
    }

    function _state(bytes32 e, uint32 seat) internal view returns (uint8) {
        return uint8(book.seatMap(e, seat, 1)[0]);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _taken(uint32 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SeatBook.SeatTaken.selector, seat);
    }

    function _badSeat(uint32 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SeatBook.BadSeat.selector, seat);
    }

    function _one(bytes memory b) internal pure returns (bytes[] memory p) {
        p = new bytes[](1);
        p[0] = b;
    }

    function _soldAt(bytes32 e, uint32 seat) internal view returns (uint48 blockNumber, uint48 index) {
        (uint48[] memory b, uint48[] memory x) = book.soldBlocks(e, seat, 1);
        return (b[0], x[0]);
    }

    // ---------- registration ----------
    function test_register_stores_and_names_the_event() public {
        bytes32 expected = _poolKey(address(this), bytes32("e2"));
        vm.expectEmit(true, false, false, true);
        emit Registered(expected, vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, 30, 930, 2);
        bytes32 e = book.register(bytes32("e2"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, 30, 930, 2);
        assertEq(e, expected);
        (address pay, uint32 seats, uint32 window, uint8 maxGroup, bool closed, address pass, uint32 notice, address controller) = book.events(e);
        assertEq(pay, vm.addr(PAY));
        assertEq(pass, vm.addr(PASS));
        assertEq(controller, ORGANISER);
        assertEq(seats, 10);
        assertEq(window, 30);
        assertEq(notice, 930);
        assertEq(maxGroup, 2);
        assertEq(closed, false);
        assertEq(book.registry(), address(registry));
        assertEq(book.MIN_NOTICE(), 15 minutes);
    }

    function test_register_refuses_a_second_time_and_bad_settings() public {
        address pay = vm.addr(PAY);
        address pass = vm.addr(PASS);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e1"), pay, pass, ORGANISER, SEATS, WINDOW, NOTICE, MAX);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e1"), address(0xDEAD), address(0xBEEF), address(0xC0DE), 1, 1, 901, 1); // a second registration cannot swap anyone
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), address(0), pass, ORGANISER, 10, 30, 930, 2);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, address(0), ORGANISER, 10, 30, 930, 2);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pay, ORGANISER, 10, 30, 930, 2); // one key for both jobs
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, ORGANISER, 0, 30, 930, 2);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, ORGANISER, 10, 30, 930, 0);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, ORGANISER, 10, 30, 929, 2); // a notice one second short of a reservation + 15 minutes
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, ORGANISER, 10, type(uint32).max, type(uint32).max, 2); // the sum does not wrap round
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, ORGANISER, 10, 0, 900, 2); // reservations that would never be live
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, pay, 10, 30, 930, 2); // a controller that is the pay witness
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(bytes32("e3"), pay, pass, pass, 10, 30, 930, 2); // ... or the pass witness
        book.register(bytes32("e3"), pay, pass, address(0), 1, 1, 901, 1); // the edges are allowed, and so is no controller
        (address stillPay,,,,, address stillPass,, address stillController) = book.events(ev);
        assertEq(stillPay, pay);
        assertEq(stillPass, pass);
        assertEq(stillController, ORGANISER);
    }

    function test_register_same_salt_other_sender_is_another_event() public {
        vm.prank(address(0xBEEF));
        bytes32 other = book.register(bytes32("e1"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 5, 30, 930, 1);
        assertTrue(other != ev);
        (, uint32 seats,,,,,,) = book.events(ev);
        assertEq(seats, SEATS);
    }

    function test_unknown_event_is_refused() public {
        _reserveReverts(bytes32("nope"), A, _s(1), _sel(SeatBook.BadEvent.selector));
        _buyReverts(bytes32("nope"), A, _purchaseOf(bytes32("nope"), A, _s(1)), _sel(SeatBook.BadEvent.selector));
    }

    // ---------- A: the event key is the registry's ----------

    /// The registry, deployed here, gives the account's pool event a key; the book gives the account's seat event the
    /// same key for the same salt, and never calls the registry to do it, nor to reserve or sell.
    function test_A_the_seat_event_has_the_pool_events_key_and_the_book_never_calls_the_registry() public {
        address account = address(0xACC0);
        bytes32 salt = bytes32("pool salt");
        vm.startPrank(account);
        registry.setKey(address(0x1551E4));
        bytes32 poolKey = registry.register(salt, 3, bytes32("root"), hex"0102");
        vm.stopPrank();
        assertEq(poolKey, _poolKey(account, salt));
        vm.expectCall(address(registry), "", 0);
        vm.prank(account);
        bytes32 seatKey = book.register(salt, vm.addr(PAY), vm.addr(PASS), account, SEATS, WINDOW, NOTICE, MAX);
        assertEq(seatKey, poolKey);
        _reserve(seatKey, A, _s(1));
        _send(seatKey, A, _purchaseOf(seatKey, A, _s(1)));
        vm.prank(account);
        book.closeSales(seatKey);
        // A book built with an address that has no code at all works the same: nothing is ever asked of it.
        SeatBook lone = new SeatBook(address(0xBEEF));
        vm.prank(account);
        bytes32 loneKey = lone.register(salt, vm.addr(PAY), vm.addr(PASS), account, SEATS, WINDOW, NOTICE, MAX);
        assertEq(loneKey, keccak256(abi.encode(DOM_EVENT_KEY, block.chainid, address(0xBEEF), account, salt)));
        assertTrue(loneKey != poolKey); // another registry is another key
    }

    /// Only the pool event's account can register its key: the key names its sender, so another sender with the same
    /// salt (or any salt) gets its own key, and the account's stays free until the account takes it, once.
    function test_A_another_sender_cannot_register_the_pool_events_key() public {
        address account = address(0xACC0);
        bytes32 salt = bytes32("pool salt");
        vm.prank(account);
        registry.setKey(address(0x1551E4));
        vm.prank(account);
        bytes32 poolKey = registry.register(salt, 3, bytes32("root"), hex"0102");
        address[4] memory others = [address(this), ORGANISER, address(0xBEEF), vm.addr(PAY)];
        for (uint256 i = 0; i < others.length; i++) {
            vm.prank(others[i]);
            bytes32 k = book.register(salt, vm.addr(PAY), vm.addr(PASS), ORGANISER, SEATS, WINDOW, NOTICE, MAX);
            assertTrue(k != poolKey);
            assertEq(k, _poolKey(others[i], salt));
            vm.prank(others[i]);
            k = book.register(poolKey, vm.addr(PAY), vm.addr(PASS), ORGANISER, SEATS, WINDOW, NOTICE, MAX); // the key as a salt
            assertTrue(k != poolKey);
        }
        (address pay,,,,,,,) = book.events(poolKey);
        assertEq(pay, address(0), "nobody else took it");
        vm.prank(account);
        assertEq(book.register(salt, vm.addr(PAY), vm.addr(PASS), account, SEATS, WINDOW, NOTICE, MAX), poolKey);
        vm.prank(account);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.register(salt, vm.addr(PAY), vm.addr(PASS), account, SEATS, WINDOW, NOTICE, MAX);
        // The same account and salt on another chain is another event, as in the registry.
        vm.chainId(999);
        vm.prank(account);
        bytes32 there = book.register(salt, vm.addr(PAY), vm.addr(PASS), account, SEATS, WINDOW, NOTICE, MAX);
        assertTrue(there != poolKey);
        assertEq(there, _poolKey(account, salt));
    }

    // ---------- reservations ----------
    function test_reserve_marks_the_seat_and_emits() public {
        vm.expectEmit(true, false, false, true);
        emit Reserved(ev, _keyId(A), _s(7), uint64(T0 + WINDOW));
        _reserve(ev, A, _s(7));
        assertEq(_state(ev, 7), 1);
        assertEq(_state(ev, 6), 0);
        assertEq(_state(ev, 8), 0);
        (uint48 b, uint48 x) = _soldAt(ev, 7);
        assertEq(b, 0, "a reserved seat has no sale");
        assertEq(x, 0);
    }

    function test_reserve_replay_and_second_reservation_by_the_key_are_refused() public {
        _reserve(ev, A, _s(7));
        _reserveReverts(ev, A, _s(7), _sel(SeatBook.KeyUsed.selector));
        _reserveReverts(ev, A, _s(8), _sel(SeatBook.KeyUsed.selector));
    }

    function test_reserve_of_a_reserved_or_sold_seat_is_refused() public {
        _reserve(ev, A, _s(7));
        _reserveReverts(ev, B, _s(7), _taken(7));
        _send(ev, A, _purchaseOf(ev, A, _s(7)));
        _reserveReverts(ev, B, _s(7), _taken(7));
        vm.warp(T0 + 10 * WINDOW);
        _reserveReverts(ev, B, _s(7), _taken(7)); // sold stays sold
    }

    function test_reservation_runs_out_at_its_last_second() public {
        _reserve(ev, A, _s(7));
        vm.warp(T0 + WINDOW - 1);
        assertEq(_state(ev, 7), 1);
        _reserveReverts(ev, B, _s(7), _taken(7));
        vm.warp(T0 + WINDOW);
        assertEq(_state(ev, 7), 0);
        _reserve(ev, B, _s(7));
        assertEq(_state(ev, 7), 1);
    }

    function test_group_reservation_is_all_or_none() public {
        _reserve(ev, A, _s(12));
        _reserveReverts(ev, B, _s(10, 11, 12), _taken(12));
        assertEq(_state(ev, 10), 0);
        assertEq(_state(ev, 11), 0);
        _reserve(ev, B, _s(10, 11, 13));
        assertEq(_state(ev, 10), 1);
        assertEq(_state(ev, 11), 1);
        assertEq(_state(ev, 13), 1);
    }

    function test_reserve_refuses_bad_groups_and_seats() public {
        _reserveReverts(ev, A, new uint32[](0), _sel(SeatBook.BadGroup.selector));
        _reserveReverts(ev, A, _run(1, MAX + 1), _sel(SeatBook.BadGroup.selector));
        _reserveReverts(ev, A, _s(5, 5), _badSeat(5));
        _reserveReverts(ev, A, _s(6, 5), _badSeat(5));
        _reserveReverts(ev, A, _s(SEATS), _badSeat(SEATS));
        _reserve(ev, A, _run(SEATS - MAX, MAX)); // the last seats, the largest group
    }

    function test_reserve_needs_one_pass_a_seat() public {
        uint32[] memory seats = _s(1, 2);
        SeatBook.Key memory k = _reserveKey(ev, A, seats);
        bytes[] memory one = _passes(ev, A, 1);
        vm.expectRevert(SeatBook.BadGroup.selector);
        book.reserve(ev, seats, k, one, FAR);
        bytes[] memory three = _passes(ev, A, 3);
        vm.expectRevert(SeatBook.BadGroup.selector);
        book.reserve(ev, seats, k, three, FAR);
    }

    function test_reserve_refuses_every_wrong_pass() public {
        uint32[] memory seats = _s(1, 2);
        SeatBook.Key memory k = _reserveKey(ev, A, seats);
        bytes[] memory p = _passes(ev, A, 2);
        bytes memory good0 = p[0];
        bytes memory good1 = p[1];
        bytes[15] memory wrong = [
            good0, // one pass used for two seats
            _pass(ev, B, 1), // another key's pass
            _passBy(PAY, ev, A, 1), // signed by the pay witness
            _passBy(STRANGER, ev, A, 1),
            _pass(bytes32("other"), A, 1), // a pass for another event
            _sig(PASS, _paidDigest(address(book), ev, A, 1, FAR)), // the pass witness over a paid message
            _sig(PASS, keccak256(abi.encode(DOM_PASS, address(book), ev, _keyId(A), uint256(1), FAR))), // this pass's OLD raw digest
            _sig(PASS, _passDigest(address(0xB00C), ev, A, 1, FAR)), // B: a pass for another book
            _sig(PASS, keccak256(abi.encode(DOM_PASS, ev, _keyId(A), uint256(1), FAR))), // B: the prototype's message, which named no book
            _sig(PASS, _passDigestUnder(keccak256("receipt-pool/proto-seat5/hold-pass"), 1)), // E: the prototype's label
            new bytes(65),
            abi.encodePacked(good1, bytes1(0)), // 66 bytes
            _cut(good1, 64), // 64 bytes
            _withV(good1, 29),
            _twin(good0) // the other valid form of pass 0 is still pass 0
        ];
        for (uint256 i = 0; i < wrong.length; i++) {
            p[1] = wrong[i];
            vm.expectRevert(SeatBook.BadToken.selector);
            book.reserve(ev, seats, k, p, FAR);
        }
        (p[0], p[1]) = (good1, good0); // the two passes swapped
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, k, p, FAR);
        (p[0], p[1]) = (_twin(good0), good1); // the other valid form, in its own place, is the same pass
        book.reserve(ev, seats, k, p, FAR);
        assertEq(_state(ev, 1), 1);
        assertEq(_state(ev, 2), 1);
    }

    function _passDigestUnder(bytes32 dom, uint256 i) internal view returns (bytes32) {
        return keccak256(abi.encode(dom, address(book), ev, _keyId(A), i, FAR));
    }

    function _cut(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) out[i] = b[i];
    }

    function _withV(bytes memory sig, uint8 v) internal pure returns (bytes memory out) {
        out = _cut(sig, 65);
        out[64] = bytes1(v);
    }

    /// The second signature every secp256k1 signature has: (r, N - s, the other v). ecrecover accepts both.
    function _twin(bytes memory sig) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = abi.decode(abi.encodePacked(_cut(sig, 64)), (bytes32, bytes32));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        return abi.encodePacked(r, bytes32(n - uint256(s)), bytes1(uint8(sig[64]) == 27 ? 28 : 27));
    }

    function test_reserve_refuses_a_signature_over_anything_else() public {
        bytes[] memory p = _passes(ev, A, 1);
        SeatBook.Key memory k = _reserveKey(ev, A, _s(2));
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // seats changed after signing
        k = _key(A, _reserveDigest(address(0xB00C), ev, _s(1)));
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // signed for another contract
        k = _key(A, _reserveDigest(address(book), bytes32("other"), _s(1)));
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // signed for another event
        vm.chainId(999);
        k = _reserveKey(ev, A, _s(1));
        vm.chainId(31337);
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // signed for another chain
        k = _key(A, sha256(abi.encode(keccak256("receipt-pool/proto-seat5/hold"), block.chainid, address(book), ev, keccak256(abi.encodePacked(_s(1))))));
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // E: under the prototype's label
        k = _key(A, sha256(abi.encode(DOM_BUY, block.chainid, address(book), ev, keccak256(abi.encodePacked(_s(1))))));
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), k, p, FAR); // under the purchase's label
        k = _reserveKey(ev, A, _s(1));
        SeatBook.Key memory forged = _reserveKey(ev, B, _s(1));
        (forged.x, forged.y) = (k.x, k.y); // A's public key, B's signature
        vm.expectRevert(SeatBook.BadSignature.selector);
        book.reserve(ev, _s(1), forged, p, FAR);
        book.reserve(ev, _s(1), k, p, FAR);
        assertEq(_state(ev, 1), 1);
    }

    /// The seats are checked first: a reservation or a purchase that lost a race reverts before any signature check.
    function test_a_lost_race_is_refused_before_any_signature_is_checked() public {
        _reserve(ev, A, _s(7));
        SeatBook.Key memory junk = SeatBook.Key(bytes32(uint256(1)), bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)));
        bytes[] memory p = _one(new bytes(65));
        vm.expectRevert(_taken(7));
        book.reserve(ev, _s(7), junk, p, FAR);
        SeatBook.Purchase memory q = _purchaseOf(ev, B, _s(7));
        q.paid = new bytes(65);
        _sendReverts(ev, junk, q, _taken(7));
    }

    // ---------- purchases ----------
    function test_buy_of_own_reservation_sells_the_seats_and_emits() public {
        uint32[] memory seats = _s(58, 59, 60);
        _reserve(ev, A, seats);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, seats);
        vm.expectEmit(true, false, false, true);
        emit Sold(ev, _keyId(A), 0, seats, p.owners, p.refs, p.keyPart);
        _send(ev, A, p);
        for (uint32 q = 58; q <= 60; q++) assertEq(_state(ev, q), 2);
        assertEq(_state(ev, 57), 0);
        assertEq(_state(ev, 61), 0);
    }

    function test_buy_with_no_reservation_and_then_the_key_is_spent() public {
        _send(ev, A, _purchaseOf(ev, A, _s(3)));
        assertEq(_state(ev, 3), 2);
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(4)), _sel(SeatBook.KeyUsed.selector));
        _reserveReverts(ev, A, _s(4), _sel(SeatBook.KeyUsed.selector));
        _buyReverts(ev, B, _purchaseOf(ev, B, _s(3)), _taken(3));
    }

    function test_buy_of_another_keys_reserved_seat_is_refused() public {
        _reserve(ev, A, _s(3, 4));
        _buyReverts(ev, B, _purchaseOf(ev, B, _s(4)), _taken(4));
        _buyReverts(ev, B, _purchaseOf(ev, B, _s(2, 3)), _taken(3));
        assertEq(_state(ev, 2), 0);
        _send(ev, A, _purchaseOf(ev, A, _s(3, 4)));
    }

    function test_holder_may_add_a_free_seat_but_not_a_reserved_one() public {
        _reserve(ev, A, _s(3));
        _reserve(ev, B, _s(5));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(3, 5)), _taken(5));
        _send(ev, A, _purchaseOf(ev, A, _s(3, 4)));
        assertEq(_state(ev, 3), 2);
        assertEq(_state(ev, 4), 2);
        assertEq(_state(ev, 5), 1);
    }

    function test_a_reservation_that_ran_out_gives_no_right_to_the_seat() public {
        _reserve(ev, A, _s(3));
        vm.warp(T0 + WINDOW);
        _reserve(ev, B, _s(3));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(3)), _taken(3));
        _send(ev, B, _purchaseOf(ev, B, _s(3)));
        vm.warp(T0 + 3 * WINDOW);
        _send(ev, A, _purchaseOf(ev, A, _s(9))); // A's key reserved once, never bought: it can still buy a free seat
    }

    function test_buy_refuses_every_wrong_payment() public {
        uint32[] memory seats = _s(59, 60);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, seats);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        bytes memory good = p.paid;
        bytes32 listed = keccak256(abi.encodePacked(seats));
        bytes[21] memory wrong = [
            _paid(ev, A, _s(59)), // paid for one seat of the group
            _paid(ev, A, _s(60)), // ... or the other
            _paid(ev, A, _s(58, 59)), // paid for another group
            _paid(ev, A, _s(60, 59)), // these seats in another order
            _paid(ev, A, _s(58, 59, 60)), // paid for more than is asked for
            _paid(ev, B, seats), // another buyer's
            _paidBy(PASS, ev, A, seats), // the pass witness cannot sell
            _paidBy(STRANGER, ev, A, seats),
            _pass(ev, A, 0), // a reservation pass as payment
            _sig(PAY, _passDigest(address(book), ev, A, 59, FAR)), // the pay witness over a pass message
            _sig(PAY, _typedAt(address(book), keccak256(abi.encode(SEAT_PAID_ONE, ev, _keyId(A), uint32(59), FAR)))), // the one-seat payment before this one
            _sig(PAY, _typedAt(address(book), keccak256(abi.encode(SEAT_PAID_ONE, ev, _keyId(A), listed, FAR)))), // this payment under the old type
            _sig(PAY, _typedAt(address(book), keccak256(abi.encode(SEAT_PAID, ev, _keyId(A), keccak256(abi.encode(seats)), FAR)))), // the list with its offset and length
            _sig(PAY, keccak256(abi.encode(DOM_PAID, address(book), ev, _keyId(A), uint32(59), FAR))), // the raw digest before typed data
            _paid(bytes32("other"), A, seats), // another event's
            _sig(PAY, _paidDigest(address(0xB00C), ev, A, seats, FAR)), // B: a payment for another book
            new bytes(0),
            new bytes(65),
            _cut(good, 64),
            _withV(good, 0),
            abi.encodePacked(good, good) // two signatures, one a seat, as before
        ];
        for (uint256 i = 0; i < wrong.length; i++) {
            p.paid = wrong[i];
            _sendReverts(ev, k, p, _sel(SeatBook.BadToken.selector));
        }
        p.paid = _twin(good);
        book.buy(ev, p, k);
        assertEq(_state(ev, 59), 2);
        assertEq(_state(ev, 60), 2);
    }

    // ---------- one payment, one list: signatures never add up and never divide ----------

    /// A pays for one seat and loses it to a reservation; the witness signs a replacement for the same payment, with
    /// the same time. The reservation runs out, so both seats are free: A still gets one of them, not both.
    function test_M1_a_replacement_signature_does_not_add_a_seat() public {
        _reserve(ev, B, _s(5));
        bytes memory forFive = _paid(ev, A, _s(5));
        bytes memory forSix = _paid(ev, A, _s(6));
        vm.warp(T0 + WINDOW);
        assertEq(_state(ev, 5), 0);
        assertEq(_state(ev, 6), 0);
        SeatBook.Purchase memory both = _purchaseOf(ev, A, _s(5, 6));
        bytes[4] memory tries = [forFive, forSix, abi.encodePacked(forFive, forSix), abi.encodePacked(forSix, forFive)];
        for (uint256 i = 0; i < tries.length; i++) {
            both.paid = tries[i];
            _buyReverts(ev, A, both, _sel(SeatBook.BadToken.selector));
        }
        _send(ev, A, _purchaseOf(ev, A, _s(6)));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(5)), _sel(SeatBook.KeyUsed.selector)); // and the first list is dead with it
        assertEq(_state(ev, 5), 0);
    }

    /// A pays for a pair, one of its seats is sold to another key, and the witness gives the money back. The payment
    /// buys nothing any more, though its time has not run out and the other seat is free.
    function test_M1_a_payment_for_a_pair_is_dead_once_one_of_them_is_sold() public {
        SeatBook.Purchase memory pair = _purchaseOf(ev, A, _s(5, 6));
        _send(ev, B, _purchaseOf(ev, B, _s(5)));
        _buyReverts(ev, A, pair, _taken(5));
        SeatBook.Purchase memory rest = _purchaseOf(ev, A, _s(6));
        rest.paid = pair.paid;
        _buyReverts(ev, A, rest, _sel(SeatBook.BadToken.selector));
        assertEq(_state(ev, 6), 0);
    }

    /// Whatever two different lists are, the payment for one never buys the other.
    function testFuzz_M1_a_payment_buys_its_own_list_only(uint256 paidMask, uint256 askedMask) public {
        uint32[] memory paidFor = _fromMask(paidMask);
        uint32[] memory asked = _fromMask(askedMask);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, asked);
        p.paid = _paid(ev, A, paidFor);
        if (keccak256(abi.encode(paidFor)) == keccak256(abi.encode(asked))) _send(ev, A, p);
        else _buyReverts(ev, A, p, _sel(SeatBook.BadToken.selector));
    }

    /// 1 to MAX seats, ascending, out of the first six, so that equal, nested and overlapping lists are common.
    function _fromMask(uint256 mask) internal pure returns (uint32[] memory s) {
        uint256 n;
        uint32[] memory all = new uint32[](MAX);
        for (uint32 q = 0; q < 6 && n < MAX; q++) if ((mask >> q) & 1 == 1) all[n++] = q;
        if (n == 0) return _s(uint32(mask >> 8) % 6);
        s = new uint32[](n);
        for (uint256 i = 0; i < n; i++) s[i] = all[i];
    }

    function test_payment_is_for_one_seat_and_a_lost_race_needs_a_new_signature() public {
        // A paid for seat 5 with no reservation; B takes seat 5 first.
        SeatBook.Purchase memory mine = _purchaseOf(ev, A, _s(5));
        _send(ev, B, _purchaseOf(ev, B, _s(5)));
        _buyReverts(ev, A, mine, _taken(5));
        // The same payment cannot be pointed at seat 6...
        SeatBook.Purchase memory moved = _purchaseOf(ev, A, _s(6));
        moved.paid = mine.paid;
        _buyReverts(ev, A, moved, _sel(SeatBook.BadToken.selector));
        // ...until the witness signs for seat 6. A's key was not used up by the lost race.
        _send(ev, A, _purchaseOf(ev, A, _s(6)));
        assertEq(_state(ev, 6), 2);
    }

    function test_one_payment_cannot_pay_for_two_seats() public {
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(1, 2));
        p.paid = _paid(ev, A, _s(1));
        _buyReverts(ev, A, p, _sel(SeatBook.BadToken.selector));
    }

    function test_buy_refuses_bad_groups() public {
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(1, 2));
        p.owners[1] = address(0);
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        p = _purchaseOf(ev, A, _s(1, 2));
        p.refs[0] = bytes32(0);
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        // Lists of the wrong length, every item in them good: only the count is wrong.
        address[] memory owners3 = new address[](3);
        (owners3[0], owners3[1], owners3[2]) = (address(0xA1), address(0xA2), address(0xA3));
        address[] memory owners1 = new address[](1);
        owners1[0] = address(0xA1);
        bytes32[] memory refs3 = new bytes32[](3);
        (refs3[0], refs3[1], refs3[2]) = (bytes32("r1"), bytes32("r2"), bytes32("r3"));
        bytes32[] memory refs1 = new bytes32[](1);
        refs1[0] = bytes32("r1");
        p = _purchaseOf(ev, A, _s(1, 2));
        p.owners = owners3;
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        p.owners = owners1;
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        p = _purchaseOf(ev, A, _s(1, 2));
        p.refs = refs3;
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        p.refs = refs1;
        _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        _buyReverts(ev, A, _purchaseOf(ev, A, new uint32[](0)), _sel(SeatBook.BadGroup.selector));
        _buyReverts(ev, A, _purchaseOf(ev, A, _run(1, MAX + 1)), _sel(SeatBook.BadGroup.selector));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(2, 2)), _badSeat(2));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(3, 2)), _badSeat(2));
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(SEATS)), _badSeat(SEATS));
        _send(ev, A, _purchaseOf(ev, A, _run(SEATS - MAX, MAX)));
    }

    function test_buy_signature_covers_seats_owners_refs_and_the_key_part() public {
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(1, 2));
        SeatBook.Key memory k = _buyKey(ev, A, p);
        address owner = p.owners[1];
        p.owners[1] = address(0xDEAD);
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector));
        p.owners[1] = owner;
        bytes32 ref = p.refs[0];
        p.refs[0] = bytes32("x");
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector));
        p.refs[0] = ref;
        bytes32 keyPart = p.keyPart;
        p.keyPart = bytes32("y");
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector));
        p.keyPart = keyPart;
        (p.owners[0], p.owners[1]) = (p.owners[1], p.owners[0]);
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector));
        (p.owners[0], p.owners[1]) = (p.owners[1], p.owners[0]);
        (p.refs[0], p.refs[1]) = (p.refs[1], p.refs[0]);
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector));
        (p.refs[0], p.refs[1]) = (p.refs[1], p.refs[0]);
        SeatBook.Purchase memory moved = _purchaseOf(ev, A, _s(1, 3)); // genuine payments for other seats, the first signature
        _sendReverts(ev, k, moved, _sel(SeatBook.BadSignature.selector));
        p.paidUntil = FAR - 1; // the key does not sign the payment's time: another payment for the same seats buys the same
        p.paid = _sig(PAY, _paidDigest(address(book), ev, A, _s(1, 2), FAR - 1));
        book.buy(ev, p, k);
    }

    function test_buy_refuses_a_key_signature_over_anything_else() public {
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(1));
        _sendReverts(ev, _key(A, _buyDigest(address(0xB00C), ev, p)), p, _sel(SeatBook.BadSignature.selector)); // another contract
        _sendReverts(ev, _key(A, _buyDigest(address(book), bytes32("other"), p)), p, _sel(SeatBook.BadSignature.selector)); // another event
        vm.chainId(999);
        SeatBook.Key memory there = _buyKey(ev, A, p);
        vm.chainId(31337);
        _sendReverts(ev, there, p, _sel(SeatBook.BadSignature.selector)); // another chain
        bytes32 proto = sha256(
            abi.encode(
                keccak256("receipt-pool/proto-seat5/claim"), block.chainid, address(book), ev,
                keccak256(abi.encodePacked(p.seats)), keccak256(abi.encodePacked(p.owners)), keccak256(abi.encodePacked(p.refs)), p.keyPart
            )
        );
        _sendReverts(ev, _key(A, proto), p, _sel(SeatBook.BadSignature.selector)); // E: the prototype's label
        _sendReverts(ev, _key(A, _reserveDigest(address(book), ev, p.seats)), p, _sel(SeatBook.BadSignature.selector)); // a reservation's
        SeatBook.Key memory forged = _buyKey(ev, B, p);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        (forged.x, forged.y) = (k.x, k.y);
        _sendReverts(ev, forged, p, _sel(SeatBook.BadSignature.selector)); // A's public key, B's signature
        book.buy(ev, p, k);
    }

    function test_a_refused_call_leaves_no_trace() public {
        bytes memory before_ = book.seatMap(ev, 0, SEATS);
        _reserve(ev, A, _s(50));
        _reserveReverts(ev, B, _s(49, 50), _taken(50));
        SeatBook.Purchase memory p = _purchaseOf(ev, C, _s(48, 49));
        p.paid = _paid(ev, C, _s(48));
        _buyReverts(ev, C, p, _sel(SeatBook.BadToken.selector));
        bytes memory after_ = book.seatMap(ev, 0, SEATS);
        before_[50] = 0x01;
        assertEq(after_, before_);
        _reserve(ev, B, _s(49)); // B's and C's keys were not used up by the refusals
        _send(ev, C, _purchaseOf(ev, C, _s(48)));
    }

    function test_events_do_not_share_seats_or_keys() public {
        bytes32 e2 = _register(bytes32("e2"));
        _reserve(ev, A, _s(1));
        assertEq(_state(e2, 1), 0);
        _reserve(e2, A, _s(1)); // the same key is fresh in another event
        _send(ev, A, _purchaseOf(ev, A, _s(1)));
        assertEq(_state(ev, 1), 2);
        assertEq(_state(e2, 1), 1);
        (uint48 count,) = book.headOf(e2);
        assertEq(count, 0, "another event's head did not move");
    }

    function test_a_sold_seat_remembers_the_block_and_index_of_its_sale() public {
        vm.roll(7_000_001);
        _reserve(ev, A, _s(10, 11));
        _reserve(ev, C, _s(20));
        vm.roll(7_000_050);
        _send(ev, A, _purchaseOf(ev, A, _s(10, 11)));
        vm.roll(7_000_090);
        _send(ev, B, _purchaseOf(ev, B, _s(12)));
        (uint48[] memory b, uint48[] memory x) = book.soldBlocks(ev, 9, 5); // seats 9..13
        assertEq(b.length, 5);
        assertEq(x.length, 5);
        assertEq(b[0], 0);
        assertEq(b[1], 7_000_050);
        assertEq(b[2], 7_000_050);
        assertEq(b[3], 7_000_090);
        assertEq(b[4], 0);
        assertEq(x[0], 0);
        assertEq(x[1], 0);
        assertEq(x[2], 1);
        assertEq(x[3], 2);
        assertEq(x[4], 0);
        (uint48 b20, uint48 x20) = _soldAt(ev, 20);
        assertEq(b20, 0, "a reserved seat has no sale block");
        assertEq(x20, 0);
        assertEq(book.seatMap(ev, 9, 5), hex"0002020200");
        vm.roll(8_000_000);
        _reserveReverts(ev, 1004, _s(10), _taken(10)); // and the block number in the word does not make it look free
        _buyReverts(ev, 1005, _purchaseOf(ev, 1005, _s(11)), _taken(11));
        vm.warp(type(uint48).max - WINDOW); // nor does any time a reservation can still be made at: a sale never runs out
        _reserveReverts(ev, 1007, _s(12), _taken(12));
        assertEq(book.seatMap(ev, 12, 1), hex"02");
    }

    function test_seat_map_pages() public {
        _reserve(ev, A, _s(10, 11));
        _send(ev, B, _purchaseOf(ev, B, _s(12)));
        assertEq(book.seatMap(ev, 9, 5), hex"0001010200");
        assertEq(book.seatMap(ev, 12, 1), hex"02");
        assertEq(book.seatMap(ev, 0, 0), hex"");
        (uint48[] memory b, uint48[] memory x) = book.soldBlocks(ev, 0, 0);
        assertEq(b.length, 0);
        assertEq(x.length, 0);
    }

    function testFuzz_a_group_is_reserved_then_sold_and_nothing_else_moves(uint256 seed) public {
        uint256 n = 1 + (seed % MAX);
        uint32[] memory seats = new uint32[](n);
        uint32 q = uint32((seed >> 8) % 20);
        for (uint256 i = 0; i < n; i++) {
            seats[i] = q;
            q += 1 + uint32((seed >> (16 + 8 * i)) % 20);
        }
        _reserve(ev, A, seats);
        bytes memory map = book.seatMap(ev, 0, SEATS);
        uint256 reserved;
        for (uint256 i = 0; i < SEATS; i++) if (map[i] == 0x01) reserved++;
        assertEq(reserved, n);
        vm.warp(T0 + (seed % WINDOW));
        _send(ev, A, _purchaseOf(ev, A, seats));
        map = book.seatMap(ev, 0, SEATS);
        uint256 sold;
        for (uint256 i = 0; i < SEATS; i++) {
            if (map[i] == 0x02) sold++;
            else assertEq(uint8(map[i]), 0);
        }
        assertEq(sold, n);
        for (uint256 i = 0; i < n; i++) assertEq(uint8(map[seats[i]]), 2);
        (uint48 count,) = book.headOf(ev);
        assertEq(count, n);
    }

    // ---- Witness signatures carry the time they stop working. ----

    function _passUntil(bytes32 e, uint256 pk, uint256 i, uint48 until) internal view returns (bytes memory) {
        return _sig(PASS, _passDigest(address(book), e, pk, i, until));
    }

    function _paidUntil(bytes32 e, uint256 pk, uint32 seat, uint48 until) internal view returns (bytes memory) {
        return _sig(PAY, _paidDigest(address(book), e, pk, seat, until));
    }

    function test_a_pass_works_until_its_time_and_not_a_second_after() public {
        uint48 until = uint48(T0 + 120);
        uint32[] memory seats = _s(1);
        SeatBook.Key memory k = _reserveKey(ev, A, seats);
        bytes[] memory p = _one(_passUntil(ev, A, 0, until));
        // the time it is presented with is the time the witness signed: a later one is another message
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, k, p, until + 1);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, k, p, FAR);
        vm.warp(until + 1);
        vm.expectRevert(SeatBook.Expired.selector);
        book.reserve(ev, seats, k, p, until);
        vm.expectRevert(SeatBook.Expired.selector); // claiming an earlier time does not help either
        book.reserve(ev, seats, k, p, until - 1);
        vm.warp(until);
        book.reserve(ev, seats, k, p, until); // the last second it works
        assertEq(_state(ev, 1), 1);
    }

    function test_a_payment_signature_works_until_its_time_and_not_a_second_after() public {
        uint48 until = uint48(T0 + 120);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(3));
        p.paid = _paidUntil(ev, A, 3, until);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        p.paidUntil = until + 1;
        _sendReverts(ev, k, p, _sel(SeatBook.BadToken.selector));
        p.paidUntil = FAR;
        _sendReverts(ev, k, p, _sel(SeatBook.BadToken.selector));
        vm.warp(until + 1);
        p.paidUntil = until;
        _sendReverts(ev, k, p, _sel(SeatBook.Expired.selector));
        assertEq(_state(ev, 3), 0);
        vm.warp(until);
        book.buy(ev, p, k);
        assertEq(_state(ev, 3), 2);
    }

    /// A paid for seat 5 but another buyer's reservation was in the way. Before the fix A's signature worked
    /// again once that reservation ran out, even after a refund. Now it has run out first.
    function test_a_payment_signature_does_not_wake_up_when_the_seat_frees() public {
        uint48 until = uint48(T0 + 120); // shorter than a reservation (WINDOW)
        assertLt(120, WINDOW);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(5));
        p.paid = _paidUntil(ev, A, 5, until);
        p.paidUntil = until;
        SeatBook.Key memory k = _buyKey(ev, A, p);
        _reserve(ev, B, _s(5));
        _sendReverts(ev, k, p, _taken(5));
        // ... the witness refunds A (or seats A elsewhere). B never buys; the reservation runs out.
        vm.warp(T0 + WINDOW);
        assertEq(_state(ev, 5), 0);
        _sendReverts(ev, k, p, _sel(SeatBook.Expired.selector));
        vm.prank(address(0xBEEF)); // nor can a stranger send A's old call again
        vm.expectRevert(SeatBook.Expired.selector);
        book.buy(ev, p, k);
        assertEq(_state(ev, 5), 0);
    }

    /// A reservation that lost its race could be sent again by anyone once its seats freed up, using up the
    /// buyer's key. Now the old call dies with its passes, and the buyer's key is still good for a new one.
    function test_a_lost_reservation_cannot_be_replayed_after_its_passes_run_out() public {
        uint48 until = uint48(T0 + 120);
        uint32[] memory seats = _s(10, 11);
        SeatBook.Key memory k = _reserveKey(ev, A, seats);
        bytes[] memory p = new bytes[](2);
        (p[0], p[1]) = (_passUntil(ev, A, 0, until), _passUntil(ev, A, 1, until));
        _reserve(ev, B, _s(11));
        vm.expectRevert(_taken(11));
        book.reserve(ev, seats, k, p, until);
        vm.warp(T0 + WINDOW); // B's reservation is over: both seats are free again
        vm.prank(address(0xBEEF));
        vm.expectRevert(SeatBook.Expired.selector);
        book.reserve(ev, seats, k, p, until);
        // A asks for new passes and reserves other seats with the same key
        uint48 later = uint48(T0 + WINDOW + 120);
        uint32[] memory other = _s(12, 13);
        (p[0], p[1]) = (_passUntil(ev, A, 0, later), _passUntil(ev, A, 1, later));
        book.reserve(ev, other, _reserveKey(ev, A, other), p, later);
        assertEq(_state(ev, 12), 1);
        assertEq(_state(ev, 13), 1);
    }

    function test_passes_of_one_call_share_one_time() public {
        uint48 until = uint48(T0 + 120);
        uint32[] memory seats = _s(20, 21);
        SeatBook.Key memory k = _reserveKey(ev, A, seats);
        bytes[] memory p = new bytes[](2);
        (p[0], p[1]) = (_passUntil(ev, A, 0, until), _passUntil(ev, A, 1, until + 60));
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, k, p, until);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, k, p, until + 60);
    }

    // ---- The controller: close sales at once, replace the witnesses after notice. Nothing else, and nobody else. ----

    uint256 internal constant PAY2 = 0xA11CE2;
    uint256 internal constant PASS2 = 0xB0B2;

    event SalesClosed(bytes32 indexed eventKey);
    event WitnessesProposed(bytes32 indexed eventKey, address payWitness, address passWitness, uint48 from);
    event ProposalWithdrawn(bytes32 indexed eventKey);
    event WitnessesReplaced(bytes32 indexed eventKey, address payWitness, address passWitness);

    function _closed(bytes32 e) internal view returns (bool closed) {
        (,,,, closed,,,) = book.events(e);
    }

    function _witnesses(bytes32 e) internal view returns (address pay, address pass) {
        (pay,,,,, pass,,) = book.events(e);
    }

    function test_only_the_events_own_controller_has_the_powers() public {
        bytes32 none = book.register(bytes32("nobody"), vm.addr(PAY), vm.addr(PASS), address(0), SEATS, WINDOW, NOTICE, MAX);
        vm.prank(ORGANISER);
        bytes32 theirs = book.register(bytes32("theirs"), vm.addr(PAY), vm.addr(PASS), address(0xCAFE), SEATS, WINDOW, NOTICE, MAX);
        address[5] memory callers = [address(this), vm.addr(PAY), vm.addr(PASS), address(0xBEEF), address(0)];
        bytes32[4] memory targets = [ev, none, theirs, bytes32("never registered")];
        for (uint256 t = 0; t < targets.length; t++) {
            for (uint256 i = 0; i < callers.length; i++) {
                vm.startPrank(callers[i]);
                vm.expectRevert(SeatBook.NotController.selector);
                book.closeSales(targets[t]);
                vm.expectRevert(SeatBook.NotController.selector);
                book.proposeWitnesses(targets[t], vm.addr(PAY2), vm.addr(PASS2));
                vm.expectRevert(SeatBook.NotController.selector);
                book.withdrawProposal(targets[t]);
                vm.stopPrank();
            }
        }
        // the controller of one event is nobody in another, even one it registered itself
        vm.startPrank(ORGANISER);
        vm.expectRevert(SeatBook.NotController.selector);
        book.closeSales(theirs);
        vm.expectRevert(SeatBook.NotController.selector);
        book.closeSales(none);
        book.closeSales(ev);
        vm.stopPrank();
        assertEq(_closed(ev), true);
        assertEq(_closed(theirs), false);
        assertEq(_closed(none), false);
    }

    function test_closing_stops_new_reservations_at_once_and_lets_a_reserved_seat_be_bought() public {
        _reserve(ev, A, _s(1, 2));
        _reserve(ev, C, _s(7));
        _send(ev, B, _purchaseOf(ev, B, _s(3)));
        bytes memory before = book.seatMap(ev, 0, SEATS);
        (uint48[] memory soldBefore, uint48[] memory indexesBefore) = book.soldBlocks(ev, 0, 5);
        vm.expectEmit(true, false, false, true);
        emit SalesClosed(ev);
        vm.prank(ORGANISER);
        book.closeSales(ev);
        assertEq(book.seatMap(ev, 0, SEATS), before); // closing moved no seat
        (uint48[] memory soldAfter, uint48[] memory indexesAfter) = book.soldBlocks(ev, 0, 5);
        assertEq(keccak256(abi.encode(soldAfter, indexesAfter)), keccak256(abi.encode(soldBefore, indexesBefore)));
        // nothing new: no reservation, and no purchase of a seat nobody had reserved
        _reserveReverts(ev, D, _s(5), _sel(SeatBook.Closed.selector));
        _buyReverts(ev, D, _purchaseOf(ev, D, _s(6)), _sel(SeatBook.Closed.selector));
        // a buyer who had reserved is not shut out half way: A buys both seats
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(1, 2, 6)), _sel(SeatBook.Closed.selector)); // but not a free seat along with them
        _buyReverts(ev, A, _purchaseOf(ev, A, _s(1, 7)), _taken(7)); // nor another buyer's reserved seat
        _send(ev, A, _purchaseOf(ev, A, _s(1, 2)));
        assertEq(_state(ev, 1), 2);
        assertEq(_state(ev, 2), 2);
        // C's reservation runs out before C pays: after that the seat cannot be bought, by C or anyone
        vm.warp(T0 + WINDOW - 1);
        _buyReverts(ev, D, _purchaseOf(ev, D, _s(7)), _taken(7));
        vm.warp(T0 + WINDOW);
        _buyReverts(ev, C, _purchaseOf(ev, C, _s(7)), _sel(SeatBook.Closed.selector));
        _buyReverts(ev, D, _purchaseOf(ev, D, _s(7)), _sel(SeatBook.Closed.selector));
        assertEq(_state(ev, 7), 0);
        // another event goes on selling
        bytes32 e2 = _register(bytes32("e2"));
        _reserve(e2, D, _s(5));
        _send(e2, D, _purchaseOf(e2, D, _s(5, 6))); // a reserved seat and a free one together, as always when open
    }

    function test_new_witnesses_take_over_only_after_the_notice() public {
        (address pay, address pass) = (vm.addr(PAY2), vm.addr(PASS2));
        vm.expectRevert(SeatBook.NoProposal.selector);
        book.replaceWitnesses(ev);
        vm.warp(T0 + 50);
        vm.expectEmit(true, false, false, true);
        emit WitnessesProposed(ev, pay, pass, uint48(T0 + 50 + NOTICE));
        vm.prank(ORGANISER);
        book.proposeWitnesses(ev, pay, pass);
        (address pPay, uint48 from, address pPass) = book.proposals(ev);
        assertEq(pPay, pay);
        assertEq(pPass, pass);
        assertEq(from, T0 + 50 + NOTICE);
        // through the whole notice the present witnesses still sign, and sales are open
        vm.warp(T0 + 50 + NOTICE - 1);
        vm.expectRevert(SeatBook.TooEarly.selector);
        book.replaceWitnesses(ev);
        _reserve(ev, A, _s(1));
        _send(ev, A, _purchaseOf(ev, A, _s(1)));
        (address nowPay, address nowPass) = _witnesses(ev);
        assertEq(nowPay, vm.addr(PAY));
        assertEq(nowPass, vm.addr(PASS));
        // in the last second of the notice an old payment naming that very second still buys, and nothing replaces it
        vm.warp(T0 + 50 + NOTICE);
        vm.expectRevert(SeatBook.TooEarly.selector);
        book.replaceWitnesses(ev);
        SeatBook.Purchase memory last = _purchaseOf(ev, B, _s(2));
        last.paid = _paidUntil(ev, B, 2, from);
        last.paidUntil = from;
        _send(ev, B, last);
        // a second later anyone may put it into force
        vm.warp(T0 + 50 + NOTICE + 1);
        vm.expectEmit(true, false, false, true);
        emit WitnessesReplaced(ev, pay, pass);
        vm.prank(address(0xBEEF));
        book.replaceWitnesses(ev);
        (nowPay, nowPass) = _witnesses(ev);
        assertEq(nowPay, pay);
        assertEq(nowPass, pass);
        (, from,) = book.proposals(ev);
        assertEq(from, 0);
        vm.expectRevert(SeatBook.NoProposal.selector); // once
        book.replaceWitnesses(ev);
    }

    function test_after_a_replacement_the_old_signatures_buy_nothing_and_the_new_ones_do() public {
        _reserve(ev, A, _s(1)); // reserved under the old witnesses
        _send(ev, B, _purchaseOf(ev, B, _s(9))); // sold under the old witnesses
        vm.prank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        vm.warp(T0 + NOTICE + 1);
        book.replaceWitnesses(ev);
        assertEq(_state(ev, 9), 2); // a sold seat stays sold
        // old passes and old payments are dead
        _reserveReverts(ev, C, _s(5), _sel(SeatBook.BadToken.selector));
        _buyReverts(ev, C, _purchaseOf(ev, C, _s(6)), _sel(SeatBook.BadToken.selector));
        // the new pass witness's pass reserves; the new pay witness's signature buys
        uint32[] memory seats = _s(5);
        book.reserve(ev, seats, _reserveKey(ev, C, seats), _one(_sig(PASS2, _passDigest(address(book), ev, C, 0, FAR))), FAR);
        assertEq(_state(ev, 5), 1);
        SeatBook.Purchase memory p = _purchaseOf(ev, C, seats);
        p.paid = _sig(PASS2, _paidDigest(address(book), ev, C, 5, FAR)); // the new PASS witness still cannot sell
        _buyReverts(ev, C, p, _sel(SeatBook.BadToken.selector));
        p.paid = _sig(PAY2, _paidDigest(address(book), ev, C, 5, FAR));
        _send(ev, C, p);
        assertEq(_state(ev, 5), 2);
    }

    function test_a_leak_is_closed_at_once_and_sales_open_again_with_the_new_witnesses() public {
        vm.startPrank(ORGANISER);
        book.closeSales(ev);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        vm.stopPrank();
        vm.warp(T0 + NOTICE);
        _reserveReverts(ev, A, _s(1), _sel(SeatBook.Closed.selector)); // closed through the whole notice: the thief's key is useless
        vm.warp(T0 + NOTICE + 1);
        book.replaceWitnesses(ev);
        assertEq(_closed(ev), false);
        uint32[] memory seats = _s(1);
        book.reserve(ev, seats, _reserveKey(ev, A, seats), _one(_sig(PASS2, _passDigest(address(book), ev, A, 0, FAR))), FAR);
        assertEq(_state(ev, 1), 1);
    }

    /// Closing withdraws the proposal made before it: nobody can use it to open the sales again,
    /// whether its notice had passed or not. A proposal made after the close opens them, by its own notice.
    function test_closing_withdraws_a_pending_proposal_and_only_a_later_one_reopens() public {
        for (uint256 ripe = 0; ripe < 2; ripe++) {
            bytes32 e = _register(bytes32(ripe + 100));
            vm.startPrank(ORGANISER);
            book.proposeWitnesses(e, vm.addr(PAY), vm.addr(PASS2)); // the same pay witness: the case the close is for
            vm.warp(block.timestamp + (ripe == 1 ? NOTICE + 1 : 10));
            vm.expectEmit(true, false, false, true);
            emit SalesClosed(e);
            vm.expectEmit(true, false, false, true);
            emit ProposalWithdrawn(e);
            book.closeSales(e);
            vm.stopPrank();
            (address pay, uint48 from, address pass) = book.proposals(e);
            assertEq(pay, address(0));
            assertEq(from, 0);
            assertEq(pass, address(0));
            vm.warp(block.timestamp + 10 * uint256(NOTICE));
            vm.prank(address(0xBAD));
            vm.expectRevert(SeatBook.NoProposal.selector);
            book.replaceWitnesses(e);
            assertEq(_closed(e), true);
            _buyReverts(e, A, _purchaseOf(e, A, _s(9)), _sel(SeatBook.Closed.selector));
            vm.prank(ORGANISER);
            book.proposeWitnesses(e, vm.addr(PAY2), vm.addr(PASS2));
            vm.warp(block.timestamp + NOTICE + 1);
            book.replaceWitnesses(e);
            assertEq(_closed(e), false);
        }
    }

    function test_closing_with_no_proposal_says_only_that() public {
        vm.recordLogs();
        vm.prank(ORGANISER);
        book.closeSales(ev);
        assertEq(vm.getRecordedLogs().length, 1);
    }

    function test_a_proposal_can_be_withdrawn_or_made_again_and_the_notice_starts_again() public {
        vm.startPrank(ORGANISER);
        vm.expectRevert(SeatBook.NoProposal.selector);
        book.withdrawProposal(ev);
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.proposeWitnesses(ev, address(0), vm.addr(PASS2));
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.proposeWitnesses(ev, vm.addr(PAY2), address(0));
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PAY2));
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.proposeWitnesses(ev, ORGANISER, vm.addr(PASS2)); // the controller is never a witness
        vm.expectRevert(SeatBook.BadEvent.selector);
        book.proposeWitnesses(ev, vm.addr(PAY2), ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        vm.warp(T0 + NOTICE - 10);
        book.proposeWitnesses(ev, address(0x1111), address(0x2222)); // made again: the notice starts again
        vm.stopPrank();
        vm.warp(T0 + NOTICE);
        vm.expectRevert(SeatBook.TooEarly.selector);
        book.replaceWitnesses(ev);
        vm.warp(T0 + NOTICE - 10 + NOTICE);
        vm.expectEmit(true, false, false, true);
        emit ProposalWithdrawn(ev);
        vm.prank(ORGANISER);
        book.withdrawProposal(ev);
        vm.expectRevert(SeatBook.NoProposal.selector);
        book.replaceWitnesses(ev);
        (address pay, address pass) = _witnesses(ev);
        assertEq(pay, vm.addr(PAY));
        assertEq(pass, vm.addr(PASS));
        // a proposal for one event is none for another
        bytes32 e2 = _register(bytes32("e2"));
        vm.prank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        vm.warp(block.timestamp + NOTICE);
        vm.expectRevert(SeatBook.NoProposal.selector);
        book.replaceWitnesses(e2);
    }

    function test_a_live_reservation_outlives_a_replacement_and_is_bought_with_the_new_signature() public {
        // a long reservation event, so a reservation can still be live when the notice ends
        bytes32 e = book.register(bytes32("long"), vm.addr(PAY), vm.addr(PASS), ORGANISER, SEATS, 7200, 7200 + 900, MAX);
        vm.prank(ORGANISER);
        book.proposeWitnesses(e, vm.addr(PAY2), vm.addr(PASS2));
        vm.warp(T0 + 2000);
        _reserve(e, A, _s(4));
        vm.warp(T0 + 7200 + 900 + 1);
        book.replaceWitnesses(e);
        assertEq(_state(e, 4), 1); // still A's
        _reserveReverts(e, B, _s(4), _taken(4)); // the replacement freed nothing
        _reserveReverts(e, B, _s(5), _sel(SeatBook.BadToken.selector)); // and B's old pass is dead
        SeatBook.Purchase memory p = _purchaseOf(e, A, _s(4));
        _buyReverts(e, A, p, _sel(SeatBook.BadToken.selector)); // A's old payment signature too
        p.paid = _sig(PAY2, _paidDigest(address(book), e, A, 4, FAR));
        _send(e, A, p);
        assertEq(_state(e, 4), 2);
    }

    // ---------- B: witness signatures name the book ----------

    /// Two books built with one registry give the same account and salt the same event key. A witness signature made
    /// for one is refused by the other, and works where it was made for.
    function test_B_witness_signatures_made_for_another_book_are_refused() public {
        SeatBook other = new SeatBook(address(registry));
        bytes32 there = other.register(bytes32("e1"), vm.addr(PAY), vm.addr(PASS), ORGANISER, SEATS, WINDOW, NOTICE, MAX);
        assertEq(there, ev, "one key on both books");
        uint32[] memory seats = _s(1);
        bytes[] memory passThere = _one(_sig(PASS, _passDigest(address(other), ev, A, 0, FAR)));
        SeatBook.Key memory kHere = _reserveKey(ev, A, seats);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(ev, seats, kHere, passThere, FAR);
        other.reserve(ev, seats, _key(A, _reserveDigest(address(other), ev, seats)), passThere, FAR);
        SeatBook.Purchase memory p = _purchaseOf(ev, B, _s(2));
        p.paid = _sig(PAY, _paidDigest(address(other), ev, B, 2, FAR));
        _buyReverts(ev, B, p, _sel(SeatBook.BadToken.selector));
        other.buy(ev, p, _key(B, _buyDigest(address(other), ev, p)));
        // this book's own still work here, and the other book's sale is not this book's
        assertEq(_state(ev, 1), 0);
        assertEq(_state(ev, 2), 0);
        _reserve(ev, A, seats);
        _send(ev, B, _purchaseOf(ev, B, _s(2)));
        (uint48 here,) = book.headOf(ev);
        (uint48 away,) = other.headOf(ev);
        assertEq(here, 1);
        assertEq(away, 1);
    }

    // ---------- C: the head of sales ----------

    /// An independent fold, written here from the rule: the first 26 bytes of keccak256(abi.encode(fingerprint as a
    /// word, index, seat, owner, ref, key part, block)).
    struct Fold {
        uint256 count;
        bytes26 fingerprint;
    }

    function _fold(Fold memory f, SeatBook.Purchase memory p) internal view {
        for (uint256 i = 0; i < p.seats.length; i++) {
            bytes32 h = keccak256(abi.encode(bytes32(f.fingerprint), f.count, uint256(p.seats[i]), p.owners[i], p.refs[i], p.keyPart, block.number));
            f.fingerprint = bytes26(h);
            f.count++;
        }
    }

    function _assertHead(bytes32 e, Fold memory f) internal view {
        (uint48 count, bytes26 fingerprint) = book.headOf(e);
        assertEq(count, f.count, "count");
        assertEq(fingerprint, f.fingerprint, "fingerprint");
        bytes32[] memory one = new bytes32[](1);
        one[0] = e;
        assertEq(book.headsOf(one)[0], bytes32(abi.encodePacked(f.fingerprint, uint48(f.count))), "headsOf word");
    }

    function _buyFolding(Fold memory f, bytes32 e, uint256 pk, uint32[] memory seats) internal returns (SeatBook.Purchase memory p) {
        p = _purchaseOf(e, pk, seats);
        _send(e, pk, p);
        _fold(f, p);
        _assertHead(e, f);
    }

    function test_C_the_head_after_0_1_a_group_and_several_purchases_is_the_independent_fold() public {
        Fold memory f;
        _assertHead(ev, f);
        assertEq(book.headsOf(new bytes32[](1))[0], bytes32(0), "an event never registered has head zero");
        vm.roll(5_000_000);
        _buyFolding(f, ev, A, _s(7)); // one
        assertEq(f.count, 1);
        _reserve(ev, B, _s(2, 3, 9));
        _buyFolding(f, ev, B, _s(2, 3, 9)); // a group, reserved first
        _reserve(ev, C, _s(4));
        _buyFolding(f, ev, C, _s(4, 5)); // in the same block: one reserved seat and one free
        vm.roll(5_000_100);
        _buyFolding(f, ev, D, _run(60, MAX)); // the largest group, later
        vm.roll(type(uint48).max); // the last block a word holds
        _buyFolding(f, ev, 1010, _s(0));
        assertEq(f.count, 11);
    }

    function test_C_the_seat_words_hold_the_indexes_0_to_count_minus_1_in_sale_order() public {
        uint32[11] memory order = [uint32(30), 31, 32, 5, 90, 91, 1, 2, 3, 99, 50];
        vm.roll(100);
        _send(ev, A, _purchaseOf(ev, A, _s(30, 31, 32)));
        _send(ev, B, _purchaseOf(ev, B, _s(5)));
        vm.roll(101);
        _reserve(ev, C, _s(90));
        _send(ev, C, _purchaseOf(ev, C, _s(90, 91)));
        _send(ev, D, _purchaseOf(ev, D, _s(1, 2, 3)));
        vm.roll(250);
        _send(ev, 1010, _purchaseOf(ev, 1010, _s(99)));
        _send(ev, 1011, _purchaseOf(ev, 1011, _s(50)));
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(ev, 0, SEATS);
        uint256[] memory seen = new uint256[](order.length);
        uint256 sold;
        for (uint32 q = 0; q < SEATS; q++) {
            if (blocks[q] == 0) {
                assertEq(indexes[q], 0);
                continue;
            }
            sold++;
            assertEq(order[indexes[q]], q, "the seat sold at this index");
            seen[indexes[q]]++;
        }
        assertEq(sold, order.length);
        for (uint256 i = 0; i < order.length; i++) assertEq(seen[i], 1, "each index once");
        assertEq(blocks[30], 100);
        assertEq(blocks[91], 101);
        assertEq(blocks[50], 250);
        (uint48 count,) = book.headOf(ev);
        assertEq(count, order.length);
    }

    /// A block number is taken as 48 bits, in the seat's word and in the fold alike (as on the stream). Past block 2^48,
    /// about 1.8 million years of 200 ms blocks, it would start again from zero.
    function test_C_a_block_is_taken_as_48_bits_in_the_word_and_the_fold() public {
        vm.roll(2 ** 48 + 7);
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(3));
        _send(ev, A, p);
        (uint48 b, uint48 x) = _soldAt(ev, 3);
        assertEq(b, 7);
        assertEq(x, 0);
        bytes32 h = keccak256(abi.encode(bytes32(0), uint256(0), uint256(3), p.owners[0], p.refs[0], p.keyPart, uint256(7)));
        (uint48 count, bytes26 fingerprint) = book.headOf(ev);
        assertEq(count, 1);
        assertEq(fingerprint, bytes26(h));
    }

    function test_C_the_Sold_log_names_the_first_index_of_its_sales() public {
        _send(ev, A, _purchaseOf(ev, A, _s(1, 2)));
        SeatBook.Purchase memory p = _purchaseOf(ev, B, _s(10, 11, 12));
        vm.expectEmit(true, false, false, true);
        emit Sold(ev, _keyId(B), 2, p.seats, p.owners, p.refs, p.keyPart);
        _send(ev, B, p);
        (, uint48 x) = _soldAt(ev, 12);
        assertEq(x, 4);
    }

    /// One storage write to the head per purchase, whatever its size: its slot is keccak256(eventKey, 4).
    function test_C_a_purchase_writes_the_head_once() public {
        _reserve(ev, A, _s(20));
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _run(20, MAX));
        SeatBook.Key memory k = _buyKey(ev, A, p);
        vm.record();
        book.buy(ev, p, k);
        (, bytes32[] memory writes) = vm.accesses(address(book));
        bytes32 headSlot = keccak256(abi.encode(ev, uint256(4)));
        bytes32 keySlot = keccak256(abi.encode(keccak256(abi.encode(ev, _keyId(A))), uint256(3)));
        bytes32 seatsOfEvent = keccak256(abi.encode(ev, uint256(2)));
        uint256 heads;
        uint256 keys;
        uint256 seatWrites;
        for (uint256 i = 0; i < writes.length; i++) {
            if (writes[i] == headSlot) heads++;
            else if (writes[i] == keySlot) keys++;
            else {
                bool isSeat;
                for (uint32 q = 20; q < 20 + MAX; q++) if (writes[i] == keccak256(abi.encode(uint256(q), seatsOfEvent))) isSeat = true;
                assertTrue(isSeat, "a write to no seat, key or head");
                seatWrites++;
            }
        }
        assertEq(heads, 1, "one head write");
        assertEq(keys, 1);
        assertEq(seatWrites, MAX, "one write a seat");
        assertEq(uint256(vm.load(address(book), headSlot)) & ((1 << 48) - 1), MAX);
    }

    function _snapshot() internal view returns (bytes32) {
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(ev, 0, SEATS);
        (uint48 count, bytes26 fingerprint) = book.headOf(ev);
        return keccak256(abi.encode(book.seatMap(ev, 0, SEATS), blocks, indexes, count, fingerprint));
    }

    function test_C_a_refused_purchase_changes_nothing() public {
        vm.roll(900);
        _send(ev, A, _purchaseOf(ev, A, _s(1, 2)));
        _reserve(ev, B, _s(10, 11));
        bytes32 before = _snapshot();
        vm.roll(901);
        // each refusal comes from another check; every one of them after the seats are free
        SeatBook.Purchase memory p = _purchaseOf(ev, B, _s(10, 11));
        SeatBook.Key memory k = _buyKey(ev, B, p);
        k.s = bytes32(uint256(k.s) ^ 1);
        _sendReverts(ev, k, p, _sel(SeatBook.BadSignature.selector)); // the last check: after the head is folded
        p = _purchaseOf(ev, B, _s(10, 11));
        p.paid = _paid(ev, B, _s(10));
        _buyReverts(ev, B, p, _sel(SeatBook.BadToken.selector));
        p = _purchaseOf(ev, B, _s(10, 11));
        p.owners[1] = RETURN;
        _buyReverts(ev, B, p, _sel(SeatBook.BadGroup.selector));
        p = _purchaseOf(ev, B, _s(10, 11));
        p.keyPart = bytes32(0);
        _buyReverts(ev, B, p, _sel(SeatBook.BadKeyPart.selector));
        p = _purchaseOf(ev, B, _s(10, 11, 12));
        p.seats[2] = 2;
        p.paid = _paid(ev, B, p.seats);
        _buyReverts(ev, B, p, _badSeat(2));
        _buyReverts(ev, C, _purchaseOf(ev, C, _s(3, 10)), _taken(10));
        vm.prank(ORGANISER);
        book.closeSales(ev);
        _buyReverts(ev, C, _purchaseOf(ev, C, _s(3)), _sel(SeatBook.Closed.selector));
        assertEq(_snapshot(), before);
        // the refusals used up no key: B buys its seats (reserved, so open to it while closed), and the head goes on
        // from where it was
        _send(ev, B, _purchaseOf(ev, B, _s(10, 11)));
        (uint48 count,) = book.headOf(ev);
        assertEq(count, 4);
        (, uint48 x) = _soldAt(ev, 11);
        assertEq(x, 3);
    }

    function test_C_heads_of_several_events_at_once() public {
        bytes32 e2 = _register(bytes32("e2"));
        _send(ev, A, _purchaseOf(ev, A, _s(1, 2)));
        _send(e2, A, _purchaseOf(e2, A, _s(5)));
        _send(e2, B, _purchaseOf(e2, B, _s(6)));
        bytes32[] memory which = new bytes32[](4);
        (which[0], which[1], which[2], which[3]) = (e2, bytes32("never"), ev, e2);
        bytes32[] memory words = book.headsOf(which);
        assertEq(words.length, 4);
        (uint48 c0, bytes26 f0) = book.headOf(e2);
        (uint48 c2, bytes26 f2) = book.headOf(ev);
        assertEq(c0, 2);
        assertEq(c2, 2);
        assertTrue(f0 != f2);
        assertEq(words[0], bytes32(abi.encodePacked(f0, c0)));
        assertEq(words[1], bytes32(0));
        assertEq(words[2], bytes32(abi.encodePacked(f2, c2)));
        assertEq(words[3], words[0]);
        assertEq(book.headsOf(new bytes32[](0)).length, 0);
    }

    // ---------- D: refusals at purchase ----------

    /// Each of the seven small-order key parts the library lists, with and without bit 255, refuses a purchase that is
    /// good in every other way (its key signs that very key part). One bit off, the same purchase goes through.
    function test_D_each_small_order_key_part_is_refused_with_and_without_bit_255() public {
        bytes32[] memory seven = vm.parseJsonBytes32Array(vm.readFile("test/fixtures/seat-key-parts.json"), ".smallOrderKeys");
        uint256[] memory fiveU = _smallOrderU();
        assertEq(seven.length, 7);
        for (uint256 i = 0; i < 7; i++) {
            for (uint256 top = 0; top < 2; top++) {
                bytes32 kp = top == 0 ? seven[i] : _withTop(seven[i]);
                assertTrue(_refSmallOrder(kp, fiveU));
                SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(uint32(i)));
                p.keyPart = kp;
                _buyReverts(ev, A, p, _sel(SeatBook.BadKeyPart.selector));
            }
            bytes32 near = seven[i] ^ bytes32(uint256(1) << 128); // a bit in the middle
            assertFalse(_refSmallOrder(near, fiveU));
            SeatBook.Purchase memory q = _purchaseOf(ev, 2000 + i, _s(uint32(10 + i)));
            q.keyPart = near;
            _send(ev, 2000 + i, q);
        }
        (uint48 count,) = book.headOf(ev);
        assertEq(count, 7);
    }

    function test_D_RETURN_is_refused_as_any_owner() public {
        assertEq(RETURN, vm.parseJsonAddress(vm.readFile("test/fixtures/seat-sales.json"), ".returnAddress"), "the library's RETURN");
        for (uint256 i = 0; i < 3; i++) {
            SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(4, 5, 6));
            p.owners[i] = RETURN;
            _buyReverts(ev, A, p, _sel(SeatBook.BadGroup.selector));
        }
        SeatBook.Purchase memory q = _purchaseOf(ev, A, _s(4, 5, 6));
        q.owners[1] = address(uint160(RETURN) ^ 1); // one bit off is an owner like any other
        _send(ev, A, q);
        assertEq(_state(ev, 5), 2);
    }

    /// What the book decides for a key part, from outside: a purchase good in every way but its key's signature is
    /// refused with BadKeyPart when the key part is refused, and with BadSignature (the last check) when it is not.
    function _bookRefuses(bytes32 keyPart) internal returns (bool) {
        SeatBook.Purchase memory p = _purchaseOf(ev, A, _s(3));
        p.keyPart = keyPart;
        (uint256 x, uint256 y) = vm.publicKeyP256(A); // A's key, which the payments name, and a signature that is not one
        SeatBook.Key memory k = SeatBook.Key(bytes32(x), bytes32(y), bytes32(uint256(1)), bytes32(uint256(1)));
        (bool ok, bytes memory ret) = address(book).call(abi.encodeCall(SeatBook.buy, (ev, p, k)));
        assertFalse(ok);
        if (bytes4(ret) == SeatBook.BadKeyPart.selector) return true;
        assertEq(bytes4(ret), SeatBook.BadSignature.selector, "refused for another reason");
        return false;
    }

    /// The seven constants are all the small-order keys below 2^255: from p up there are 19 numbers, and by the full
    /// decoding exactly p and p + 1 are of small order; the book agrees on every one, with and without bit 255.
    function test_D_the_seven_are_exactly_the_small_order_keys_below_2_255() public {
        uint256[] memory fiveU = _smallOrderU();
        assertEq(fiveU.length, 5);
        for (uint256 i = 0; i < 5; i++) assertLt(fiveU[i], P25519, "each of the five is its own one encoding below p");
        uint256 small;
        for (uint256 u = P25519; u < 2 ** 255; u++) {
            bytes32 key = _littleEndian(u);
            bool ref = _refSmallOrder(key, fiveU);
            assertEq(ref, u == P25519 || u == P25519 + 1, "from p up, only p and p + 1");
            if (ref) small++;
            assertEq(_bookRefuses(key), ref);
            assertEq(_bookRefuses(_withTop(key)), ref);
        }
        assertEq(small, 2);
        for (uint256 i = 0; i < 5; i++) {
            assertTrue(_bookRefuses(_littleEndian(fiveU[i])));
            assertTrue(_bookRefuses(_withTop(_littleEndian(fiveU[i]))));
        }
    }

    function testFuzz_D_the_book_agrees_with_the_full_decoding(bytes32 key) public {
        assertEq(_bookRefuses(key), _refSmallOrder(key, _smallOrderU()));
    }

    /// Near the seven: one of them with one or two bits flipped, or moved by a small amount as a number.
    function testFuzz_D_the_book_agrees_near_the_seven(uint8 which, uint8 bitA, uint8 bitB, int8 delta) public {
        uint256[] memory fiveU = _smallOrderU();
        uint256[7] memory seven = [fiveU[0], fiveU[1], fiveU[2], fiveU[3], fiveU[4], P25519, P25519 + 1];
        uint256 u = seven[which % 7];
        bytes32 key = _littleEndian(u) ^ bytes32(uint256(1) << bitA);
        assertEq(_bookRefuses(key), _refSmallOrder(key, fiveU));
        key = key ^ bytes32(uint256(1) << bitB);
        assertEq(_bookRefuses(key), _refSmallOrder(key, fiveU));
        uint256 size = delta < 0 ? uint256(-int256(delta)) : uint256(int256(delta));
        bool fits = delta < 0 ? u >= size : u + size < 2 ** 255;
        if (fits) {
            key = _littleEndian(delta < 0 ? u - size : u + size);
            assertEq(_bookRefuses(key), _refSmallOrder(key, fiveU));
            assertEq(_bookRefuses(_withTop(key)), _refSmallOrder(key, fiveU));
        }
    }
}
