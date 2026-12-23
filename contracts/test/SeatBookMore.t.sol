// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Vm} from "forge-std/Vm.sol";
import {SeatBook} from "../src/SeatBook.sol";
import {SeatBookKit} from "./SeatBookKit.sol";

/// More of the seat book: a stateful run against a model, edges the main suite leaves to its fuzz, and the layout of
/// the words it stores. Needs the osaka profile (the P-256 check at 0x100); skipped, and said so, under the default.
contract SeatBookMoreTest is SeatBookKit {
    bytes32 internal ev;
    bytes32 internal ev2;
    uint256 internal constant A = 2001; // P-256 test keys
    uint256 internal constant B = 2002;
    uint256 internal constant C = 2003;
    uint256 internal constant SOLD = 1 << 255;
    uint256 internal constant LOW48 = (1 << 48) - 1;

    event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart);

    function setUp() public {
        _kitSetUp();
        ev = _register(bytes32("e1"), 100, WINDOW, NOTICE, 4);
        ev2 = _register(bytes32("e2"), 100, WINDOW, NOTICE, 4);
    }

    // ---------- storage helpers: the book's slots are 2 (_seat), 3 (_key), 4 (_sales) ----------
    function _seatWord(bytes32 e, uint32 q) internal view returns (uint256) {
        return uint256(vm.load(address(book), keccak256(abi.encode(uint256(q), keccak256(abi.encode(e, uint256(2)))))));
    }

    function _keyWord(bytes32 e, bytes32 keyId) internal view returns (uint256) {
        return uint256(vm.load(address(book), keccak256(abi.encode(keccak256(abi.encode(e, keyId)), uint256(3)))));
    }

    function _salesWord(bytes32 e) internal view returns (uint256) {
        return uint256(vm.load(address(book), keccak256(abi.encode(e, uint256(4)))));
    }

    function _viewHash(bytes32 e) internal view returns (bytes32) {
        (uint48[] memory b, uint48[] memory x) = book.soldBlocks(e, 0, 100);
        (uint48 c, bytes26 f) = book.headOf(e);
        return keccak256(abi.encode(book.seatMap(e, 0, 100), b, x, c, f, _keyWord(e, _kid(A)), _seatWord(e, 5)));
    }

    /// Expect `err` from a buy: the call's arguments are built BEFORE the expectation, so cheatcodes never stand between
    /// the expectation and the call.
    function _buyFails(bytes32 e, uint256 pk, SeatBook.Purchase memory p, bytes memory err) internal {
        SeatBook.Key memory k = _buyKey(e, pk, p);
        vm.expectRevert(err);
        book.buy(e, p, k);
    }

    function _reserveFails(bytes32 e, uint256 pk, uint32[] memory seats, bytes memory err) internal {
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(e, pk, seats, PASS);
        vm.expectRevert(err);
        book.reserve(e, seats, k, passes, FAR);
    }

    // ---------- the layout of the stored words (the library and any reader of storage rely on it) ----------
    function test_x_the_stored_words_have_the_documented_layout() public {
        vm.roll(777);
        _reserve(ev, A, _s(5, 6));
        uint256 holder = uint256(uint160(uint256(_kid(A))));
        assertEq(_seatWord(ev, 5), (holder << 48) | (T0 + WINDOW), "a reservation: holder << 48 | until");
        assertEq(_seatWord(ev, 6), (holder << 48) | (T0 + WINDOW));
        assertEq(_seatWord(ev, 7), 0);
        assertEq(_keyWord(ev, _kid(A)), 1, "reserved");
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        _buy(ev, A, p);
        assertEq(_seatWord(ev, 5), SOLD | (uint256(0) << 48) | 777, "a sale: SOLD | index << 48 | block");
        assertEq(_seatWord(ev, 6), SOLD | (uint256(1) << 48) | 777);
        assertEq(_keyWord(ev, _kid(A)), 2, "bought");
        (uint256 fp, uint256 count) = _foldPurchase(0, 0, p, 777);
        assertEq(_salesWord(ev), fp | count, "the head: fingerprint (26 bytes) || count (uint48)");
        assertEq(count, 2);
        assertEq(_salesWord(ev2), 0);
        // a buyer with no reservation: the key word goes 0 -> 2
        assertEq(_keyWord(ev, _kid(B)), 0);
        _buy(ev, B, _purchase(ev, B, _s(9), PAY));
        assertEq(_keyWord(ev, _kid(B)), 2);
        assertEq(_seatWord(ev, 9), SOLD | (uint256(2) << 48) | 777);
    }

    /// The count has 48 bits. A head whose count is far up (set here with vm.store: no run reaches it) still orders and
    /// folds the next sales by their true index, and the seat words carry it.
    function test_x_a_sale_count_up_in_the_48_bits_is_carried_exactly() public {
        uint256 start = (1 << 47) + 5;
        vm.store(address(book), bytes32(uint256(keccak256(abi.encode(ev, uint256(4))))), bytes32(start));
        vm.roll(900);
        SeatBook.Purchase memory p = _purchase(ev, A, _s(3, 4), PAY);
        _buy(ev, A, p);
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(ev, 3, 2);
        assertEq(indexes[0], start);
        assertEq(indexes[1], start + 1);
        assertEq(blocks[0], 900);
        assertEq(_seatWord(ev, 4), SOLD | ((start + 1) << 48) | 900);
        (uint256 fp, uint256 count) = _foldPurchase(0, start, p, 900);
        _assertHead(ev, fp, start + 2);
        assertEq(count, start + 2);
        // the very last room: the count 2^48 - 2 takes one more sale, to 2^48 - 1, and the fingerprint is not touched
        vm.store(address(book), bytes32(uint256(keccak256(abi.encode(ev2, uint256(4))))), bytes32(uint256((1 << 48) - 2)));
        SeatBook.Purchase memory q = _purchase(ev2, B, _s(9), PAY);
        _buy(ev2, B, q);
        (fp, count) = _foldPurchase(0, (1 << 48) - 2, q, block.number);
        _assertHead(ev2, fp, (1 << 48) - 1);
        (, uint48[] memory ix) = book.soldBlocks(ev2, 9, 1);
        assertEq(ix[0], (1 << 48) - 2);
    }

    /// A reservation's end is 48 bits and is read as 48 bits: past 2^32 seconds (the year 2106) it must not be cut.
    function test_x_a_reservation_beyond_2_pow_32_seconds_is_live_and_ends_on_time() public {
        vm.warp((1 << 32) + 1000);
        _reserve(ev, A, _s(1));
        _reserve(ev, B, _s(2));
        assertEq(_state(ev, 1), 1);
        assertEq(uint8(book.seatMap(ev, 1, 2)[1]), 1);
        _reserveFails(ev, C, _s(1), _taken(1));
        _buyFails(ev, C, _purchase(ev, C, _s(2), PAY), _taken(2));
        _buy(ev, A, _purchase(ev, A, _s(1), PAY));
        vm.warp((1 << 32) + 1000 + WINDOW - 1);
        assertEq(_state(ev, 2), 1);
        vm.warp((1 << 32) + 1000 + WINDOW);
        assertEq(_state(ev, 2), 0);
        _buy(ev, C, _purchase(ev, C, _s(2), PAY));
    }

    /// A live reservation that names the reserving key itself (unreachable by calls: a key reserves once, and the key is
    /// marked in the same call; written here with vm.store) is still not taken by `reserve`: only a purchase may
    /// take a seat it holds.
    function test_x_reserve_never_takes_a_live_reservation_even_the_callers_own() public {
        uint256 holder = uint256(uint160(uint256(_kid(A))));
        bytes32 slot = keccak256(abi.encode(uint256(4), keccak256(abi.encode(ev, uint256(2)))));
        vm.store(address(book), slot, bytes32((holder << 48) | (T0 + 100)));
        assertEq(_state(ev, 4), 1);
        _reserveFails(ev, A, _s(4), _taken(4));
        _buy(ev, A, _purchase(ev, A, _s(4), PAY)); // and a purchase by the named key does take it
        assertEq(_state(ev, 4), 2);
    }

    // ---------- the P-256 check's answer, read exactly (forge's mock stands in for the precompile) ----------
    function test_x_only_a_successful_answer_of_exactly_32_bytes_equal_to_1_passes() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        k.r = bytes32(uint256(1)); // a signature the real check refuses
        k.s = bytes32(uint256(2));
        bytes memory input = abi.encode(_buyDigest(ev, p), k.r, k.s, k.x, k.y); // 160 bytes: digest, r, s, x, y
        address p256 = address(0x100);
        bytes[5] memory refused = [
            abi.encode(uint256(0)), // 32 bytes, zero
            abi.encode(uint256(2)), // 32 bytes, not 1
            abi.encodePacked(abi.encode(uint256(1)), bytes1(0)), // 33 bytes starting with 1
            hex"01", // 1 byte
            hex"" // nothing
        ];
        for (uint256 i = 0; i < refused.length; i++) {
            vm.mockCall(p256, input, refused[i]);
            vm.expectRevert(_sel(SeatBook.BadSignature.selector));
            book.buy(ev, p, k);
        }
        // a failed call whose revert data reads 1 is a failure
        vm.mockCallRevert(p256, input, abi.encode(uint256(1)));
        vm.expectRevert(_sel(SeatBook.BadSignature.selector));
        book.buy(ev, p, k);
        // exactly 32 bytes equal to 1, to exactly that input: passes (so the input is digest, r, s, x, y)
        vm.mockCall(p256, input, abi.encode(uint256(1)));
        book.buy(ev, p, k);
        assertEq(_state(ev, 5), 2);
    }

    /// The witness signature is 65 bytes exactly. A 64-byte one that is followed in the calldata by a byte equal to its
    /// v would be read whole by a loose length check, so the call is built by hand with that byte after it.
    function test_x_a_64_byte_signature_followed_by_its_v_byte_is_refused() public {
        bytes memory sig65 = _passSig(PASS, ev, A, 0, FAR);
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, A, _s(5), PASS);
        passes[0] = _cut(sig65, 64);
        bytes memory data = abi.encodePacked(abi.encodeCall(SeatBook.reserve, (ev, _s(5), k, passes, FAR)), sig65[64]);
        (bool ok, bytes memory err) = address(book).call(data);
        assertFalse(ok);
        assertEq(err, _sel(SeatBook.BadToken.selector));
        // the same call with the whole 65 bytes passes (trailing calldata is ignored by the decoder)
        passes[0] = sig65;
        (ok,) = address(book).call(abi.encodeCall(SeatBook.reserve, (ev, _s(5), k, passes, FAR)));
        assertTrue(ok);
        assertEq(_state(ev, 5), 1);
    }

    // ---------- b: a reservation's last second ----------
    function test_b_the_holder_buys_at_the_last_live_second_and_the_seat_is_free_at_until() public {
        _reserve(ev, A, _s(7));
        _reserve(ev, B, _s(8));
        vm.warp(T0 + WINDOW - 1);
        assertEq(_state(ev, 7), 1);
        _buyFails(ev, C, _purchase(ev, C, _s(7), PAY), _taken(7));
        _buy(ev, A, _purchase(ev, A, _s(7), PAY)); // A pays in the last live second
        assertEq(_state(ev, 7), 2);
        vm.warp(T0 + WINDOW); // until == now: free, for anyone, B included
        assertEq(_state(ev, 8), 0);
        _buy(ev, C, _purchase(ev, C, _s(8), PAY)); // C takes the seat out from under B's ended reservation
        _buyFails(ev, B, _purchase(ev, B, _s(8), PAY), _taken(8));
        // and a holder whose time has just ended buys a free seat like anyone
        bytes32 e = _register(bytes32("late"), 100, WINDOW, NOTICE, 4);
        _reserve(e, A, _s(1));
        vm.warp(block.timestamp + WINDOW);
        _buy(e, A, _purchase(e, A, _s(1), PAY));
        assertEq(_state(e, 1), 2);
    }

    // ---------- c: nothing depends on who sends ----------
    function test_c_the_same_calldata_from_another_sender_gives_the_same_result() public {
        _reserve(ev, A, _s(3));
        SeatBook.Purchase memory p = _purchase(ev, A, _s(3, 4), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        (SeatBook.Key memory rk, bytes[] memory passes) = _reservation(ev, B, _s(20, 21), PASS);
        uint256 snap = vm.snapshotState();
        bytes32[3] memory result;
        address[3] memory senders = [address(this), address(0xBEEF), vm.addr(PAY)];
        for (uint256 i = 0; i < senders.length; i++) {
            vm.recordLogs();
            vm.startPrank(senders[i]);
            book.buy(ev, p, k);
            book.reserve(ev, _s(20, 21), rk, passes, FAR);
            vm.stopPrank();
            Vm.Log[] memory logs = vm.getRecordedLogs();
            result[i] = keccak256(abi.encode(_viewHash(ev), logs.length, logs[0].data, logs[1].data));
            vm.revertToState(snap);
        }
        assertEq(result[1], result[0]);
        assertEq(result[2], result[0]);
    }

    function test_c_a_third_party_that_copies_a_pending_purchase_cannot_change_it() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        address thief = address(0x7A1EF);
        // each field of the pending call, changed: the buyer's signature (or a witness's) no longer fits
        SeatBook.Purchase[5] memory q;
        for (uint256 i = 0; i < 5; i++) q[i] = _purchase(ev, A, _s(5, 6), PAY);
        q[0].owners[0] = thief;
        q[1].refs[1] = bytes32(uint256(1));
        q[2].keyPart = bytes32(uint256(0x1234));
        q[3].seats = _s(5, 7); // another seat: the payment for 6 does not name 7
        q[4].paidUntil = FAR - 1;
        // the buyer's key swapped for the thief's own, with the payments still naming the buyer's key
        SeatBook.Key memory own = _key(2999, _buyDigest(ev, p));
        vm.startPrank(thief);
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(_sel(SeatBook.BadSignature.selector));
            book.buy(ev, q[i], k);
        }
        vm.expectRevert(_sel(SeatBook.BadToken.selector));
        book.buy(ev, q[3], k);
        vm.expectRevert(_sel(SeatBook.BadToken.selector));
        book.buy(ev, q[4], k);
        vm.expectRevert(_sel(SeatBook.BadToken.selector));
        book.buy(ev, p, own);
        assertEq(_state(ev, 5), 0);
        // the exact copy is the buyer's own purchase: the same owners and refs, whoever sends it
        vm.recordLogs();
        book.buy(ev, p, k);
        vm.stopPrank();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (, , , address[] memory owners, bytes32[] memory refs, bytes32 keyPart) =
            abi.decode(logs[0].data, (bytes32, uint48, uint32[], address[], bytes32[], bytes32)) ;
        assertEq(owners[0], p.owners[0]);
        assertEq(owners[1], p.owners[1]);
        assertEq(refs[0], p.refs[0]);
        assertEq(keyPart, p.keyPart);
        vm.expectRevert(_sel(SeatBook.KeyUsed.selector)); // the buyer's own send is now the late one
        book.buy(ev, p, k);
        // the same for a reservation: a copy by anyone is the same reservation, held by the same key
        uint32[] memory seats = _s(30, 31);
        (SeatBook.Key memory rk, bytes[] memory passes) = _reservation(ev, B, seats, PASS);
        vm.startPrank(thief);
        book.reserve(ev, seats, rk, passes, FAR);
        vm.stopPrank();
        vm.expectRevert(_sel(SeatBook.KeyUsed.selector));
        book.reserve(ev, seats, rk, passes, FAR);
        assertEq(_seatWord(ev, 30) >> 48, uint256(uint160(uint256(_kid(B)))));
    }

    // ---------- d: signature twins ----------
    function test_d_a_witness_signatures_twin_is_accepted_and_gains_nothing() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY);
        (bytes32 r, bytes32 s) = abi.decode(_cut(p.paid, 64), (bytes32, bytes32));
        bytes1 v = p.paid[64];
        p.paid = abi.encodePacked(r, bytes32(SECP_N - uint256(s)), bytes1(uint8(v) == 27 ? 28 : 27)); // the twin
        _buy(ev, A, p);
        assertEq(_state(ev, 5), 2); // accepted ...
        // ... and the key is spent and the seat sold: neither form pays for anything more
        SeatBook.Purchase memory again = _purchase(ev, A, _s(6), PAY);
        _buyFails(ev, A, again, _sel(SeatBook.KeyUsed.selector));
        _buyFails(ev, B, _purchase(ev, B, _s(5), PAY), _taken(5));
        // a twin of a pass is as good as the pass and as single-use
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, B, _s(10), PASS);
        (r, s) = abi.decode(_cut(passes[0], 64), (bytes32, bytes32));
        v = passes[0][64];
        passes[0] = abi.encodePacked(r, bytes32(SECP_N - uint256(s)), bytes1(uint8(v) == 27 ? 28 : 27));
        book.reserve(ev, _s(10), k, passes, FAR);
        assertEq(_state(ev, 10), 1);
    }

    /// What forge's P-256 check does with the other form of a valid signature, (r, n - s). Whatever it is, it is
    /// harmless here: the buyer's key is named by (x, y) alone, and a key buys once, so a second form of its signature
    /// can only repeat the same purchase of the same seats, owners and refs (the signature covers them).
    function test_d_the_buyers_p256_high_s_twin_is_recorded_and_harmless() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        assertTrue(uint256(k.s) <= P256_N / 2, "the signing helper makes low-s signatures");
        SeatBook.Key memory twin = k;
        twin.s = bytes32(P256_N - uint256(k.s));
        bool accepted;
        try book.buy(ev, p, twin) {
            accepted = true;
        } catch (bytes memory err) {
            assertEq(err, _sel(SeatBook.BadSignature.selector));
        }
        // RECORDED (forge 1.5.1, osaka): see the assertion below.
        assertEq(accepted, ACCEPTS_HIGH_S, "forge's P-256 check and high-s");
        if (accepted) {
            assertEq(_state(ev, 5), 2);
            vm.expectRevert(_sel(SeatBook.KeyUsed.selector)); // the original form is now a repeat
            book.buy(ev, p, k);
        } else {
            assertEq(_state(ev, 5), 0);
            book.buy(ev, p, k); // the low-s form still works
            assertEq(_state(ev, 5), 2);
        }
        vm.expectRevert(_sel(SeatBook.KeyUsed.selector)); // either way the key buys once
        book.buy(ev, p, twin);
    }

    bool internal constant ACCEPTS_HIGH_S = true;

    // ---------- e: witness signature shapes ----------
    function test_e_odd_witness_signatures_are_refused() public {
        SeatBook.Purchase memory good = _purchase(ev, A, _s(5), PAY);
        (bytes32 r, bytes32 s) = abi.decode(_cut(good.paid, 64), (bytes32, bytes32));
        uint8 v = uint8(good.paid[64]);
        bytes[11] memory bad = [
            bytes(""), // empty
            _cut(good.paid, 1),
            _cut(good.paid, 64), // 64 bytes: the compact form is not read
            abi.encodePacked(good.paid, bytes1(0)), // 66
            abi.encodePacked(good.paid, good.paid), // 130
            abi.encodePacked(r, s, uint8(v - 27)), // v as 0 or 1
            abi.encodePacked(r, s, uint8(29)),
            abi.encodePacked(r, s, uint8(255)),
            new bytes(65), // r = s = v = 0: ecrecover returns the zero address
            abi.encodePacked(bytes32(0), bytes32(0), uint8(27)), // r = s = 0: ecrecover returns the zero address
            abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(1)), uint8(27)) // some other recovered address
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY);
            p.paid = bad[i];
            _buyFails(ev, A, p, _sel(SeatBook.BadToken.selector));
            // the same shapes as a pass
            (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, A, _s(5), PASS);
            passes[0] = bad[i];
            vm.expectRevert(_sel(SeatBook.BadToken.selector));
            book.reserve(ev, _s(5), k, passes, FAR);
        }
        assertEq(_state(ev, 5), 0);
        assertEq(_keyWord(ev, _kid(A)), 0, "a refused call leaves the key unused");
        _buy(ev, A, good); // the real one still works
        assertEq(_state(ev, 5), 2);
    }

    function _cut(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) out[i] = b[i];
    }

    // ---------- f: sizes ----------
    function test_f_the_largest_group_255_reserves_and_sells_and_the_head_is_right() public {
        bytes32 e = _register(bytes32("big"), 300, WINDOW, NOTICE, 255);
        vm.roll(4242);
        _reserve(e, A, _run(10, 255));
        assertEq(_state(e, 10), 1);
        assertEq(_state(e, 264), 1);
        assertEq(_state(e, 265), 0);
        SeatBook.Purchase memory p = _purchase(e, A, _run(10, 255), PAY);
        _buy(e, A, p);
        (uint256 fp, uint256 count) = _foldPurchase(0, 0, p, 4242);
        assertEq(count, 255);
        _assertHead(e, fp, 255);
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(e, 0, 300);
        for (uint32 q = 0; q < 300; q++) {
            bool sold = q >= 10 && q < 265;
            assertEq(_state(e, q), sold ? 2 : 0);
            assertEq(indexes[q], sold ? q - 10 : 0);
            assertEq(blocks[q], sold ? 4242 : 0);
        }
        // a second purchase of the largest group, from the free seats, in no reservation
        SeatBook.Purchase memory p2 = _purchase(e, B, _run(0, 10), PAY); // a group of 10: the first ten seats
        _buy(e, B, p2);
        (fp, count) = _foldPurchase(fp, count, p2, 4242);
        _assertHead(e, fp, 265);
        // 256 seats are refused
        _buyFails(e, C, _purchase(e, C, _run(0, 256), PAY), _sel(SeatBook.BadGroup.selector));
    }

    function test_f_views_with_count_zero_past_the_end_and_near_2_pow_32() public {
        _buy(ev, A, _purchase(ev, A, _s(98, 99), PAY));
        assertEq(book.seatMap(ev, 0, 0).length, 0);
        assertEq(book.seatMap(ev, 99, 0).length, 0);
        (uint48[] memory b0, uint48[] memory x0) = book.soldBlocks(ev, 5, 0);
        assertEq(b0.length, 0);
        assertEq(x0.length, 0);
        // a range running past the event's 100 seats reads as free, and zero
        bytes memory map = book.seatMap(ev, 95, 20);
        assertEq(map.length, 20);
        for (uint256 i = 0; i < 20; i++) assertEq(uint8(map[i]), (95 + i == 98 || 95 + i == 99) ? 2 : 0);
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(ev, 95, 20);
        assertEq(blocks.length, 20);
        for (uint256 i = 0; i < 20; i++) {
            bool sold = 95 + i == 98 || 95 + i == 99;
            assertEq(blocks[i], sold ? block.number : 0);
            assertEq(indexes[i], sold ? i - 3 : 0);
        }
        // from = 2^32 - 1: from + i does not wrap, so these read the (empty) seats beyond, never seat 0 or a revert
        _reserve(ev, B, _s(0));
        bytes memory far = book.seatMap(ev, type(uint32).max, 3);
        assertEq(far.length, 3);
        for (uint256 i = 0; i < 3; i++) assertEq(uint8(far[i]), 0);
        (uint48[] memory fb, uint48[] memory fi) = book.soldBlocks(ev, type(uint32).max - 1, 4);
        for (uint256 i = 0; i < 4; i++) {
            assertEq(fb[i], 0);
            assertEq(fi[i], 0);
        }
        assertEq(book.seatMap(ev, 0, 1).length, 1);
        assertEq(uint8(book.seatMap(ev, 0, 1)[0]), 1, "seat 0 is B's: the far reads did not wrap onto it");
    }

    // ---------- g: register edges ----------
    function test_g_the_notice_floor_is_reserveWindow_plus_MIN_NOTICE_exactly() public {
        uint32[5] memory windows = [uint32(1), 2, 600, 86_400, type(uint32).max - 900];
        for (uint256 i = 0; i < windows.length; i++) {
            bytes32 salt = bytes32(i + 100);
            uint256 floor = uint256(windows[i]) + book.MIN_NOTICE();
            if (floor - 1 <= type(uint32).max) {
                vm.expectRevert(_sel(SeatBook.BadEvent.selector));
                book.register(salt, vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, windows[i], uint32(floor - 1), 4);
            }
            bytes32 k = book.register(salt, vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, windows[i], uint32(floor), 4);
            (,, uint32 w, , , uint32 notice,) = _ev(k);
            assertEq(w, windows[i]);
            assertEq(notice, floor);
        }
        // no window above 2^32 - 901 can be registered: the floor no longer fits the notice's 32 bits (and does not wrap)
        vm.expectRevert(_sel(SeatBook.BadEvent.selector));
        book.register(bytes32("w1"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, type(uint32).max, type(uint32).max, 4);
        vm.expectRevert(_sel(SeatBook.BadEvent.selector));
        book.register(bytes32("w2"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 10, type(uint32).max - 899, type(uint32).max, 4);
    }

    function _ev(bytes32 e) internal view returns (address pay, uint32 seats, uint32 window, uint8 maxGroup, bool closed, uint32 notice, address controller) {
        address passW;
        (pay, seats, window, maxGroup, closed, passW, notice, controller) = book.events(e);
    }

    /// A reserveWindow of 0 would end every reservation the second it began, so it is refused. One second is the least:
    /// live through its own block, over in the next second.
    function test_g_the_least_reserve_window_is_one_second() public {
        vm.expectRevert(_sel(SeatBook.BadEvent.selector));
        book.register(bytes32("zero"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 100, 0, 15 minutes, 4);
        bytes32 e = _register(bytes32("one second"), 100, 1, 15 minutes + 1, 4);
        vm.expectEmit(true, false, false, true);
        emit Reserved(e, _kid(A), _s(3, 4), uint64(T0 + 1));
        _reserve(e, A, _s(3, 4));
        assertEq(_state(e, 3), 1, "live in its own block");
        vm.warp(T0 + 1);
        assertEq(_state(e, 3), 0, "and over a second later");
        _reserve(e, B, _s(3));
        assertEq(_state(e, 3), 1);
    }

    /// `until` is added up in 48 bits and kept in 48: the last one that fits is stored whole, and past it the call
    /// fails rather than keep a time cut short.
    function test_g_a_reservations_end_never_wraps() public {
        uint256 last = uint256(type(uint48).max);
        vm.warp(last - WINDOW);
        _reserve(ev, A, _s(1));
        assertEq(_seatWord(ev, 1) & type(uint48).max, last);
        vm.warp(last - WINDOW + 1);
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, B, _s(2), PASS);
        vm.expectRevert(stdErrorArithmetic());
        book.reserve(ev, _s(2), k, passes, FAR);
    }

    function stdErrorArithmetic() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Panic(uint256)", 0x11);
    }

    event Reserved(bytes32 indexed eventKey, bytes32 keyId, uint32[] seats, uint64 until);

    function test_g_a_group_limit_of_one() public {
        bytes32 e = _register(bytes32("one"), 100, WINDOW, NOTICE, 1);
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(e, A, _s(1, 2), PASS);
        vm.expectRevert(_sel(SeatBook.BadGroup.selector));
        book.reserve(e, _s(1, 2), k, passes, FAR);
        _buyFails(e, A, _purchase(e, A, _s(1, 2), PAY), _sel(SeatBook.BadGroup.selector));
        _reserve(e, A, _s(1));
        _buy(e, A, _purchase(e, A, _s(1), PAY));
        assertEq(_state(e, 1), 2);
    }

    // ---------- h: the controller ----------
    function test_h_proposing_the_witnesses_already_in_force_and_replacing_twice() public {
        vm.startPrank(ORGANISER);
        book.closeSales(ev);
        book.proposeWitnesses(ev, vm.addr(PAY), vm.addr(PASS)); // the very ones in force
        vm.stopPrank();
        (, uint48 from,) = _proposal(ev);
        assertEq(from, T0 + NOTICE);
        vm.warp(T0 + NOTICE + 1);
        book.replaceWitnesses(ev);
        (address payNow, , , , bool closed, , ) = _ev(ev);
        assertEq(payNow, vm.addr(PAY));
        assertFalse(closed, "a replacement by the same witnesses still reopens sales");
        _reserve(ev, A, _s(1)); // the same witnesses still sign
        _buy(ev, A, _purchase(ev, A, _s(1), PAY));
        vm.expectRevert(_sel(SeatBook.NoProposal.selector)); // the proposal is spent
        book.replaceWitnesses(ev);
        (address p0, uint48 f0, address q0) = _proposal(ev);
        assertEq(p0, address(0));
        assertEq(f0, 0);
        assertEq(q0, address(0));
    }

    /// A withdrawn proposal leaves nothing behind: the public getter reads all zeros, not just a zero `from`.
    function test_h_a_withdrawn_proposal_leaves_nothing_in_the_getter() public {
        vm.startPrank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        (address p0, uint48 f0, address q0) = _proposal(ev);
        assertEq(p0, vm.addr(PAY2));
        assertEq(f0, T0 + NOTICE);
        assertEq(q0, vm.addr(PASS2));
        book.withdrawProposal(ev);
        vm.stopPrank();
        (p0, f0, q0) = _proposal(ev);
        assertEq(p0, address(0));
        assertEq(f0, 0);
        assertEq(q0, address(0));
        // the other event's proposal slot was never touched
        (p0, f0, q0) = _proposal(ev2);
        assertEq(p0, address(0));
        assertEq(f0, 0);
        assertEq(q0, address(0));
    }

    function _proposal(bytes32 e) internal view returns (address pay, uint48 from, address pass) {
        return book.proposals(e);
    }

    // ---------- j: signatures do not cross ----------
    function test_j_signatures_for_one_event_buy_nothing_in_another_of_the_same_book() public {
        // the same key, the same seat number, the same witnesses: only the event differs
        SeatBook.Purchase memory forEv = _purchase(ev, A, _s(5), PAY);
        SeatBook.Purchase memory forEv2 = _purchase(ev2, A, _s(5), PAY);
        _buyFails(ev2, A, _with(forEv2, forEv.paid), _sel(SeatBook.BadToken.selector)); // the payment for ev, with ev2's own key signature
        SeatBook.Key memory wrongKey = _key(A, _buyDigest(ev, forEv));
        vm.expectRevert(_sel(SeatBook.BadSignature.selector)); // ev2's payment, with the key's signature made for ev
        book.buy(ev2, forEv2, wrongKey);
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, A, _s(5), PASS);
        (SeatBook.Key memory k2, bytes[] memory passes2) = _reservation(ev2, A, _s(5), PASS);
        vm.expectRevert(_sel(SeatBook.BadToken.selector)); // ev's pass in ev2
        book.reserve(ev2, _s(5), k2, passes, FAR);
        vm.expectRevert(_sel(SeatBook.BadSignature.selector)); // ev2's pass with the key signature made for ev
        book.reserve(ev2, _s(5), k, passes2, FAR);
        assertEq(_state(ev2, 5), 0);
        assertEq(_keyWord(ev2, _kid(A)), 0);
        _buy(ev, A, forEv); // and each works where it was made
        _buy(ev2, A, forEv2);
        assertEq(_state(ev, 5), 2);
        assertEq(_state(ev2, 5), 2);
    }

    function _with(SeatBook.Purchase memory p, bytes memory paid) internal pure returns (SeatBook.Purchase memory q) {
        q = SeatBook.Purchase(p.seats, paid, p.owners, p.refs, p.keyPart, p.paidUntil); // a new struct: `q = p` would alias
    }

    function test_j_a_pass_is_not_a_payment_and_a_payment_is_not_a_pass() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY);
        p.paid = _passSig(PASS, ev, A, 0, FAR); // a genuine pass for place 0, offered as the payment
        _buyFails(ev, A, p, _sel(SeatBook.BadToken.selector));
        p.paid = _passSig(PAY, ev, A, 0, FAR); // even signed by the pay witness
        _buyFails(ev, A, p, _sel(SeatBook.BadToken.selector));
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, A, _s(5), PASS);
        passes[0] = _paidSig(PAY, ev, A, _s(0), FAR); // a genuine payment (for seat 0), offered as the pass for place 0
        vm.expectRevert(_sel(SeatBook.BadToken.selector));
        book.reserve(ev, _s(5), k, passes, FAR);
        passes[0] = _paidSig(PASS, ev, A, _s(0), FAR); // even signed by the pass witness
        vm.expectRevert(_sel(SeatBook.BadToken.selector));
        book.reserve(ev, _s(5), k, passes, FAR);
        // the type names keep the two messages apart
        assertTrue(_paidDigest(ev, A, _s(0), FAR) != _passDigest(ev, A, 0, FAR));
    }

    // ---------- k: heads ----------
    function test_k_purchases_of_two_events_interleaved_leave_each_head_its_own_fold() public {
        uint256 fp1;
        uint256 n1;
        uint256 fp2;
        uint256 n2;
        for (uint256 i = 0; i < 12; i++) {
            vm.roll(1000 + i * 3);
            bool first = i % 3 != 2; // 2 of every 3 purchases go to ev
            bytes32 e = first ? ev : ev2;
            uint32[] memory seats = i % 2 == 0 ? _s(uint32(i), uint32(i + 40)) : _s(uint32(i));
            SeatBook.Purchase memory p = _purchase(e, 4000 + i, seats, PAY);
            _buy(e, 4000 + i, p);
            if (first) (fp1, n1) = _foldPurchase(fp1, n1, p, block.number);
            else (fp2, n2) = _foldPurchase(fp2, n2, p, block.number);
            _assertHead(ev, fp1, n1);
            _assertHead(ev2, fp2, n2);
        }
        bytes32[] memory both = new bytes32[](2);
        both[0] = ev2;
        both[1] = ev;
        bytes32[] memory words = book.headsOf(both);
        assertEq(uint256(words[0]), fp2 | n2);
        assertEq(uint256(words[1]), fp1 | n1);
        assertTrue(n1 > 0 && n2 > 0 && fp1 != fp2);
    }

    function test_k_300_sales_in_many_purchases_equal_the_independent_fold() public {
        bytes32 e = _register(bytes32("many"), 400, WINDOW, NOTICE, 4);
        uint256 fp;
        uint256 n;
        uint32 next;
        uint256 j;
        while (n < 300) {
            uint256 size = (j % 4) + 1;
            vm.roll(50_000 + j);
            SeatBook.Purchase memory p = _purchase(e, 6000 + j, _run(next, size), PAY);
            _buy(e, 6000 + j, p);
            (fp, n) = _foldPurchase(fp, n, p, block.number);
            next += uint32(size);
            j++;
        }
        assertEq(n, 300);
        _assertHead(e, fp, 300);
        (uint48[] memory blocks, uint48[] memory idx) = book.soldBlocks(e, 0, 400);
        for (uint32 q = 0; q < 300; q++) assertEq(idx[q], q, "seats were sold in ascending order, so index == seat");
        assertEq(blocks[299], 50_000 + j - 1);
        assertEq(idx[300], 0);
    }

    // ---------- l: a key that reserved may buy other seats ----------
    function test_l_a_reserver_who_buys_other_seats_leaves_its_reservation_to_run_out() public {
        _reserve(ev, A, _s(3, 4));
        _buy(ev, A, _purchase(ev, A, _s(5, 6), PAY)); // not the reserved ones
        assertEq(_state(ev, 3), 1);
        assertEq(_state(ev, 4), 1);
        assertEq(_state(ev, 5), 2);
        assertEq(_keyWord(ev, _kid(A)), 2);
        _buyFails(ev, B, _purchase(ev, B, _s(3), PAY), _taken(3)); // still held: nobody else can have them yet
        // A's key is spent, so A cannot buy them later either: they simply wait out the window
        _buyFails(ev, A, _purchase(ev, A, _s(3), PAY), _sel(SeatBook.KeyUsed.selector));
        vm.warp(T0 + WINDOW - 1);
        assertEq(_state(ev, 3), 1);
        vm.warp(T0 + WINDOW);
        assertEq(_state(ev, 3), 0);
        assertEq(_state(ev, 4), 0);
        _buy(ev, B, _purchase(ev, B, _s(3, 4), PAY));
        assertEq(_state(ev, 3), 2);
    }

    // ---------- a: the stateful run ----------
    uint256 internal constant NS = 12; // seats of each event
    uint256 internal constant NK = 6; // buyer keys
    uint256 internal constant KEY0 = 3000;
    uint256 internal constant STEPS = 45;

    struct SeatM {
        uint8 kind; // 0 free, 1 reserved (live while until > now), 2 sold
        uint64 until;
        uint256 holder; // key index
        uint48 idx;
        uint48 blk;
    }

    SeatM[12][2] internal mseat;
    uint8[6][2] internal mkey;
    uint8[6][2] internal lastKey;
    uint256[2] internal mcount;
    bool[2] internal mclosed;
    uint8[2] internal mgen;
    uint48[2] internal mpropFrom;
    uint8[2] internal mpropGen;
    uint256[2] internal logFold;
    uint256[2] internal logCount;
    uint256[12][2] internal snapWord;
    bytes32[6] internal kids;
    bytes32[2] internal evs;

    function testFuzz_stateful_run_against_a_model(uint256 seed) public {
        evs[0] = _register(bytes32("m1"), uint32(NS), 100, 1000, 4); // two events of 12 seats in the one book
        evs[1] = _register(bytes32("m2"), uint32(NS), 100, 1000, 4);
        for (uint256 i = 0; i < NK; i++) kids[i] = _kid(KEY0 + i);
        vm.recordLogs();
        for (uint256 s = 0; s < STEPS; s++) {
            uint256 r = uint256(keccak256(abi.encode(seed, s)));
            _step(r);
            _foldLogs();
            _checkAll();
        }
    }

    function _payK(uint8 g) internal pure returns (uint256) {
        return g == 0 ? PAY : (g == 1 ? PAY2 : PAY3);
    }

    function _passK(uint8 g) internal pure returns (uint256) {
        return g == 0 ? PASS : (g == 1 ? PASS2 : PASS3);
    }

    function _step(uint256 r) internal {
        uint256 ei = (r >> 4) & 1;
        uint256 what = r % 20;
        if ((r >> 40) % 2 == 1) vm.roll(block.number + 1);
        if (what < 7) _stepReserve(r, ei);
        else if (what < 15) _stepBuy(r, ei);
        else if (what == 15) vm.warp(block.timestamp + 1 + (r >> 20) % 600);
        else if (what == 16) vm.warp(block.timestamp + 1 + (r >> 20) % 40);
        else if (what == 17) _stepPropose(r, ei);
        else if (what == 18) _stepReplace(ei);
        else if ((r >> 20) % 3 == 0) _stepClose(ei);
        else _stepWithdraw(ei);
    }

    function _pick(uint256 r) internal pure returns (uint32[] memory s) {
        uint256 n = 1 + r % 4;
        uint256 mask;
        uint256 c;
        uint256 h = r;
        while (c < n) {
            h = uint256(keccak256(abi.encode(h)));
            uint256 q = h % NS;
            if ((mask >> q) & 1 == 0) {
                mask |= 1 << q;
                c++;
            }
        }
        s = new uint32[](n);
        uint256 j;
        for (uint256 q = 0; q < NS; q++) if ((mask >> q) & 1 == 1) s[j++] = uint32(q);
    }

    function _live(uint256 ei, uint32 q) internal view returns (bool) {
        return mseat[ei][q].kind == 1 && mseat[ei][q].until > block.timestamp;
    }

    function _predict(uint256 ei, uint256 k, uint32[] memory seats, bool buying) internal view returns (bytes memory err) {
        if (buying) {
            if (mkey[ei][k] == 2) return _sel(SeatBook.KeyUsed.selector);
        } else {
            if (mclosed[ei]) return _sel(SeatBook.Closed.selector);
            if (mkey[ei][k] != 0) return _sel(SeatBook.KeyUsed.selector);
        }
        for (uint256 i = 0; i < seats.length; i++) {
            uint32 q = seats[i];
            if (mseat[ei][q].kind == 2) return _taken(q);
            if (_live(ei, q)) {
                if (!buying || mseat[ei][q].holder != k) return _taken(q);
            } else if (buying && mclosed[ei]) {
                return _sel(SeatBook.Closed.selector);
            }
        }
        return "";
    }

    function _stepReserve(uint256 r, uint256 ei) internal {
        uint256 k = (r >> 8) % NK;
        uint32[] memory seats = _pick(r >> 12);
        bytes memory err = _predict(ei, k, seats, false);
        (SeatBook.Key memory key, bytes[] memory passes) = _reservation(evs[ei], KEY0 + k, seats, _passK(mgen[ei]));
        if (err.length > 0) vm.expectRevert(err);
        book.reserve(evs[ei], seats, key, passes, FAR);
        if (err.length > 0) return;
        mkey[ei][k] = 1;
        for (uint256 i = 0; i < seats.length; i++) mseat[ei][seats[i]] = SeatM(1, uint64(block.timestamp + 100), k, 0, 0);
    }

    function _stepBuy(uint256 r, uint256 ei) internal {
        uint256 k = (r >> 8) % NK;
        uint32[] memory seats = _pick(r >> 12);
        bytes memory err = _predict(ei, k, seats, true);
        SeatBook.Purchase memory p = _purchase(evs[ei], KEY0 + k, seats, _payK(mgen[ei]));
        SeatBook.Key memory key = _buyKey(evs[ei], KEY0 + k, p);
        if (err.length > 0) vm.expectRevert(err);
        book.buy(evs[ei], p, key);
        if (err.length > 0) return;
        mkey[ei][k] = 2;
        for (uint256 i = 0; i < seats.length; i++) {
            mseat[ei][seats[i]] = SeatM(2, 0, k, uint48(mcount[ei] + i), uint48(block.number));
        }
        mcount[ei] += seats.length;
    }

    function _stepPropose(uint256 r, uint256 ei) internal {
        uint8 g = uint8((r >> 8) % 3);
        (address pay, address pass) = (vm.addr(_payK(g)), vm.addr(_passK(g)));
        vm.prank(ORGANISER);
        book.proposeWitnesses(evs[ei], pay, pass);
        (mpropFrom[ei], mpropGen[ei]) = (uint48(block.timestamp + 1000), g);
    }

    function _stepReplace(uint256 ei) internal {
        if (mpropFrom[ei] == 0) {
            vm.expectRevert(_sel(SeatBook.NoProposal.selector));
            book.replaceWitnesses(evs[ei]);
        } else if (block.timestamp <= mpropFrom[ei]) {
            vm.expectRevert(_sel(SeatBook.TooEarly.selector));
            book.replaceWitnesses(evs[ei]);
        } else {
            book.replaceWitnesses(evs[ei]);
            (mgen[ei], mclosed[ei], mpropFrom[ei]) = (mpropGen[ei], false, 0);
        }
    }

    function _stepClose(uint256 ei) internal {
        vm.prank(ORGANISER);
        book.closeSales(evs[ei]);
        (mclosed[ei], mpropFrom[ei]) = (true, 0); // a close withdraws the proposal made before it
    }

    function _stepWithdraw(uint256 ei) internal {
        vm.startPrank(ORGANISER);
        if (mpropFrom[ei] == 0) {
            vm.expectRevert(_sel(SeatBook.NoProposal.selector));
            book.withdrawProposal(evs[ei]);
        } else {
            book.withdrawProposal(evs[ei]);
            mpropFrom[ei] = 0;
        }
        vm.stopPrank();
    }

    /// The independent fold, from the Sold logs alone, in the order they were emitted.
    function _foldLogs() internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != Sold.selector) continue;
            uint256 ei = logs[i].topics[1] == evs[0] ? 0 : 1;
            assertTrue(logs[i].topics[1] == evs[ei]);
            (, uint48 first, uint32[] memory seats, address[] memory owners, bytes32[] memory refs, bytes32 keyPart) =
                abi.decode(logs[i].data, (bytes32, uint48, uint32[], address[], bytes32[], bytes32));
            assertEq(first, logCount[ei], "a sale's first index is the count before it");
            for (uint256 j = 0; j < seats.length; j++) {
                logFold[ei] = _foldOne(logFold[ei], logCount[ei], seats[j], owners[j], refs[j], keyPart, block.number);
                logCount[ei]++;
            }
        }
    }

    function _checkAll() internal {
        for (uint256 ei = 0; ei < 2; ei++) {
            _checkEvent(ei);
            _checkKeys(ei);
        }
    }

    function _checkEvent(uint256 ei) internal {
        bytes32 e = evs[ei];
        bytes memory map = book.seatMap(e, 0, uint32(NS));
        (uint48[] memory blocks, uint48[] memory indexes) = book.soldBlocks(e, 0, uint32(NS));
        uint256 sold;
        uint256[] memory seen = new uint256[](NS);
        for (uint32 q = 0; q < NS; q++) {
            SeatM memory m = mseat[ei][q];
            uint8 want = m.kind == 2 ? 2 : (_live(ei, q) ? 1 : 0);
            assertEq(uint8(map[q]), want, "seatMap vs the model");
            assertEq(blocks[q], m.kind == 2 ? m.blk : 0);
            assertEq(indexes[q], m.kind == 2 ? m.idx : 0);
            uint256 word = _seatWord(e, q);
            if (m.kind == 2) {
                sold++;
                seen[indexes[q]]++;
                if (snapWord[ei][q] == 0) snapWord[ei][q] = word;
                assertEq(word, snapWord[ei][q], "a sold seat's word never changes");
            } else {
                assertEq(snapWord[ei][q], 0, "a sold seat never goes back");
            }
        }
        for (uint256 i = 0; i < sold; i++) assertEq(seen[i], 1, "the indexes are 0..count-1, each once");
        (uint48 count, bytes26 fp) = book.headOf(e);
        assertEq(count, sold, "headOf count is the number of sold seats");
        assertEq(count, logCount[ei]);
        assertEq(bytes32(fp), bytes32(logFold[ei]), "the head is the fold over the Sold logs");
        bytes32[] memory one = new bytes32[](1);
        one[0] = e;
        assertEq(uint256(book.headsOf(one)[0]), logFold[ei] | logCount[ei]);
        _checkConfig(ei);
    }

    function _checkConfig(uint256 ei) internal view {
        bytes32 e = evs[ei];
        (address pay, , , , bool closed, address passW, , ) = book.events(e);
        assertEq(pay, vm.addr(_payK(mgen[ei])));
        assertEq(passW, vm.addr(_passK(mgen[ei])));
        assertEq(closed, mclosed[ei]);
        (, uint48 from,) = book.proposals(e);
        assertEq(from, mpropFrom[ei]);
    }

    function _checkKeys(uint256 ei) internal {
        for (uint256 k = 0; k < NK; k++) {
            uint256 w = _keyWord(evs[ei], kids[k]);
            assertEq(w, mkey[ei][k], "key state vs the model");
            assertEq(book.keyState(evs[ei], kids[k]), w, "keyState vs the stored word");
            assertTrue(w >= lastKey[ei][k], "a key's state never goes back");
            lastKey[ei][k] = uint8(w);
        }
    }
}
