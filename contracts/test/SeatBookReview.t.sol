// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {SeatBook} from "../src/SeatBook.sol";
import {SeatBookKit} from "./SeatBookKit.sol";

/// The seat book's checks from its second review: the order of the refusals, what a second close does, a key's state,
/// calldata no encoder would make, and a witness that comes back. Needs the osaka profile (P-256 at 0x100).
contract SeatBookReviewTest is SeatBookKit {
    bytes32 internal ev;
    uint256 internal constant A = 2001; // P-256 test keys
    uint256 internal constant B = 2002;
    /// Where the purchase starts in buy's calldata: selector, eventKey, the purchase's offset, x, y, r, s.
    uint256 internal constant TUPLE = 4 + 6 * 32;

    event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart);

    function setUp() public {
        _kitSetUp();
        ev = _register(bytes32("e1"), 100, WINDOW, NOTICE, 4);
    }

    // ---------- the order of the refusals (SPEC 5.4, buy steps 6 to 9) ----------
    function test_buy_names_the_first_thing_wrong() public {
        // An owner, the payment and the key's signature all wrong.
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        p.owners[1] = address(0);
        p.paid = new bytes(65);
        vm.expectRevert(SeatBook.BadGroup.selector);
        book.buy(ev, p, k);

        // The payment and the key's signature wrong.
        p = _purchase(ev, A, _s(5, 6), PAY);
        k = _buyKey(ev, A, p);
        p.paid = new bytes(65);
        k.s = bytes32(uint256(k.s) ^ 1);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.buy(ev, p, k);

        // A seat another key holds, and an owner wrong.
        _reserve(ev, B, _s(6));
        p = _purchase(ev, A, _s(5, 6), PAY);
        k = _buyKey(ev, A, p);
        p.owners[0] = address(0);
        vm.expectRevert(_taken(6));
        book.buy(ev, p, k);
    }

    // ---------- closing twice, and closing against a proposal anyone may use ----------
    function test_a_second_close_withdraws_a_proposal_made_after_the_first() public {
        vm.startPrank(ORGANISER);
        book.closeSales(ev);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        book.closeSales(ev);
        vm.stopPrank();
        (, uint48 from,) = book.proposals(ev);
        assertEq(from, 0, "the proposal is gone");
        vm.warp(block.timestamp + NOTICE + 1);
        vm.expectRevert(SeatBook.NoProposal.selector);
        book.replaceWitnesses(ev);
    }

    function test_a_close_and_a_ripe_proposal_end_closed_in_either_order() public {
        for (uint256 order = 0; order < 2; order++) {
            bytes32 e = _register(bytes32(order + 50), 100, WINDOW, NOTICE, 4);
            vm.prank(ORGANISER);
            book.proposeWitnesses(e, vm.addr(PAY2), vm.addr(PASS2));
            vm.warp(block.timestamp + NOTICE + 1);
            if (order == 0) book.replaceWitnesses(e);
            vm.prank(ORGANISER);
            book.closeSales(e);
            (,,,, bool closed,,,) = book.events(e);
            assertTrue(closed, "closed");
            vm.warp(block.timestamp + 100 * uint256(NOTICE));
            vm.expectRevert(SeatBook.NoProposal.selector);
            book.replaceWitnesses(e);
        }
    }

    // ---------- a key's state ----------
    function test_keyState_is_what_the_key_did_in_this_event() public {
        bytes32 other = _register(bytes32("e2"), 100, WINDOW, NOTICE, 4);
        assertEq(book.keyState(ev, _kid(A)), 0, "nothing yet");
        _reserve(ev, A, _s(5));
        assertEq(book.keyState(ev, _kid(A)), 1, "reserved");
        vm.warp(block.timestamp + WINDOW);
        assertEq(_state(ev, 5), 0, "the seat is free again");
        assertEq(book.keyState(ev, _kid(A)), 1, "and the key has still reserved");
        _buy(ev, A, _purchase(ev, A, _s(5), PAY));
        assertEq(book.keyState(ev, _kid(A)), 2, "bought");
        assertEq(book.keyState(other, _kid(A)), 0, "in this event only");
        assertEq(book.keyState(ev, _kid(B)), 0, "and this key only");
        _buy(ev, B, _purchase(ev, B, _s(6), PAY));
        assertEq(book.keyState(ev, _kid(B)), 2, "bought with no reservation");
    }

    // ---------- several lists for one key ----------
    function test_of_three_lists_signed_for_one_key_exactly_one_is_bought() public {
        _reserve(ev, A, _s(5, 6));
        SeatBook.Purchase memory l1 = _purchase(ev, A, _s(5, 6), PAY);
        SeatBook.Purchase memory l2 = _purchase(ev, A, _s(7, 8), PAY);
        SeatBook.Purchase memory l3 = _purchase(ev, A, _run(5, 3), PAY);
        SeatBook.Key memory k1 = _buyKey(ev, A, l1);
        SeatBook.Key memory k2 = _buyKey(ev, A, l2);
        SeatBook.Key memory k3 = _buyKey(ev, A, l3);
        vm.warp(T0 + WINDOW); // A's reservation is over
        _reserve(ev, B, _s(5)); // and B holds seat 5
        vm.expectRevert(_taken(5));
        book.buy(ev, l1, k1);
        vm.expectRevert(_taken(5));
        book.buy(ev, l3, k3);
        vm.prank(address(0xBEEF)); // a stranger sends the second list
        book.buy(ev, l2, k2);
        vm.warp(T0 + 2 * WINDOW); // B's reservation is over: 5 and 6 are free again
        vm.expectRevert(SeatBook.KeyUsed.selector);
        book.buy(ev, l1, k1);
        vm.expectRevert(SeatBook.KeyUsed.selector);
        book.buy(ev, l3, k3);
        (uint48 count,) = book.headOf(ev);
        assertEq(count, 2, "one list sold");
    }

    /// RECORDED, not wished for: a payment signature that outlives its witness's replacement works again if that key is
    /// named again. What prevents it is the rule that a witness signs nothing later than a proposal's `from`.
    function test_recorded_a_long_lived_signature_works_again_when_its_witness_returns() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5), PAY); // paidUntil = FAR
        SeatBook.Key memory k = _buyKey(ev, A, p);
        _replace(PAY2, PASS2);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.buy(ev, p, k);
        _replace(PAY, PASS);
        book.buy(ev, p, k);
        assertEq(_state(ev, 5), 2);
    }

    function _replace(uint256 pay, uint256 pass) internal {
        vm.prank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(pay), vm.addr(pass));
        vm.warp(block.timestamp + NOTICE + 1);
        book.replaceWitnesses(ev);
    }

    // ---------- calldata no encoder would make ----------
    function test_a_word_with_bits_above_its_type_is_refused() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        bytes memory cd = abi.encodeCall(SeatBook.buy, (ev, p, _buyKey(ev, A, p)));
        uint256 seats = TUPLE + _word(cd, TUPLE);
        assertEq(_word(cd, seats), 2, "where the seats are");
        for (uint256 bit = 32; bit < 256; bit += 37) {
            _refused(cd, seats + 32, bit);
            _refused(cd, seats + 64, bit);
        }
        _refused(cd, TUPLE + 5 * 32, 48); // paidUntil
        _refused(cd, TUPLE + _word(cd, TUPLE + 2 * 32) + 32, 160); // an owner
        assertEq(_state(ev, 5), 0, "nothing sold");
        (bool ok,) = address(book).call(cd);
        assertTrue(ok, "the same call, clean, buys");

        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, B, _s(7, 8), PASS);
        cd = abi.encodeCall(SeatBook.reserve, (ev, _s(7, 8), k, passes, FAR));
        seats = 4 + _word(cd, 4 + 32);
        assertEq(_word(cd, seats), 2, "where the seats are");
        _refused(cd, seats + 32, 32);
        (ok,) = address(book).call(cd);
        assertTrue(ok, "the same call, clean, reserves");
    }

    /// The purchase's parts in another order, junk between them and after the 65 signature bytes: the same sale.
    function test_an_odd_layout_of_the_same_purchase_is_the_same_sale() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        SeatBook.Key memory k = _buyKey(ev, A, p);
        bytes memory cd = abi.encodePacked(SeatBook.buy.selector, abi.encode(ev, uint256(6 * 32), k.x, k.y, k.r, k.s), _oddLayout(p));
        vm.expectEmit(true, false, false, true);
        emit Sold(ev, _kid(A), 0, p.seats, p.owners, p.refs, p.keyPart);
        (bool ok,) = address(book).call(cd);
        assertTrue(ok, "refused");
        (uint256 fp, uint256 count) = _foldPurchase(0, 0, p, block.number);
        _assertHead(ev, fp, count);
    }

    function test_offsets_and_lengths_past_the_end_are_refused() public {
        SeatBook.Purchase memory p = _purchase(ev, A, _s(5, 6), PAY);
        bytes memory cd = abi.encodeCall(SeatBook.buy, (ev, p, _buyKey(ev, A, p)));
        _refusedWith(cd, TUPLE, cd.length); // the seats' offset
        _refusedWith(cd, TUPLE + _word(cd, TUPLE), 1 << 200); // the seats' length
        _refusedWith(cd, TUPLE + 32, type(uint256).max - 100); // the payment's offset, wrapping
        assertEq(_state(ev, 5), 0, "nothing sold");
    }

    /// Six head words, then: junk | paid | junk | refs | owners | junk | seats. Two seats.
    function _oddLayout(SeatBook.Purchase memory p) internal pure returns (bytes memory) {
        bytes32 junk = keccak256("junk");
        uint256 paid = 6 * 32 + 32;
        uint256 refs = paid + 32 + 96 + 32;
        uint256 owners = refs + 32 + 64;
        uint256 seats = owners + 32 + 64 + 32;
        return abi.encodePacked(
            abi.encode(seats, paid, owners, refs, p.keyPart, uint256(p.paidUntil)),
            abi.encodePacked(junk, uint256(65), p.paid, bytes31(junk), junk),
            abi.encode(uint256(2), p.refs[0], p.refs[1], uint256(2), p.owners[0], p.owners[1]),
            abi.encode(junk, uint256(2), p.seats[0], p.seats[1])
        );
    }

    function _word(bytes memory cd, uint256 pos) internal pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := mload(add(add(cd, 32), pos))
        }
    }

    function _refused(bytes memory cd, uint256 pos, uint256 bit) internal {
        assertEq(_word(cd, pos) >> bit & 1, 0, "the bit is clear in the clean call");
        _refusedWith(cd, pos, _word(cd, pos) | (1 << bit));
    }

    /// The call with the word at `pos` replaced by `w` reverts.
    function _refusedWith(bytes memory cd, uint256 pos, uint256 w) internal {
        bytes memory d = abi.encodePacked(cd);
        assembly ("memory-safe") {
            mstore(add(add(d, 32), pos), w)
        }
        (bool ok,) = address(book).call(d);
        assertFalse(ok, "accepted");
    }
}
