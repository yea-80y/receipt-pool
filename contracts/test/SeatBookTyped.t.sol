// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {SeatBook} from "../src/SeatBook.sol";
import {SeatBookKit} from "./SeatBookKit.sol";

/// The witnesses' messages as EIP-712 typed data: SeatPass and SeatPaid in the book's own domain
/// {"Receipt Pool", "1", chainId, the book}, the separator built from block.chainid at each call. The buyer's P-256
/// messages are unchanged and tested in SeatBook.t.sol. Run with FOUNDRY_PROFILE=osaka.
contract SeatBookTypedTest is SeatBookKit {
    bytes32 internal ev;
    bytes32 internal ev2;
    uint256 internal constant A = 9001; // P-256 test keys
    uint256 internal constant B = 9002;
    address internal constant ELSEWHERE = address(0xB00C);
    uint256 internal constant HOME = 31337;
    uint256 internal constant FORK = 10;

    function setUp() public {
        _kitSetUp();
        assertEq(block.chainid, HOME);
        ev = _register(bytes32("typed"), 100, WINDOW, NOTICE, 4);
        ev2 = _register(bytes32("typed-2"), 100, WINDOW, NOTICE, 4);
    }

    // ---------- helpers: a digest for any chain and book ----------
    function _domainFor(uint256 chainId, address at) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Receipt Pool"), keccak256("1"), chainId, at));
    }

    function _digestFor(uint256 chainId, address at, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", _domainFor(chainId, at), structHash));
    }

    function _passStruct(bytes32 e, uint256 pk, uint256 place, uint48 until) internal pure returns (bytes32) {
        return keccak256(abi.encode(SEAT_PASS, e, _kid(pk), place, until));
    }

    function _paidStruct(bytes32 e, uint256 pk, uint32[] memory seats, uint48 until) internal pure returns (bytes32) {
        return keccak256(abi.encode(SEAT_PAID, e, _kid(pk), keccak256(abi.encodePacked(seats)), until));
    }

    function _one(bytes memory b) internal pure returns (bytes[] memory p) {
        p = new bytes[](1);
        p[0] = b;
    }

    /// Reservation of `seats` by `pk` with `passes`, which must fail BadToken.
    function _passesRefused(bytes32 e, uint256 pk, uint32[] memory seats, bytes[] memory passes, uint48 until) internal {
        SeatBook.Key memory k = _key(pk, _reserveDigest(e, seats));
        vm.expectRevert(SeatBook.BadToken.selector);
        book.reserve(e, seats, k, passes, until);
    }

    function _paymentRefused(bytes32 e, uint256 pk, SeatBook.Purchase memory p) internal {
        SeatBook.Key memory k = _buyKey(e, pk, p);
        vm.expectRevert(SeatBook.BadToken.selector);
        book.buy(e, p, k);
    }

    // ---------- the standard's own digest ----------
    string internal constant DOMAIN_JSON =
        '"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}]';

    function _domainJson() internal view returns (string memory) {
        return string.concat(
            '"domain":{"name":"Receipt Pool","version":"1","chainId":', vm.toString(block.chainid), ',"verifyingContract":"', vm.toString(address(book)), '"}'
        );
    }

    function _passJson(bytes32 e, uint256 pk, uint256 place, uint48 until) internal view returns (string memory) {
        return string.concat(
            '{"types":{', DOMAIN_JSON,
            ',"SeatPass":[{"name":"eventKey","type":"bytes32"},{"name":"keyId","type":"bytes32"},{"name":"place","type":"uint256"},{"name":"passesUntil","type":"uint48"}]},',
            '"primaryType":"SeatPass",', _domainJson(),
            ',"message":{"eventKey":"', vm.toString(e), '","keyId":"', vm.toString(_kid(pk)), '","place":', vm.toString(place),
            ',"passesUntil":', vm.toString(uint256(until)), "}}"
        );
    }

    function _paidJson(bytes32 e, uint256 pk, uint32[] memory seats, uint48 until) internal view returns (string memory) {
        string memory list = vm.toString(uint256(seats[0]));
        for (uint256 i = 1; i < seats.length; i++) list = string.concat(list, ",", vm.toString(uint256(seats[i])));
        return string.concat(
            '{"types":{', DOMAIN_JSON,
            ',"SeatPaid":[{"name":"eventKey","type":"bytes32"},{"name":"keyId","type":"bytes32"},{"name":"seats","type":"uint32[]"},{"name":"paidUntil","type":"uint48"}]},',
            '"primaryType":"SeatPaid",', _domainJson(),
            ',"message":{"eventKey":"', vm.toString(e), '","keyId":"', vm.toString(_kid(pk)), '","seats":[', list,
            '],"paidUntil":', vm.toString(uint256(until)), "}}"
        );
    }

    /// The book takes signatures over the digest forge's own EIP-712 implementation computes from the typed data, on
    /// this chain and on another: the formula is the standard's, not only this suite's.
    function test_the_book_takes_the_digests_eip712_itself_gives() public {
        _takesTheStandardDigests(A, _s(3, 4));
        vm.chainId(8453);
        _takesTheStandardDigests(B, _s(5, 6));
    }

    function _takesTheStandardDigests(uint256 pk, uint32[] memory seats) internal {
        uint48 until = uint48(block.timestamp + 3600);
        bytes[] memory passes = new bytes[](2);
        SeatBook.Purchase memory p = _purchase(ev, pk, seats, PAY);
        p.paidUntil = until;
        for (uint256 i = 0; i < 2; i++) {
            bytes32 passDigest = vm.eip712HashTypedData(_passJson(ev, pk, i, until));
            assertEq(passDigest, _passDigest(ev, pk, i, until), "this suite's SeatPass digest");
            passes[i] = _sig(PASS, passDigest);
        }
        bytes32 paidDigest = vm.eip712HashTypedData(_paidJson(ev, pk, seats, until));
        assertEq(paidDigest, _paidDigest(ev, pk, seats, until), "this suite's SeatPaid digest");
        p.paid = _sig(PAY, paidDigest);
        book.reserve(ev, seats, _key(pk, _reserveDigest(ev, seats)), passes, until);
        _buy(ev, pk, p);
        assertEq(_state(ev, seats[0]), 2);
        assertEq(_state(ev, seats[1]), 2);
    }

    // ---------- another chain, another book, another event ----------
    function test_a_pass_signed_for_another_chain_book_or_event_is_refused() public {
        uint32[] memory seats = _s(1, 2);
        bytes[] memory passes = _passes(PASS, ev, A, 2);
        bytes memory good = passes[1];
        bytes[4] memory wrong = [
            _sig(PASS, _digestFor(FORK, address(book), _passStruct(ev, A, 1, FAR))), // another chain id
            _sig(PASS, _digestFor(HOME, ELSEWHERE, _passStruct(ev, A, 1, FAR))), // another book
            _sig(PASS, _digestFor(HOME, address(book), _passStruct(ev2, A, 1, FAR))), // another event of this book
            _sig(PASS, _digestFor(HOME, address(book), _passStruct(ev, B, 1, FAR))) // another key
        ];
        for (uint256 i = 0; i < wrong.length; i++) {
            passes[1] = wrong[i];
            _passesRefused(ev, A, seats, passes, FAR);
        }
        passes[1] = _sig(PASS, _digestFor(HOME, address(book), _passStruct(ev, A, 1, FAR)));
        assertEq(passes[1], good, "the right fields give the suite's own pass");
        book.reserve(ev, seats, _key(A, _reserveDigest(ev, seats)), passes, FAR);
        assertEq(_state(ev, 2), 1);
    }

    function test_a_payment_signed_for_another_chain_book_or_event_is_refused() public {
        uint32[] memory seats = _s(1, 2);
        SeatBook.Purchase memory p = _purchase(ev, A, seats, PAY);
        bytes memory good = p.paid;
        bytes[4] memory wrong = [
            _sig(PAY, _digestFor(FORK, address(book), _paidStruct(ev, A, seats, FAR))), // another chain id
            _sig(PAY, _digestFor(HOME, ELSEWHERE, _paidStruct(ev, A, seats, FAR))), // another book
            _sig(PAY, _digestFor(HOME, address(book), _paidStruct(ev2, A, seats, FAR))), // another event of this book
            _sig(PAY, _digestFor(HOME, address(book), _paidStruct(ev, B, seats, FAR))) // another key
        ];
        for (uint256 i = 0; i < wrong.length; i++) {
            p.paid = wrong[i];
            _paymentRefused(ev, A, p);
        }
        p.paid = _sig(PAY, _digestFor(HOME, address(book), _paidStruct(ev, A, seats, FAR)));
        assertEq(p.paid, good,"the right fields give the suite's own payment");
        _buy(ev, A, p);
        assertEq(_state(ev, 2), 2);
    }

    // ---------- the old raw digests ----------
    /// A signature over the digest the book took before (keccak256(abi.encode(DOM_sb-pass or DOM_sb-paid, book,
    /// eventKey, keyId, place or seat, until))) by the right witness, for the right key, seat and time, is refused.
    function test_a_signature_over_the_old_raw_digest_is_refused() public {
        uint32[] memory seats = _s(9);
        bytes32 oldPass = keccak256(abi.encode(DOM_PASS, address(book), ev, _kid(A), uint256(0), FAR));
        _passesRefused(ev, A, seats, _one(_sig(PASS, oldPass)), FAR);
        SeatBook.Purchase memory p = _purchase(ev, A, seats, PAY);
        bytes memory typed = p.paid;
        p.paid = _sig(PAY, keccak256(abi.encode(DOM_PAID, address(book), ev, _kid(A), uint32(9), FAR)));
        _paymentRefused(ev, A, p);
        // The same fields as typed data: both work.
        _reserve(ev, A, seats);
        p.paid = typed;
        _buy(ev, A, p);
        assertEq(_state(ev, 9), 2);
    }

    // ---------- the two roles ----------
    /// A pass is no payment and a payment no pass, whoever signs it: also when the replacement has swapped the two
    /// witnesses, so that each old signature's signer now holds the other role.
    function test_a_role_swap_turns_no_signature_into_the_other_kind() public {
        bytes memory passByPass = _passSig(PASS, ev, A, 0, FAR);
        bytes memory paidByPay = _paidSig(PAY, ev, A, _s(0), FAR);
        // Before the swap: each offered as the other kind.
        _passesRefused(ev, A, _s(0), _one(paidByPay), FAR);
        SeatBook.Purchase memory p = _purchase(ev, A, _s(0), PAY);
        p.paid = passByPass;
        _paymentRefused(ev, A, p);
        // The controller swaps the roles: PASS is the pay witness now, PAY the pass witness.
        vm.prank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PASS), vm.addr(PAY));
        vm.warp(block.timestamp + NOTICE + 1);
        book.replaceWitnesses(ev);
        // Each old signature is now by the witness of the role it is offered for, and is still refused.
        _passesRefused(ev, A, _s(0), _one(paidByPay), FAR); // by PAY, the pass witness now: a payment, not a pass
        p.paid = passByPass; // by PASS, the pay witness now: a pass, not a payment
        _paymentRefused(ev, A, p);
        // Messages of the right type by the new holders of the roles work.
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(ev, A, _s(0), PAY);
        book.reserve(ev, _s(0), k, passes, FAR);
        _buy(ev, A, _purchase(ev, A, _s(0), PASS));
        assertEq(_state(ev, 0), 2);
    }

    // ---------- the chain id, read at each call ----------
    /// A fork that keeps the book's address and state, seen as block.chainid changing under the deployed book: the
    /// domain follows it at once, so signatures made for the old chain id stop working and new ones work, and back.
    function test_the_domain_follows_block_chainid_at_each_call() public {
        assertTrue(_domainFor(HOME, address(book)) != _domainFor(FORK, address(book)));
        uint32[] memory seats = _s(7);
        bytes[] memory homePasses = _passes(PASS, ev, A, 1);
        SeatBook.Purchase memory homeBuy = _purchase(ev, B, _s(8), PAY);
        assertEq(homePasses[0], _sig(PASS, _digestFor(HOME, address(book), _passStruct(ev, A, 0, FAR))));

        vm.chainId(FORK);
        // The buyer's own messages carry the chain id: each is signed for this chain, so only a witness's can fail.
        _passesRefused(ev, A, seats, homePasses, FAR);
        _paymentRefused(ev, B, homeBuy);
        bytes[] memory forkPasses = _passes(PASS, ev, A, 1);
        assertEq(forkPasses[0], _sig(PASS, _digestFor(FORK, address(book), _passStruct(ev, A, 0, FAR))));
        book.reserve(ev, seats, _key(A, _reserveDigest(ev, seats)), forkPasses, FAR);
        SeatBook.Purchase memory forkBuy = _purchase(ev, B, _s(8), PAY);
        SeatBook.Purchase memory forkOnly = _purchase(ev, A, _s(9), PAY); // made here, used at home below
        _buy(ev, B, forkBuy);
        assertEq(_state(ev, 7), 1);
        assertEq(_state(ev, 8), 2);

        vm.chainId(HOME);
        _paymentRefused(ev, A, forkOnly);
        _buy(ev, A, _purchase(ev, A, _s(9), PAY));
        assertEq(_state(ev, 9), 2);
    }
}
